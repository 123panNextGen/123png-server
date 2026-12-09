// Package postgres implements the file/key/audit repository on PostgreSQL.
package postgres

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/123panNextGen/123png-server/internal/auth"
	"github.com/123panNextGen/123png-server/internal/domain"
	"github.com/123panNextGen/123png-server/internal/storage/blob"
)

// Store is a PostgreSQL backed repository.
type Store struct {
	pool *pgxpool.Pool
}

// New creates a Store.
func New(pool *pgxpool.Pool) *Store { return &Store{pool: pool} }

// Pool exposes the underlying pool (used by admin tooling and probes).
func (s *Store) Pool() *pgxpool.Pool { return s.pool }

const keyRecordColumns = `id, name, key_hash, key_prefix, scopes, created_at, revoked_at`

// FindAPIKey implements auth.Store.
func (s *Store) FindAPIKey(ctx context.Context, hash [32]byte) (auth.Key, error) {
	row := s.pool.QueryRow(ctx, `SELECT `+keyRecordColumns+` FROM api_keys WHERE key_hash = $1`, hash[:])
	key, err := scanAPIKey(row)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return auth.Key{}, auth.ErrKeyNotFound
		}
		return auth.Key{}, fmt.Errorf("lookup api key: %w", err)
	}
	if !auth.EqualHash(key.Hash, hash) {
		// Defence in depth: the index lookup should already guarantee this.
		return auth.Key{}, auth.ErrKeyNotFound
	}
	if key.RevokedAt != nil {
		return auth.Key{}, auth.ErrKeyRevoked
	}
	return key, nil
}

// CreateAPIKey inserts a new key record.
func (s *Store) CreateAPIKey(ctx context.Context, key auth.Key) error {
	scopes := make([]string, 0, len(key.Scopes))
	for _, sc := range key.Scopes {
		scopes = append(scopes, string(sc))
	}
	_, err := s.pool.Exec(ctx, `INSERT INTO api_keys (id, name, key_hash, key_prefix, scopes, created_at)
		VALUES ($1, $2, $3, $4, $5, $6)`,
		key.ID, key.Name, key.Hash[:], key.Prefix, scopes, key.CreatedAt)
	if err != nil {
		return fmt.Errorf("insert api key: %w", err)
	}
	return nil
}

// ListAPIKeys returns all keys, newest first.
func (s *Store) ListAPIKeys(ctx context.Context) ([]auth.Key, error) {
	rows, err := s.pool.Query(ctx, `SELECT `+keyRecordColumns+` FROM api_keys ORDER BY created_at DESC`)
	if err != nil {
		return nil, fmt.Errorf("list api keys: %w", err)
	}
	defer rows.Close()
	var out []auth.Key
	for rows.Next() {
		k, err := scanAPIKey(rows)
		if err != nil {
			return nil, fmt.Errorf("scan api key: %w", err)
		}
		out = append(out, k)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("list api keys: %w", err)
	}
	return out, nil
}

// RevokeAPIKey marks a key as revoked. It reports whether a key was updated.
func (s *Store) RevokeAPIKey(ctx context.Context, id uuid.UUID) (bool, error) {
	tag, err := s.pool.Exec(ctx, `UPDATE api_keys SET revoked_at = now() WHERE id = $1 AND revoked_at IS NULL`, id)
	if err != nil {
		return false, fmt.Errorf("revoke api key: %w", err)
	}
	return tag.RowsAffected() > 0, nil
}

type scanner interface {
	Scan(dest ...any) error
}

func scanAPIKey(row scanner) (auth.Key, error) {
	var (
		k       auth.Key
		hash    []byte
		scopes  []string
		revoked *time.Time
	)
	if err := row.Scan(&k.ID, &k.Name, &hash, &k.Prefix, &scopes, &k.CreatedAt, &revoked); err != nil {
		return auth.Key{}, err
	}
	copy(k.Hash[:], hash)
	for _, sc := range scopes {
		k.Scopes = append(k.Scopes, auth.Scope(sc))
	}
	k.RevokedAt = revoked
	return k, nil
}

// CreateFile atomically registers a new file and increments the blob reference
// count, inserting the blob row when it does not exist yet.
func (s *Store) CreateFile(ctx context.Context, f domain.File, b domain.Blob) error {
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return fmt.Errorf("begin create file: %w", err)
	}
	defer func() { _ = tx.Rollback(context.WithoutCancel(ctx)) }()

	if _, err := tx.Exec(ctx, `INSERT INTO blobs (hash, size_bytes, stored_bytes, codec, ref_count)
		VALUES ($1, $2, $3, $4, 1)
		ON CONFLICT (hash) DO UPDATE SET ref_count = blobs.ref_count + 1`,
		b.Hash[:], b.Size, b.StoredSize, int16(b.Codec)); err != nil {
		return fmt.Errorf("upsert blob: %w", err)
	}

	if _, err := tx.Exec(ctx, `INSERT INTO files (id, owner_id, blob_hash, name, content_type, size_bytes, created_at)
		VALUES ($1, $2, $3, $4, $5, $6, $7)`,
		f.ID, f.OwnerID, f.Hash[:], f.Name, f.ContentType, f.Size, f.CreatedAt); err != nil {
		var pgErr *pgconn.PgError
		if errors.As(err, &pgErr) && pgErr.Code == "23505" {
			return fmt.Errorf("%w: file %s", domain.ErrDuplicate, f.ID)
		}
		return fmt.Errorf("insert file: %w", err)
	}

	if err := tx.Commit(ctx); err != nil {
		return fmt.Errorf("commit create file: %w", err)
	}
	return nil
}

const fileColumns = `id, owner_id, name, content_type, size_bytes, blob_hash, created_at, deleted_at`

// GetFile fetches file metadata by id.
func (s *Store) GetFile(ctx context.Context, id uuid.UUID) (domain.File, error) {
	row := s.pool.QueryRow(ctx, `SELECT `+fileColumns+` FROM files WHERE id = $1`, id)
	f, err := scanFile(row)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return domain.File{}, domain.ErrNotFound
		}
		return domain.File{}, fmt.Errorf("get file: %w", err)
	}
	return f, nil
}

// FindFileByHash returns the newest active file owned by owner with the given
// content hash.
func (s *Store) FindFileByHash(ctx context.Context, owner uuid.UUID, hash [32]byte) (domain.File, error) {
	row := s.pool.QueryRow(ctx, `SELECT `+fileColumns+` FROM files
		WHERE owner_id = $1 AND blob_hash = $2 AND deleted_at IS NULL
		ORDER BY created_at DESC LIMIT 1`, owner, hash[:])
	f, err := scanFile(row)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return domain.File{}, domain.ErrNotFound
		}
		return domain.File{}, fmt.Errorf("find file by hash: %w", err)
	}
	return f, nil
}

// ListFiles returns files visible to owner (all files when all is true) using
// keyset pagination. It returns the next cursor, empty when exhausted.
func (s *Store) ListFiles(ctx context.Context, owner uuid.UUID, all bool, state domain.FileState, limit int, cursor string) ([]domain.File, string, error) {
	if limit <= 0 || limit > 1000 {
		limit = 100
	}
	if !state.Valid() {
		state = domain.StateActive
	}
	afterTime, afterID, err := domain.DecodeCursor(cursor)
	if err != nil {
		return nil, "", err
	}
	hasCursor := afterID != uuid.Nil
	rows, err := s.pool.Query(ctx, `SELECT `+fileColumns+` FROM files
		WHERE ($1::boolean OR owner_id = $2)
		  AND (
		    $3::text = 'all'
		    OR ($3::text = 'active' AND deleted_at IS NULL)
		    OR ($3::text = 'deleted' AND deleted_at IS NOT NULL)
		  )
		  AND ($4::boolean = false OR (created_at, id) < ($5, $6))
		ORDER BY created_at DESC, id DESC
		LIMIT $7`, all, owner, string(state), hasCursor, afterTime, afterID, limit+1)
	if err != nil {
		return nil, "", fmt.Errorf("list files: %w", err)
	}
	defer rows.Close()

	files := make([]domain.File, 0, limit)
	for rows.Next() {
		f, err := scanFile(rows)
		if err != nil {
			return nil, "", fmt.Errorf("scan file: %w", err)
		}
		files = append(files, f)
	}
	if err := rows.Err(); err != nil {
		return nil, "", fmt.Errorf("list files: %w", err)
	}
	next := ""
	if len(files) > limit {
		files = files[:limit]
		last := files[len(files)-1]
		next = domain.EncodeCursor(last.CreatedAt, last.ID)
	}
	return files, next, nil
}

// SoftDeleteFile moves a file to the recycle bin. Repeated calls are
// idempotent and return the already-deleted file.
func (s *Store) SoftDeleteFile(ctx context.Context, id, owner uuid.UUID, admin bool, now time.Time) (domain.File, error) {
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return domain.File{}, fmt.Errorf("begin soft delete: %w", err)
	}
	defer func() { _ = tx.Rollback(context.WithoutCancel(ctx)) }()

	f, err := lockFile(ctx, tx, id)
	if err != nil {
		return domain.File{}, err
	}
	if !admin && f.OwnerID != owner {
		return domain.File{}, domain.ErrForbidden
	}
	if f.DeletedAt == nil {
		deletedAt := now.UTC()
		if _, err := tx.Exec(ctx, `UPDATE files SET deleted_at = $2 WHERE id = $1`, id, deletedAt); err != nil {
			return domain.File{}, fmt.Errorf("soft delete file: %w", err)
		}
		f.DeletedAt = &deletedAt
	}
	if err := tx.Commit(ctx); err != nil {
		return domain.File{}, fmt.Errorf("commit soft delete: %w", err)
	}
	return f, nil
}

// RestoreFile removes a file from the recycle bin.
func (s *Store) RestoreFile(ctx context.Context, id, owner uuid.UUID, admin bool) (domain.File, error) {
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return domain.File{}, fmt.Errorf("begin restore: %w", err)
	}
	defer func() { _ = tx.Rollback(context.WithoutCancel(ctx)) }()

	f, err := lockFile(ctx, tx, id)
	if err != nil {
		return domain.File{}, err
	}
	if !admin && f.OwnerID != owner {
		return domain.File{}, domain.ErrForbidden
	}
	if f.DeletedAt != nil {
		if _, err := tx.Exec(ctx, `UPDATE files SET deleted_at = NULL WHERE id = $1`, id); err != nil {
			return domain.File{}, fmt.Errorf("restore file: %w", err)
		}
		f.DeletedAt = nil
	}
	if err := tx.Commit(ctx); err != nil {
		return domain.File{}, fmt.Errorf("commit restore: %w", err)
	}
	return f, nil
}

// PurgeFile permanently removes a file (from the recycle bin or active),
// decrementing the blob reference count. It reports whether the blob became
// unreferenced and should be deleted from the blob store.
func (s *Store) PurgeFile(ctx context.Context, id, owner uuid.UUID, admin bool) (domain.File, bool, error) {
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return domain.File{}, false, fmt.Errorf("begin purge file: %w", err)
	}
	defer func() { _ = tx.Rollback(context.WithoutCancel(ctx)) }()

	f, err := lockFile(ctx, tx, id)
	if err != nil {
		return domain.File{}, false, err
	}
	if !admin && f.OwnerID != owner {
		return domain.File{}, false, domain.ErrForbidden
	}
	if _, err := tx.Exec(ctx, `DELETE FROM files WHERE id = $1`, id); err != nil {
		return domain.File{}, false, fmt.Errorf("delete file: %w", err)
	}
	var refCount int
	if err := tx.QueryRow(ctx, `UPDATE blobs SET ref_count = ref_count - 1 WHERE hash = $1 RETURNING ref_count`, f.Hash[:]).Scan(&refCount); err != nil {
		return domain.File{}, false, fmt.Errorf("decrement blob refcount: %w", err)
	}
	orphaned := refCount <= 0
	if orphaned {
		if _, err := tx.Exec(ctx, `DELETE FROM blobs WHERE hash = $1 AND ref_count <= 0`, f.Hash[:]); err != nil {
			return domain.File{}, false, fmt.Errorf("delete unreferenced blob row: %w", err)
		}
	}
	if err := tx.Commit(ctx); err != nil {
		return domain.File{}, false, fmt.Errorf("commit purge file: %w", err)
	}
	return f, orphaned, nil
}

func lockFile(ctx context.Context, tx pgx.Tx, id uuid.UUID) (domain.File, error) {
	row := tx.QueryRow(ctx, `SELECT `+fileColumns+` FROM files WHERE id = $1 FOR UPDATE`, id)
	f, err := scanFile(row)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return domain.File{}, domain.ErrNotFound
		}
		return domain.File{}, fmt.Errorf("lock file: %w", err)
	}
	return f, nil
}

// ListExpiredDeleted returns recycle-bin entries deleted before cutoff.
func (s *Store) ListExpiredDeleted(ctx context.Context, cutoff time.Time, limit int) ([]domain.File, error) {
	if limit <= 0 || limit > 10000 {
		limit = 1000
	}
	rows, err := s.pool.Query(ctx, `SELECT `+fileColumns+` FROM files
		WHERE deleted_at IS NOT NULL AND deleted_at < $1
		ORDER BY deleted_at LIMIT $2`, cutoff, limit)
	if err != nil {
		return nil, fmt.Errorf("list expired trash: %w", err)
	}
	defer rows.Close()
	out := make([]domain.File, 0, limit)
	for rows.Next() {
		f, err := scanFile(rows)
		if err != nil {
			return nil, fmt.Errorf("scan expired trash: %w", err)
		}
		out = append(out, f)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("list expired trash: %w", err)
	}
	return out, nil
}

// OwnerUsage returns the number of active files and their total plaintext
// bytes for an owner.
func (s *Store) OwnerUsage(ctx context.Context, owner uuid.UUID) (files int64, bytes int64, err error) {
	err = s.pool.QueryRow(ctx, `SELECT count(*), COALESCE(sum(size_bytes), 0)
		FROM files WHERE owner_id = $1 AND deleted_at IS NULL`, owner).Scan(&files, &bytes)
	if err != nil {
		return 0, 0, fmt.Errorf("owner usage: %w", err)
	}
	return files, bytes, nil
}

// BlobExists reports whether a blob row exists.
func (s *Store) BlobExists(ctx context.Context, hash [32]byte) (bool, error) {
	var exists bool
	if err := s.pool.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM blobs WHERE hash = $1)`, hash[:]).Scan(&exists); err != nil {
		return false, fmt.Errorf("check blob: %w", err)
	}
	return exists, nil
}

// GetBlob fetches blob metadata.
func (s *Store) GetBlob(ctx context.Context, hash [32]byte) (domain.Blob, error) {
	var (
		b     domain.Blob
		raw   []byte
		codec int16
	)
	err := s.pool.QueryRow(ctx, `SELECT hash, size_bytes, stored_bytes, codec, ref_count, created_at
		FROM blobs WHERE hash = $1`, hash[:]).Scan(&raw, &b.Size, &b.StoredSize, &codec, &b.RefCount, &b.CreatedAt)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return domain.Blob{}, domain.ErrNotFound
		}
		return domain.Blob{}, fmt.Errorf("get blob: %w", err)
	}
	copy(b.Hash[:], raw)
	if codec < 0 || codec > int16(blob.CodecZstd) {
		return domain.Blob{}, fmt.Errorf("invalid blob codec %d for %s", codec, blob.HashHex(hash))
	}
	b.Codec = blob.Codec(uint8(codec))
	return b, nil
}

// DeleteBlobRow removes an unreferenced blob metadata row.
func (s *Store) DeleteBlobRow(ctx context.Context, hash [32]byte) (bool, error) {
	tag, err := s.pool.Exec(ctx, `DELETE FROM blobs WHERE hash = $1 AND ref_count = 0`, hash[:])
	if err != nil {
		return false, fmt.Errorf("delete blob row: %w", err)
	}
	return tag.RowsAffected() > 0, nil
}

// ListUnreferencedBlobs returns hashes of blobs with no references created
// before olderThan, limited to limit rows.
func (s *Store) ListUnreferencedBlobs(ctx context.Context, olderThan time.Time, limit int) ([][32]byte, error) {
	if limit <= 0 || limit > 10000 {
		limit = 1000
	}
	rows, err := s.pool.Query(ctx, `SELECT hash FROM blobs WHERE ref_count = 0 AND created_at < $1 ORDER BY created_at LIMIT $2`, olderThan, limit)
	if err != nil {
		return nil, fmt.Errorf("list unreferenced blobs: %w", err)
	}
	defer rows.Close()
	out := make([][32]byte, 0, limit)
	for rows.Next() {
		var raw []byte
		if err := rows.Scan(&raw); err != nil {
			return nil, fmt.Errorf("scan blob hash: %w", err)
		}
		var h [32]byte
		copy(h[:], raw)
		out = append(out, h)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("list unreferenced blobs: %w", err)
	}
	return out, nil
}

// RecordAudit appends an audit event.
func (s *Store) RecordAudit(ctx context.Context, ev domain.AuditEvent) error {
	var (
		actor  *uuid.UUID
		fileID *uuid.UUID
		hash   []byte
	)
	if ev.ActorKeyID != uuid.Nil {
		actor = &ev.ActorKeyID
	}
	if ev.FileID != uuid.Nil {
		fileID = &ev.FileID
	}
	if ev.Hash != nil {
		hash = ev.Hash[:]
	}
	_, err := s.pool.Exec(ctx, `INSERT INTO audit_events
		(actor_key_id, action, outcome, file_id, blob_hash, size_bytes, request_id, remote_addr)
		VALUES ($1, $2, $3, $4, $5, $6, $7, $8)`,
		actor, ev.Action, ev.Outcome, fileID, hash, ev.Size, ev.RequestID, ev.RemoteAddr)
	if err != nil {
		return fmt.Errorf("record audit event: %w", err)
	}
	return nil
}

// ListAudit returns audit events newest first, filtered by q.
func (s *Store) ListAudit(ctx context.Context, q domain.AuditQuery) ([]domain.AuditEvent, error) {
	limit := q.Limit
	if limit <= 0 || limit > 1000 {
		limit = 100
	}
	var actorParam, fileParam *uuid.UUID
	if q.ActorKeyID != uuid.Nil {
		actorParam = &q.ActorKeyID
	}
	if q.FileID != uuid.Nil {
		fileParam = &q.FileID
	}
	var hashParam []byte
	if q.Hash != nil {
		hashParam = q.Hash[:]
	}
	rows, err := s.pool.Query(ctx, `SELECT id, created_at,
			COALESCE(actor_key_id::text, ''), action, outcome,
			COALESCE(file_id::text, ''), blob_hash, size_bytes,
			COALESCE(request_id, ''), COALESCE(remote_addr, '')
		FROM audit_events
		WHERE ($1::timestamptz IS NULL OR created_at >= $1)
		  AND ($2::timestamptz IS NULL OR created_at < $2)
		  AND ($3::text = '' OR action = $3)
		  AND ($4::uuid IS NULL OR actor_key_id = $4)
		  AND ($5::uuid IS NULL OR file_id = $5)
		  AND ($6::bytea IS NULL OR blob_hash = $6)
		ORDER BY created_at DESC, id DESC
		LIMIT $7`, q.After, q.Before, q.Action, actorParam, fileParam, hashParam, limit)
	if err != nil {
		return nil, fmt.Errorf("list audit events: %w", err)
	}
	defer rows.Close()
	out := make([]domain.AuditEvent, 0, limit)
	for rows.Next() {
		var (
			ev        domain.AuditEvent
			actorRaw  string
			fileRaw   string
			hashBytes []byte
		)
		if err := rows.Scan(&ev.ID, &ev.CreatedAt, &actorRaw, &ev.Action, &ev.Outcome,
			&fileRaw, &hashBytes, &ev.Size, &ev.RequestID, &ev.RemoteAddr); err != nil {
			return nil, fmt.Errorf("scan audit event: %w", err)
		}
		if actorRaw != "" {
			id, err := uuid.Parse(actorRaw)
			if err != nil {
				return nil, fmt.Errorf("parse audit actor: %w", err)
			}
			ev.ActorKeyID = id
		}
		if fileRaw != "" {
			id, err := uuid.Parse(fileRaw)
			if err != nil {
				return nil, fmt.Errorf("parse audit file id: %w", err)
			}
			ev.FileID = id
		}
		if len(hashBytes) == 32 {
			var h [32]byte
			copy(h[:], hashBytes)
			ev.Hash = &h
		}
		out = append(out, ev)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("list audit events: %w", err)
	}
	return out, nil
}

// PruneAudit deletes audit events older than cutoff.
func (s *Store) PruneAudit(ctx context.Context, cutoff time.Time) (int64, error) {
	tag, err := s.pool.Exec(ctx, `DELETE FROM audit_events WHERE created_at < $1`, cutoff)
	if err != nil {
		return 0, fmt.Errorf("prune audit events: %w", err)
	}
	return tag.RowsAffected(), nil
}

// CreateShare inserts a signed share link record.
func (s *Store) CreateShare(ctx context.Context, share domain.Share) error {
	_, err := s.pool.Exec(ctx, `INSERT INTO shares
		(id, file_id, owner_id, token_hash, token_prefix, expires_at, max_downloads, created_at)
		VALUES ($1, $2, $3, $4, $5, $6, $7, $8)`,
		share.ID, share.FileID, share.OwnerID, shareTokenHash(share), share.TokenPrefix,
		share.ExpiresAt, share.MaxDownloads, share.CreatedAt)
	if err != nil {
		return fmt.Errorf("insert share: %w", err)
	}
	return nil
}

// shareTokenHash is set by the service on the in-memory Share via TokenHash.
// The database never stores the plaintext token.
func shareTokenHash(share domain.Share) []byte { return share.TokenHash[:] }

// ListShares returns shares visible to owner (all when all is true), optionally
// filtered by file.
func (s *Store) ListShares(ctx context.Context, owner uuid.UUID, all bool, fileID *uuid.UUID, limit int) ([]domain.Share, error) {
	if limit <= 0 || limit > 1000 {
		limit = 100
	}
	rows, err := s.pool.Query(ctx, `SELECT `+shareColumns+` FROM shares
		WHERE ($1::boolean OR owner_id = $2)
		  AND ($3::uuid IS NULL OR file_id = $3)
		ORDER BY created_at DESC, id DESC LIMIT $4`, all, owner, fileID, limit)
	if err != nil {
		return nil, fmt.Errorf("list shares: %w", err)
	}
	defer rows.Close()
	out := make([]domain.Share, 0, limit)
	for rows.Next() {
		share, err := scanShare(rows)
		if err != nil {
			return nil, fmt.Errorf("scan share: %w", err)
		}
		out = append(out, share)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("list shares: %w", err)
	}
	return out, nil
}

// RevokeShare marks a share as revoked after an ownership check.
func (s *Store) RevokeShare(ctx context.Context, id, owner uuid.UUID, admin bool, now time.Time) (domain.Share, error) {
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return domain.Share{}, fmt.Errorf("begin revoke share: %w", err)
	}
	defer func() { _ = tx.Rollback(context.WithoutCancel(ctx)) }()
	share, err := scanShare(tx.QueryRow(ctx, `SELECT `+shareColumns+` FROM shares WHERE id = $1 FOR UPDATE`, id))
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return domain.Share{}, domain.ErrNotFound
		}
		return domain.Share{}, fmt.Errorf("lock share: %w", err)
	}
	if !admin && share.OwnerID != owner {
		return domain.Share{}, domain.ErrForbidden
	}
	if share.RevokedAt == nil {
		revoked := now.UTC()
		if _, err := tx.Exec(ctx, `UPDATE shares SET revoked_at = $2 WHERE id = $1`, id, revoked); err != nil {
			return domain.Share{}, fmt.Errorf("revoke share: %w", err)
		}
		share.RevokedAt = &revoked
	}
	if err := tx.Commit(ctx); err != nil {
		return domain.Share{}, fmt.Errorf("commit revoke share: %w", err)
	}
	return share, nil
}

// GetShareByTokenHash resolves a share token hash to its share and file. Files
// in the recycle bin are not returned.
func (s *Store) GetShareByTokenHash(ctx context.Context, hash [32]byte) (domain.Share, domain.File, error) {
	row := s.pool.QueryRow(ctx, `SELECT
			s.id, s.file_id, s.owner_id, s.token_prefix, s.expires_at, s.max_downloads,
			s.download_count, s.created_at, s.revoked_at,
			f.id, f.owner_id, f.name, f.content_type, f.size_bytes, f.blob_hash, f.created_at, f.deleted_at
		FROM shares s JOIN files f ON f.id = s.file_id
		WHERE s.token_hash = $1 AND f.deleted_at IS NULL`, hash[:])
	var (
		share     domain.Share
		file      domain.File
		expires   *time.Time
		revoked   *time.Time
		hashBytes []byte
	)
	err := row.Scan(&share.ID, &share.FileID, &share.OwnerID, &share.TokenPrefix,
		&expires, &share.MaxDownloads, &share.DownloadCount, &share.CreatedAt, &revoked,
		&file.ID, &file.OwnerID, &file.Name, &file.ContentType, &file.Size, &hashBytes, &file.CreatedAt, &file.DeletedAt)
	if err == nil {
		copy(file.Hash[:], hashBytes)
	}
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return domain.Share{}, domain.File{}, domain.ErrNotFound
		}
		return domain.Share{}, domain.File{}, fmt.Errorf("get share: %w", err)
	}
	share.ExpiresAt = expires
	share.RevokedAt = revoked
	return share, file, nil
}

// ConsumeShareDownload atomically validates and increments a share's download
// counter. It returns false when the share is expired, revoked or exhausted.
func (s *Store) ConsumeShareDownload(ctx context.Context, id uuid.UUID, now time.Time) (bool, error) {
	tag, err := s.pool.Exec(ctx, `UPDATE shares SET download_count = download_count + 1
		WHERE id = $1
		  AND revoked_at IS NULL
		  AND (expires_at IS NULL OR expires_at > $2)
		  AND (max_downloads = 0 OR download_count < max_downloads)`, id, now.UTC())
	if err != nil {
		return false, fmt.Errorf("consume share download: %w", err)
	}
	return tag.RowsAffected() > 0, nil
}

const shareColumns = `id, file_id, owner_id, token_prefix, expires_at, max_downloads, download_count, created_at, revoked_at`

func scanShare(row scanner) (domain.Share, error) {
	var (
		share   domain.Share
		expires *time.Time
		revoked *time.Time
	)
	if err := row.Scan(&share.ID, &share.FileID, &share.OwnerID, &share.TokenPrefix,
		&expires, &share.MaxDownloads, &share.DownloadCount, &share.CreatedAt, &revoked); err != nil {
		return domain.Share{}, err
	}
	share.ExpiresAt = expires
	share.RevokedAt = revoked
	return share, nil
}

// gcLeaseKey is the advisory lock key that serialises GC across instances.
const gcLeaseKey int64 = 0x1230_0002

// TryGCLease attempts to acquire the cross-instance garbage collection lease.
// The returned release function must be called when GC finishes.
func (s *Store) TryGCLease(ctx context.Context) (func(), bool, error) {
	conn, err := s.pool.Acquire(ctx)
	if err != nil {
		return nil, false, fmt.Errorf("acquire gc lease connection: %w", err)
	}
	var locked bool
	if err := conn.QueryRow(ctx, "SELECT pg_try_advisory_lock($1)", gcLeaseKey).Scan(&locked); err != nil {
		conn.Release()
		return nil, false, fmt.Errorf("acquire gc lease: %w", err)
	}
	if !locked {
		conn.Release()
		return nil, false, nil
	}
	release := func() {
		unlockCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
		defer cancel()
		_, _ = conn.Exec(unlockCtx, "SELECT pg_advisory_unlock($1)", gcLeaseKey)
		conn.Release()
	}
	return release, true, nil
}

// StorageStats returns the total stored (on-disk) size of all blobs.
func (s *Store) StorageStats(ctx context.Context) (int64, error) {
	var total int64
	if err := s.pool.QueryRow(ctx, `SELECT COALESCE(sum(stored_bytes), 0) FROM blobs`).Scan(&total); err != nil {
		return 0, fmt.Errorf("storage stats: %w", err)
	}
	return total, nil
}

// Stats aggregates database-level counters for metrics and admin commands.
type Stats struct {
	ActiveFiles  int64
	DeletedFiles int64
	BlobRows     int64
	BlobBytes    int64
	StoredSize   int64
}

// Stats returns aggregate counts.
func (s *Store) Stats(ctx context.Context) (Stats, error) {
	var st Stats
	err := s.pool.QueryRow(ctx, `SELECT
		(SELECT count(*) FROM files WHERE deleted_at IS NULL),
		(SELECT count(*) FROM files WHERE deleted_at IS NOT NULL),
		(SELECT count(*) FROM blobs),
		(SELECT COALESCE(sum(size_bytes), 0) FROM blobs),
		(SELECT COALESCE(sum(stored_bytes), 0) FROM blobs)`).
		Scan(&st.ActiveFiles, &st.DeletedFiles, &st.BlobRows, &st.BlobBytes, &st.StoredSize)
	if err != nil {
		return Stats{}, fmt.Errorf("stats: %w", err)
	}
	return st, nil
}

func scanFile(row scanner) (domain.File, error) {
	var (
		f       domain.File
		hash    []byte
		deleted *time.Time
	)
	if err := row.Scan(&f.ID, &f.OwnerID, &f.Name, &f.ContentType, &f.Size, &hash, &f.CreatedAt, &deleted); err != nil {
		return domain.File{}, err
	}
	copy(f.Hash[:], hash)
	f.DeletedAt = deleted
	return f, nil
}
