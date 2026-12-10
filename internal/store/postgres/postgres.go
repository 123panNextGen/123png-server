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

const keyRecordColumns = `k.id, k.user_id, u.username, u.is_admin, u.status,
	k.name, k.key_hash, k.key_prefix, k.scopes, k.created_at, k.expires_at, k.revoked_at`

// FindAPIKey implements auth.Store.
func (s *Store) FindAPIKey(ctx context.Context, hash [32]byte) (auth.Key, error) {
	row := s.pool.QueryRow(ctx, `SELECT `+keyRecordColumns+`
		FROM api_keys k JOIN users u ON u.id = k.user_id
		WHERE k.key_hash = $1`, hash[:])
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
	_, err := s.pool.Exec(ctx, `INSERT INTO api_keys (id, user_id, name, key_hash, key_prefix, scopes, created_at, expires_at)
		VALUES ($1, $2, $3, $4, $5, $6, $7, $8)`,
		key.ID, key.UserID, key.Name, key.Hash[:], key.Prefix, scopes, key.CreatedAt, key.ExpiresAt)
	if err != nil {
		return fmt.Errorf("insert api key: %w", err)
	}
	return nil
}

// ListAPIKeys returns all keys, newest first.
func (s *Store) ListAPIKeys(ctx context.Context) ([]auth.Key, error) {
	rows, err := s.pool.Query(ctx, `SELECT `+keyRecordColumns+`
		FROM api_keys k JOIN users u ON u.id = k.user_id
		ORDER BY k.created_at DESC`)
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
		status  string
		expires *time.Time
		revoked *time.Time
	)
	if err := row.Scan(&k.ID, &k.UserID, &k.Username, &k.IsAdmin, &status,
		&k.Name, &hash, &k.Prefix, &scopes, &k.CreatedAt, &expires, &revoked); err != nil {
		return auth.Key{}, err
	}
	copy(k.Hash[:], hash)
	for _, sc := range scopes {
		k.Scopes = append(k.Scopes, auth.Scope(sc))
	}
	k.UserStatus = domain.UserStatus(status)
	k.ExpiresAt = expires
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

// ListBlobsAfter returns blob metadata rows ordered by hash, starting strictly
// after the optional cursor. It is used for database-to-disk verification.
func (s *Store) ListBlobsAfter(ctx context.Context, after *[32]byte, limit int) ([]domain.Blob, error) {
	if limit <= 0 || limit > 1000 {
		limit = 1000
	}
	var cursor []byte
	if after != nil {
		cursor = after[:]
	}
	rows, err := s.pool.Query(ctx, `SELECT hash, size_bytes, stored_bytes, codec, ref_count, created_at
		FROM blobs WHERE ($1::bytea IS NULL OR hash > $1::bytea)
		ORDER BY hash LIMIT $2`, cursor, limit)
	if err != nil {
		return nil, fmt.Errorf("list blobs after: %w", err)
	}
	defer rows.Close()
	out := make([]domain.Blob, 0, limit)
	for rows.Next() {
		var (
			b     domain.Blob
			raw   []byte
			codec int16
		)
		if err := rows.Scan(&raw, &b.Size, &b.StoredSize, &codec, &b.RefCount, &b.CreatedAt); err != nil {
			return nil, fmt.Errorf("scan blob row: %w", err)
		}
		if codec < 0 || codec > int16(blob.CodecZstd) {
			return nil, fmt.Errorf("invalid blob codec %d", codec)
		}
		copy(b.Hash[:], raw)
		b.Codec = blob.Codec(uint8(codec))
		out = append(out, b)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("list blobs after: %w", err)
	}
	return out, nil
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
		actor     *uuid.UUID
		actorUser *uuid.UUID
		fileID    *uuid.UUID
		hash      []byte
	)
	if ev.ActorKeyID != uuid.Nil {
		actor = &ev.ActorKeyID
	}
	if ev.ActorUserID != uuid.Nil {
		actorUser = &ev.ActorUserID
	}
	if ev.FileID != uuid.Nil {
		fileID = &ev.FileID
	}
	if ev.Hash != nil {
		hash = ev.Hash[:]
	}
	_, err := s.pool.Exec(ctx, `INSERT INTO audit_events
		(actor_key_id, actor_user_id, action, outcome, file_id, blob_hash, size_bytes, request_id, remote_addr)
		VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9)`,
		actor, actorUser, ev.Action, ev.Outcome, fileID, hash, ev.Size, ev.RequestID, ev.RemoteAddr)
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
	var actorParam, userParam, fileParam *uuid.UUID
	if q.ActorKeyID != uuid.Nil {
		actorParam = &q.ActorKeyID
	}
	if q.ActorUserID != uuid.Nil {
		userParam = &q.ActorUserID
	}
	if q.FileID != uuid.Nil {
		fileParam = &q.FileID
	}
	var hashParam []byte
	if q.Hash != nil {
		hashParam = q.Hash[:]
	}
	rows, err := s.pool.Query(ctx, `SELECT id, created_at,
			COALESCE(actor_key_id::text, ''), COALESCE(actor_user_id::text, ''), action, outcome,
			COALESCE(file_id::text, ''), blob_hash, size_bytes,
			COALESCE(request_id, ''), COALESCE(remote_addr, '')
		FROM audit_events
		WHERE ($1::timestamptz IS NULL OR created_at >= $1)
		  AND ($2::timestamptz IS NULL OR created_at < $2)
		  AND ($3::text = '' OR action = $3)
		  AND ($4::uuid IS NULL OR actor_key_id = $4)
		  AND ($5::uuid IS NULL OR actor_user_id = $5)
		  AND ($6::uuid IS NULL OR file_id = $6)
		  AND ($7::bytea IS NULL OR blob_hash = $7)
		ORDER BY created_at DESC, id DESC
		LIMIT $8`, q.After, q.Before, q.Action, actorParam, userParam, fileParam, hashParam, limit)
	if err != nil {
		return nil, fmt.Errorf("list audit events: %w", err)
	}
	defer rows.Close()
	out := make([]domain.AuditEvent, 0, limit)
	for rows.Next() {
		var (
			ev           domain.AuditEvent
			actorRaw     string
			actorUserRaw string
			fileRaw      string
			hashBytes    []byte
		)
		if err := rows.Scan(&ev.ID, &ev.CreatedAt, &actorRaw, &actorUserRaw, &ev.Action, &ev.Outcome,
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
		if actorUserRaw != "" {
			id, err := uuid.Parse(actorUserRaw)
			if err != nil {
				return nil, fmt.Errorf("parse audit user: %w", err)
			}
			ev.ActorUserID = id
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

// ---- users ----

const userColumns = `id, username, email, is_admin, status, created_at, updated_at, last_login_at`

// CreateUser inserts a user. passwordHash may be empty for machine accounts.
func (s *Store) CreateUser(ctx context.Context, user domain.User, passwordHash string) error {
	var email *string
	if user.Email != nil {
		email = user.Email
	}
	var hash any
	if passwordHash != "" {
		hash = passwordHash
	}
	_, err := s.pool.Exec(ctx, `INSERT INTO users
		(id, username, email, password_hash, is_admin, status, created_at, updated_at)
		VALUES ($1, $2, $3, $4, $5, $6, $7, $7)`,
		user.ID, user.Username, email, hash, user.IsAdmin, string(user.Status), user.CreatedAt)
	if err != nil {
		var pgErr *pgconn.PgError
		if errors.As(err, &pgErr) && pgErr.Code == "23505" {
			return fmt.Errorf("%w: username or email already exists", domain.ErrConflict)
		}
		return fmt.Errorf("insert user: %w", err)
	}
	return nil
}

// FindUserByLogin resolves a username or email, returning the password hash.
func (s *Store) FindUserByLogin(ctx context.Context, login string) (domain.User, string, error) {
	row := s.pool.QueryRow(ctx, `SELECT `+userColumns+`, COALESCE(password_hash, '')
		FROM users
		WHERE lower(username) = lower($1) OR (email IS NOT NULL AND lower(email) = lower($1))
		LIMIT 1`, login)
	user, hash, err := scanUserWithHash(row)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return domain.User{}, "", domain.ErrNotFound
		}
		return domain.User{}, "", fmt.Errorf("find user: %w", err)
	}
	return user, hash, nil
}

// GetUser fetches a user by id.
func (s *Store) GetUser(ctx context.Context, id uuid.UUID) (domain.User, error) {
	row := s.pool.QueryRow(ctx, `SELECT `+userColumns+` FROM users WHERE id = $1`, id)
	user, err := scanUser(row)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return domain.User{}, domain.ErrNotFound
		}
		return domain.User{}, fmt.Errorf("get user: %w", err)
	}
	return user, nil
}

// ListUsers returns users newest first.
func (s *Store) ListUsers(ctx context.Context, limit int) ([]domain.User, error) {
	if limit <= 0 || limit > 1000 {
		limit = 100
	}
	rows, err := s.pool.Query(ctx, `SELECT `+userColumns+` FROM users ORDER BY created_at DESC, id DESC LIMIT $1`, limit)
	if err != nil {
		return nil, fmt.Errorf("list users: %w", err)
	}
	defer rows.Close()
	out := make([]domain.User, 0, limit)
	for rows.Next() {
		user, err := scanUser(rows)
		if err != nil {
			return nil, fmt.Errorf("scan user: %w", err)
		}
		out = append(out, user)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("list users: %w", err)
	}
	return out, nil
}

// CountActiveAdmins returns the number of enabled administrator accounts.
func (s *Store) CountActiveAdmins(ctx context.Context) (int64, error) {
	var n int64
	if err := s.pool.QueryRow(ctx, `SELECT count(*) FROM users WHERE is_admin AND status = 'active'`).Scan(&n); err != nil {
		return 0, fmt.Errorf("count active admins: %w", err)
	}
	return n, nil
}

// UpdateUserStatus changes a user's status.
func (s *Store) UpdateUserStatus(ctx context.Context, id uuid.UUID, status domain.UserStatus, now time.Time) (domain.User, error) {
	row := s.pool.QueryRow(ctx, `UPDATE users SET status = $2, updated_at = $3 WHERE id = $1
		RETURNING `+userColumns, id, string(status), now.UTC())
	user, err := scanUser(row)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return domain.User{}, domain.ErrNotFound
		}
		return domain.User{}, fmt.Errorf("update user status: %w", err)
	}
	return user, nil
}

// UpdateUserAdmin changes a user's administrator flag.
func (s *Store) UpdateUserAdmin(ctx context.Context, id uuid.UUID, admin bool, now time.Time) (domain.User, error) {
	row := s.pool.QueryRow(ctx, `UPDATE users SET is_admin = $2, updated_at = $3 WHERE id = $1
		RETURNING `+userColumns, id, admin, now.UTC())
	user, err := scanUser(row)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return domain.User{}, domain.ErrNotFound
		}
		return domain.User{}, fmt.Errorf("update user admin: %w", err)
	}
	return user, nil
}

// SetUserPassword replaces the password hash.
func (s *Store) SetUserPassword(ctx context.Context, id uuid.UUID, passwordHash string, now time.Time) error {
	tag, err := s.pool.Exec(ctx, `UPDATE users SET password_hash = $2, updated_at = $3 WHERE id = $1`, id, passwordHash, now.UTC())
	if err != nil {
		return fmt.Errorf("set user password: %w", err)
	}
	if tag.RowsAffected() == 0 {
		return domain.ErrNotFound
	}
	return nil
}

// UpdateLastLogin records a successful login.
func (s *Store) UpdateLastLogin(ctx context.Context, id uuid.UUID, at time.Time) error {
	if _, err := s.pool.Exec(ctx, `UPDATE users SET last_login_at = $2, updated_at = $2 WHERE id = $1`, id, at.UTC()); err != nil {
		return fmt.Errorf("update last login: %w", err)
	}
	return nil
}

func scanUser(row scanner) (domain.User, error) {
	var (
		user   domain.User
		email  *string
		status string
		last   *time.Time
	)
	if err := row.Scan(&user.ID, &user.Username, &email, &user.IsAdmin, &status,
		&user.CreatedAt, &user.UpdatedAt, &last); err != nil {
		return domain.User{}, err
	}
	user.Email = email
	user.Status = domain.UserStatus(status)
	user.LastLoginAt = last
	return user, nil
}

func scanUserWithHash(row scanner) (domain.User, string, error) {
	var (
		user   domain.User
		email  *string
		status string
		hash   string
		last   *time.Time
	)
	if err := row.Scan(&user.ID, &user.Username, &email, &user.IsAdmin, &status,
		&user.CreatedAt, &user.UpdatedAt, &last, &hash); err != nil {
		return domain.User{}, "", err
	}
	user.Email = email
	user.Status = domain.UserStatus(status)
	user.LastLoginAt = last
	return user, hash, nil
}

// ---- sessions ----

// CreateSession inserts a login session.
func (s *Store) CreateSession(ctx context.Context, session domain.Session) error {
	// Opportunistically prune this user's expired/revoked sessions on login so
	// the table stays bounded without a global cleanup job.
	_, err := s.pool.Exec(ctx, `WITH pruned AS (
			DELETE FROM sessions
			WHERE user_id = $2 AND (expires_at < now() OR revoked_at IS NOT NULL)
		)
		INSERT INTO sessions (id, user_id, token_hash, token_prefix, created_at, expires_at, last_seen_at, user_agent, remote_addr)
		VALUES ($1, $2, $3, $4, $5, $6, $7, NULLIF($8, ''), NULLIF($9, ''))`,
		session.ID, session.UserID, session.TokenHash[:], session.TokenPrefix,
		session.CreatedAt.UTC(), session.ExpiresAt.UTC(), session.LastSeenAt,
		session.UserAgent, session.RemoteAddr)
	if err != nil {
		return fmt.Errorf("insert session: %w", err)
	}
	return nil
}

// FindSessionByHash resolves a session and its user.
func (s *Store) FindSessionByHash(ctx context.Context, hash [32]byte) (domain.Session, domain.User, error) {
	row := s.pool.QueryRow(ctx, `SELECT
			s.id, s.user_id, s.token_prefix, s.created_at, s.expires_at, s.last_seen_at, s.revoked_at,
			COALESCE(s.user_agent, ''), COALESCE(s.remote_addr, ''),
			u.id, u.username, u.email, u.is_admin, u.status, u.created_at, u.updated_at, u.last_login_at
		FROM sessions s JOIN users u ON u.id = s.user_id
		WHERE s.token_hash = $1`, hash[:])
	var (
		session domain.Session
		user    domain.User
		email   *string
		status  string
		last    *time.Time
	)
	err := row.Scan(&session.ID, &session.UserID, &session.TokenPrefix, &session.CreatedAt,
		&session.ExpiresAt, &session.LastSeenAt, &session.RevokedAt,
		&session.UserAgent, &session.RemoteAddr,
		&user.ID, &user.Username, &email, &user.IsAdmin, &status,
		&user.CreatedAt, &user.UpdatedAt, &last)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return domain.Session{}, domain.User{}, domain.ErrNotFound
		}
		return domain.Session{}, domain.User{}, fmt.Errorf("find session: %w", err)
	}
	user.Email = email
	user.Status = domain.UserStatus(status)
	user.LastLoginAt = last
	return session, user, nil
}

// RevokeSession marks a session as revoked.
func (s *Store) RevokeSession(ctx context.Context, id uuid.UUID, now time.Time) (bool, error) {
	tag, err := s.pool.Exec(ctx, `UPDATE sessions SET revoked_at = $2 WHERE id = $1 AND revoked_at IS NULL`, id, now.UTC())
	if err != nil {
		return false, fmt.Errorf("revoke session: %w", err)
	}
	return tag.RowsAffected() > 0, nil
}

// RevokeSessionForUser revokes a session only when it belongs to userID.
func (s *Store) RevokeSessionForUser(ctx context.Context, id, userID uuid.UUID, now time.Time) (bool, error) {
	tag, err := s.pool.Exec(ctx, `UPDATE sessions SET revoked_at = $3
		WHERE id = $1 AND user_id = $2 AND revoked_at IS NULL`, id, userID, now.UTC())
	if err != nil {
		return false, fmt.Errorf("revoke user session: %w", err)
	}
	return tag.RowsAffected() > 0, nil
}

// RevokeOtherSessions revokes all of a user's active sessions except keepID.
// A nil keepID (uuid.Nil) revokes all active sessions.
func (s *Store) RevokeOtherSessions(ctx context.Context, userID, keepID uuid.UUID, now time.Time) (int64, error) {
	tag, err := s.pool.Exec(ctx, `UPDATE sessions SET revoked_at = $3
		WHERE user_id = $1 AND revoked_at IS NULL
		  AND ($2::uuid IS NULL OR id <> $2)`,
		userID, nullableUUID(keepID), now.UTC())
	if err != nil {
		return 0, fmt.Errorf("revoke other sessions: %w", err)
	}
	return tag.RowsAffected(), nil
}

func nullableUUID(id uuid.UUID) any {
	if id == uuid.Nil {
		return nil
	}
	return id
}

// ListSessions returns a user's active sessions, newest login first.
func (s *Store) ListSessions(ctx context.Context, userID uuid.UUID, now time.Time, limit int) ([]domain.Session, error) {
	if limit <= 0 || limit > 1000 {
		limit = 100
	}
	rows, err := s.pool.Query(ctx, `SELECT id, user_id, token_prefix, created_at, expires_at,
			last_seen_at, revoked_at, COALESCE(user_agent, ''), COALESCE(remote_addr, '')
		FROM sessions
		WHERE user_id = $1 AND revoked_at IS NULL AND expires_at > $2
		ORDER BY created_at DESC, id DESC LIMIT $3`, userID, now.UTC(), limit)
	if err != nil {
		return nil, fmt.Errorf("list sessions: %w", err)
	}
	defer rows.Close()
	out := make([]domain.Session, 0, limit)
	for rows.Next() {
		var session domain.Session
		if err := rows.Scan(&session.ID, &session.UserID, &session.TokenPrefix,
			&session.CreatedAt, &session.ExpiresAt, &session.LastSeenAt, &session.RevokedAt,
			&session.UserAgent, &session.RemoteAddr); err != nil {
			return nil, fmt.Errorf("scan session: %w", err)
		}
		out = append(out, session)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("list sessions: %w", err)
	}
	return out, nil
}

// RevokeUserSessions revokes every active session of a user.
func (s *Store) RevokeUserSessions(ctx context.Context, userID uuid.UUID, now time.Time) (int64, error) {
	tag, err := s.pool.Exec(ctx, `UPDATE sessions SET revoked_at = $2 WHERE user_id = $1 AND revoked_at IS NULL`, userID, now.UTC())
	if err != nil {
		return 0, fmt.Errorf("revoke user sessions: %w", err)
	}
	return tag.RowsAffected(), nil
}

// ListAPIKeysByUser lists a user's API keys.
func (s *Store) ListAPIKeysByUser(ctx context.Context, userID uuid.UUID) ([]auth.Key, error) {
	rows, err := s.pool.Query(ctx, `SELECT `+keyRecordColumns+`
		FROM api_keys k JOIN users u ON u.id = k.user_id
		WHERE k.user_id = $1 ORDER BY k.created_at DESC`, userID)
	if err != nil {
		return nil, fmt.Errorf("list user api keys: %w", err)
	}
	defer rows.Close()
	out := make([]auth.Key, 0, 8)
	for rows.Next() {
		key, err := scanAPIKey(rows)
		if err != nil {
			return nil, fmt.Errorf("scan user api key: %w", err)
		}
		out = append(out, key)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("list user api keys: %w", err)
	}
	return out, nil
}

// GetAPIKeyForUser loads a key owned by userID.
func (s *Store) GetAPIKeyForUser(ctx context.Context, id, userID uuid.UUID) (auth.Key, error) {
	row := s.pool.QueryRow(ctx, `SELECT `+keyRecordColumns+`
		FROM api_keys k JOIN users u ON u.id = k.user_id
		WHERE k.id = $1 AND k.user_id = $2`, id, userID)
	key, err := scanAPIKey(row)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return auth.Key{}, domain.ErrNotFound
		}
		return auth.Key{}, fmt.Errorf("get user api key: %w", err)
	}
	return key, nil
}

// RotateAPIKeyForUser atomically inserts key and revokes oldID. It returns the
// revoked key's hash so callers can evict it from the auth cache.
func (s *Store) RotateAPIKeyForUser(ctx context.Context, oldID, userID uuid.UUID, key auth.Key, now time.Time) ([32]byte, error) {
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return [32]byte{}, fmt.Errorf("begin rotate api key: %w", err)
	}
	defer func() { _ = tx.Rollback(ctx) }()
	var oldHash []byte
	err = tx.QueryRow(ctx, `UPDATE api_keys SET revoked_at = $3
		WHERE id = $1 AND user_id = $2 AND revoked_at IS NULL
		RETURNING key_hash`, oldID, userID, now).Scan(&oldHash)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return [32]byte{}, domain.ErrNotFound
		}
		return [32]byte{}, fmt.Errorf("revoke old api key: %w", err)
	}
	scopes := make([]string, 0, len(key.Scopes))
	for _, sc := range key.Scopes {
		scopes = append(scopes, string(sc))
	}
	if _, err := tx.Exec(ctx, `INSERT INTO api_keys (id, user_id, name, key_hash, key_prefix, scopes, created_at, expires_at)
		VALUES ($1, $2, $3, $4, $5, $6, $7, $8)`,
		key.ID, key.UserID, key.Name, key.Hash[:], key.Prefix, scopes, key.CreatedAt, key.ExpiresAt); err != nil {
		return [32]byte{}, fmt.Errorf("insert rotated api key: %w", err)
	}
	if err := tx.Commit(ctx); err != nil {
		return [32]byte{}, fmt.Errorf("commit rotate api key: %w", err)
	}
	var out [32]byte
	copy(out[:], oldHash)
	return out, nil
}

// RevokeAPIKeyForUser revokes one of the user's keys and returns its hash so
// the authentication cache can be invalidated immediately.
func (s *Store) RevokeAPIKeyForUser(ctx context.Context, id, userID uuid.UUID) (bool, [32]byte, error) {
	var hash []byte
	err := s.pool.QueryRow(ctx, `UPDATE api_keys SET revoked_at = now()
		WHERE id = $1 AND user_id = $2 AND revoked_at IS NULL
		RETURNING key_hash`, id, userID).Scan(&hash)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return false, [32]byte{}, nil
		}
		return false, [32]byte{}, fmt.Errorf("revoke user api key: %w", err)
	}
	var out [32]byte
	copy(out[:], hash)
	return true, out, nil
}

// CreateUploadSession inserts a resumable multipart upload.
func (s *Store) CreateUploadSession(ctx context.Context, up domain.UploadSession) error {
	var hash []byte
	if up.Hash != nil {
		hash = up.Hash[:]
	}
	_, err := s.pool.Exec(ctx, `INSERT INTO upload_sessions
		(id, owner_id, name, content_type, size_bytes, part_size, hash, status, file_id, created_at, expires_at)
		VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11)`,
		up.ID, up.OwnerID, up.Name, up.ContentType, up.Size, up.PartSize, hash, string(up.Status), up.FileID, up.CreatedAt, up.ExpiresAt)
	if err != nil {
		return fmt.Errorf("create upload session: %w", err)
	}
	return nil
}

// GetUploadSession loads a multipart session by id.
func (s *Store) GetUploadSession(ctx context.Context, id uuid.UUID) (domain.UploadSession, error) {
	row := s.pool.QueryRow(ctx, `SELECT id, owner_id, name, content_type, size_bytes, part_size, hash, status, file_id, created_at, expires_at, completed_at
		FROM upload_sessions WHERE id = $1`, id)
	up, err := scanUploadSession(row)
	if errors.Is(err, pgx.ErrNoRows) {
		return domain.UploadSession{}, domain.ErrNotFound
	}
	return up, err
}

// ListUploadSessions returns a user's active sessions, newest first.
func (s *Store) ListUploadSessions(ctx context.Context, owner uuid.UUID, limit int) ([]domain.UploadSession, error) {
	if limit <= 0 {
		limit = 100
	}
	rows, err := s.pool.Query(ctx, `SELECT id, owner_id, name, content_type, size_bytes, part_size, hash, status, file_id, created_at, expires_at, completed_at
		FROM upload_sessions WHERE owner_id = $1 AND status = 'active' AND expires_at > now()
		ORDER BY created_at DESC LIMIT $2`, owner, limit)
	if err != nil {
		return nil, fmt.Errorf("list upload sessions: %w", err)
	}
	defer rows.Close()
	var out []domain.UploadSession
	for rows.Next() {
		up, err := scanUploadSession(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, up)
	}
	return out, rows.Err()
}

// CountActiveUploadSessions counts resumable sessions for a user.
func (s *Store) CountActiveUploadSessions(ctx context.Context, owner uuid.UUID, now time.Time) (int64, error) {
	var n int64
	if err := s.pool.QueryRow(ctx, `SELECT count(*) FROM upload_sessions
		WHERE owner_id = $1 AND status IN ('active', 'completing') AND expires_at > $2`, owner, now).Scan(&n); err != nil {
		return 0, fmt.Errorf("count active upload sessions: %w", err)
	}
	return n, nil
}

// ListUploadParts returns a session's received parts in order.
func (s *Store) ListUploadParts(ctx context.Context, uploadID uuid.UUID) ([]domain.UploadPart, error) {
	rows, err := s.pool.Query(ctx, `SELECT upload_id, part_number, size_bytes, hash, created_at
		FROM upload_parts WHERE upload_id = $1 ORDER BY part_number`, uploadID)
	if err != nil {
		return nil, fmt.Errorf("list upload parts: %w", err)
	}
	defer rows.Close()
	var out []domain.UploadPart
	for rows.Next() {
		var (
			p    domain.UploadPart
			hash []byte
		)
		if err := rows.Scan(&p.UploadID, &p.Number, &p.Size, &hash, &p.CreatedAt); err != nil {
			return nil, fmt.Errorf("scan upload part: %w", err)
		}
		copy(p.Hash[:], hash)
		out = append(out, p)
	}
	return out, rows.Err()
}

// PutUploadPart records a received part. It returns false when the session is
// no longer active (completed, aborted or expired), preventing late chunks
// from resurrecting a finished upload.
func (s *Store) PutUploadPart(ctx context.Context, p domain.UploadPart, now time.Time) (bool, error) {
	tag, err := s.pool.Exec(ctx, `INSERT INTO upload_parts (upload_id, part_number, size_bytes, hash, created_at)
		SELECT $1,$2,$3,$4,$5
		WHERE EXISTS (SELECT 1 FROM upload_sessions WHERE id = $1 AND status = 'active' AND expires_at > $5)
		ON CONFLICT (upload_id, part_number) DO UPDATE SET size_bytes = EXCLUDED.size_bytes, hash = EXCLUDED.hash, created_at = EXCLUDED.created_at`,
		p.UploadID, p.Number, p.Size, p.Hash[:], now)
	if err != nil {
		return false, fmt.Errorf("put upload part: %w", err)
	}
	return tag.RowsAffected() > 0, nil
}

// ClaimUploadSession moves an active session to completing so concurrent
// completions cannot both assemble and register the file.
func (s *Store) ClaimUploadSession(ctx context.Context, id uuid.UUID) (bool, error) {
	tag, err := s.pool.Exec(ctx, `UPDATE upload_sessions SET status = 'completing'
		WHERE id = $1 AND status = 'active'`, id)
	if err != nil {
		return false, fmt.Errorf("claim upload session: %w", err)
	}
	return tag.RowsAffected() > 0, nil
}

// ReleaseUploadSession returns a claimed session to active after a failed
// completion attempt so the client can retry.
func (s *Store) ReleaseUploadSession(ctx context.Context, id uuid.UUID) error {
	if _, err := s.pool.Exec(ctx, `UPDATE upload_sessions SET status = 'active' WHERE id = $1 AND status = 'completing'`, id); err != nil {
		return fmt.Errorf("release upload session: %w", err)
	}
	return nil
}

// CompleteUploadSession marks a claimed session completed.
func (s *Store) CompleteUploadSession(ctx context.Context, id uuid.UUID, now time.Time) (bool, error) {
	tag, err := s.pool.Exec(ctx, `UPDATE upload_sessions SET status = 'completed', completed_at = $2
		WHERE id = $1 AND status = 'completing'`, id, now)
	if err != nil {
		return false, fmt.Errorf("complete upload session: %w", err)
	}
	return tag.RowsAffected() > 0, nil
}

// AbortUploadSession marks an active session aborted.
func (s *Store) AbortUploadSession(ctx context.Context, id uuid.UUID, now time.Time) (bool, error) {
	tag, err := s.pool.Exec(ctx, `UPDATE upload_sessions SET status = 'aborted', completed_at = $2
		WHERE id = $1 AND status = 'active'`, id, now)
	if err != nil {
		return false, fmt.Errorf("abort upload session: %w", err)
	}
	return tag.RowsAffected() > 0, nil
}

// ListExpiredUploadSessions returns sessions whose retention deadline passed.
func (s *Store) ListExpiredUploadSessions(ctx context.Context, cutoff time.Time, limit int) ([]domain.UploadSession, error) {
	if limit <= 0 {
		limit = 100
	}
	rows, err := s.pool.Query(ctx, `SELECT id, owner_id, name, content_type, size_bytes, part_size, hash, status, file_id, created_at, expires_at, completed_at
		FROM upload_sessions WHERE expires_at <= $1 ORDER BY expires_at LIMIT $2`, cutoff, limit)
	if err != nil {
		return nil, fmt.Errorf("list expired upload sessions: %w", err)
	}
	defer rows.Close()
	var out []domain.UploadSession
	for rows.Next() {
		up, err := scanUploadSession(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, up)
	}
	return out, rows.Err()
}

// DeleteUploadSession removes a session and cascades its part rows.
func (s *Store) DeleteUploadSession(ctx context.Context, id uuid.UUID) error {
	if _, err := s.pool.Exec(ctx, `DELETE FROM upload_sessions WHERE id = $1`, id); err != nil {
		return fmt.Errorf("delete upload session: %w", err)
	}
	return nil
}

func scanUploadSession(row scanner) (domain.UploadSession, error) {
	var (
		up          domain.UploadSession
		hash        []byte
		status      string
		fileID      *uuid.UUID
		completedAt *time.Time
	)
	if err := row.Scan(&up.ID, &up.OwnerID, &up.Name, &up.ContentType, &up.Size, &up.PartSize,
		&hash, &status, &fileID, &up.CreatedAt, &up.ExpiresAt, &completedAt); err != nil {
		return domain.UploadSession{}, err
	}
	if len(hash) > 0 {
		var h [32]byte
		copy(h[:], hash)
		up.Hash = &h
	}
	up.Status = domain.UploadStatus(status)
	up.FileID = fileID
	up.CompletedAt = completedAt
	return up, nil
}

// CreateShare inserts a signed share link record.
func (s *Store) CreateShare(ctx context.Context, share domain.Share) error {
	_, err := s.pool.Exec(ctx, `INSERT INTO shares
		(id, file_id, owner_id, token_hash, token_prefix, expires_at, max_downloads, created_at, password_hash)
		VALUES ($1, $2, $3, $4, $5, $6, $7, $8, NULLIF($9, ''))`,
		share.ID, share.FileID, share.OwnerID, shareTokenHash(share), share.TokenPrefix,
		share.ExpiresAt, share.MaxDownloads, share.CreatedAt, share.PasswordHash)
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
			s.download_count, s.created_at, s.revoked_at, COALESCE(s.password_hash, ''),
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
		&share.PasswordHash, &file.ID, &file.OwnerID, &file.Name, &file.ContentType, &file.Size, &hashBytes, &file.CreatedAt, &file.DeletedAt)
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

const shareColumns = `id, file_id, owner_id, token_prefix, expires_at, max_downloads, download_count, created_at, revoked_at, COALESCE(password_hash, '')`

func scanShare(row scanner) (domain.Share, error) {
	var (
		share    domain.Share
		expires  *time.Time
		revoked  *time.Time
		password *string
	)
	if err := row.Scan(&share.ID, &share.FileID, &share.OwnerID, &share.TokenPrefix,
		&expires, &share.MaxDownloads, &share.DownloadCount, &share.CreatedAt, &revoked, &password); err != nil {
		return domain.Share{}, err
	}
	if password != nil {
		share.PasswordHash = *password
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
