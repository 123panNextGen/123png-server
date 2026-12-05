// Package postgres implements the file/key repository on PostgreSQL.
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

const fileColumns = `id, owner_id, name, content_type, size_bytes, blob_hash, created_at`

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

// ListFiles returns files visible to owner (all files when all is true) using
// keyset pagination. It returns the next cursor, empty when exhausted.
func (s *Store) ListFiles(ctx context.Context, owner uuid.UUID, all bool, limit int, cursor string) ([]domain.File, string, error) {
	if limit <= 0 || limit > 1000 {
		limit = 100
	}
	afterTime, afterID, err := domain.DecodeCursor(cursor)
	if err != nil {
		return nil, "", err
	}
	hasCursor := afterID != uuid.Nil
	rows, err := s.pool.Query(ctx, `SELECT `+fileColumns+` FROM files
		WHERE ($1::boolean OR owner_id = $2)
		  AND ($3::boolean = false OR (created_at, id) < ($4, $5))
		ORDER BY created_at DESC, id DESC
		LIMIT $6`, all, owner, hasCursor, afterTime, afterID, limit+1)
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

// DeleteFile removes a file after an ownership check (unless admin) and
// decrements the blob reference count. It reports whether the blob became
// unreferenced and should be deleted from the blob store.
func (s *Store) DeleteFile(ctx context.Context, id, owner uuid.UUID, admin bool) (domain.File, bool, error) {
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return domain.File{}, false, fmt.Errorf("begin delete file: %w", err)
	}
	defer func() { _ = tx.Rollback(context.WithoutCancel(ctx)) }()

	row := tx.QueryRow(ctx, `SELECT `+fileColumns+` FROM files WHERE id = $1 FOR UPDATE`, id)
	f, err := scanFile(row)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return domain.File{}, false, domain.ErrNotFound
		}
		return domain.File{}, false, fmt.Errorf("lock file: %w", err)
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
		return domain.File{}, false, fmt.Errorf("commit delete file: %w", err)
	}
	return f, orphaned, nil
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

// Stats aggregates database-level counters for metrics and admin commands.
type Stats struct {
	Files      int64
	BlobRows   int64
	BlobBytes  int64
	StoredSize int64
}

// Stats returns aggregate counts.
func (s *Store) Stats(ctx context.Context) (Stats, error) {
	var st Stats
	err := s.pool.QueryRow(ctx, `SELECT
		(SELECT count(*) FROM files),
		(SELECT count(*) FROM blobs),
		(SELECT COALESCE(sum(size_bytes), 0) FROM blobs),
		(SELECT COALESCE(sum(stored_bytes), 0) FROM blobs)`).Scan(&st.Files, &st.BlobRows, &st.BlobBytes, &st.StoredSize)
	if err != nil {
		return Stats{}, fmt.Errorf("stats: %w", err)
	}
	return st, nil
}

func scanFile(row scanner) (domain.File, error) {
	var (
		f    domain.File
		hash []byte
	)
	if err := row.Scan(&f.ID, &f.OwnerID, &f.Name, &f.ContentType, &f.Size, &hash, &f.CreatedAt); err != nil {
		return domain.File{}, err
	}
	copy(f.Hash[:], hash)
	return f, nil
}
