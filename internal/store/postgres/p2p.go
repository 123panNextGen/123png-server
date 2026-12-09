package postgres

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"github.com/123panNextGen/123png-server/internal/domain"
)

const p2pPeerColumns = `p.id, p.owner_id, p.name, p.endpoint, p.public_key,
	p.created_at, p.updated_at, p.last_seen_at, p.expires_at,
	(SELECT count(*) FROM p2p_peer_blobs pb WHERE pb.peer_id = p.id)`

// CreateP2PPeer registers a peer and its advertised content hashes atomically.
func (s *Store) CreateP2PPeer(ctx context.Context, peer domain.P2PPeer, blobs []domain.P2PPeerBlob) error {
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return fmt.Errorf("begin create p2p peer: %w", err)
	}
	defer func() { _ = tx.Rollback(context.WithoutCancel(ctx)) }()
	if _, err := tx.Exec(ctx, `INSERT INTO p2p_peers
		(id, owner_id, name, endpoint, public_key, created_at, updated_at, last_seen_at, expires_at)
		VALUES ($1, $2, $3, $4, $5, $6, $6, $6, $7)`,
		peer.ID, peer.OwnerID, peer.Name, peer.Endpoint, peer.PublicKey[:],
		peer.CreatedAt.UTC(), peer.ExpiresAt.UTC()); err != nil {
		return fmt.Errorf("insert p2p peer: %w", err)
	}
	if err := insertPeerBlobs(ctx, tx, peer.ID, blobs); err != nil {
		return err
	}
	if err := tx.Commit(ctx); err != nil {
		return fmt.Errorf("commit p2p peer: %w", err)
	}
	return nil
}

func insertPeerBlobs(ctx context.Context, tx pgx.Tx, peerID uuid.UUID, blobs []domain.P2PPeerBlob) error {
	for _, b := range blobs {
		if _, err := tx.Exec(ctx, `INSERT INTO p2p_peer_blobs (peer_id, blob_hash, size_bytes, last_seen_at)
			VALUES ($1, $2, $3, $4)
			ON CONFLICT (peer_id, blob_hash) DO UPDATE
			SET size_bytes = EXCLUDED.size_bytes, last_seen_at = EXCLUDED.last_seen_at`,
			peerID, b.Hash[:], b.Size, b.LastSeenAt.UTC()); err != nil {
			return fmt.Errorf("upsert p2p peer blob: %w", err)
		}
	}
	return nil
}

// GetP2PPeer returns a peer by id.
func (s *Store) GetP2PPeer(ctx context.Context, id uuid.UUID) (domain.P2PPeer, error) {
	row := s.pool.QueryRow(ctx, `SELECT `+p2pPeerColumns+` FROM p2p_peers p WHERE p.id = $1`, id)
	peer, err := scanP2PPeer(row)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return domain.P2PPeer{}, domain.ErrNotFound
		}
		return domain.P2PPeer{}, fmt.Errorf("get p2p peer: %w", err)
	}
	return peer, nil
}

// ListP2PPeers lists peers owned by owner (all peers for administrators).
func (s *Store) ListP2PPeers(ctx context.Context, owner uuid.UUID, all bool, limit int) ([]domain.P2PPeer, error) {
	if limit <= 0 || limit > 1000 {
		limit = 100
	}
	rows, err := s.pool.Query(ctx, `SELECT `+p2pPeerColumns+` FROM p2p_peers p
		WHERE ($1::boolean OR p.owner_id = $2)
		ORDER BY p.last_seen_at DESC LIMIT $3`, all, owner, limit)
	if err != nil {
		return nil, fmt.Errorf("list p2p peers: %w", err)
	}
	defer rows.Close()
	out := make([]domain.P2PPeer, 0, limit)
	for rows.Next() {
		peer, err := scanP2PPeer(rows)
		if err != nil {
			return nil, fmt.Errorf("scan p2p peer: %w", err)
		}
		out = append(out, peer)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("list p2p peers: %w", err)
	}
	return out, nil
}

// UpdateP2PPeer refreshes a peer advertisement and replaces its cached hash
// list. Expired peers can be revived by a heartbeat.
func (s *Store) UpdateP2PPeer(ctx context.Context, peer domain.P2PPeer, blobs []domain.P2PPeerBlob) (domain.P2PPeer, error) {
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return domain.P2PPeer{}, fmt.Errorf("begin update p2p peer: %w", err)
	}
	defer func() { _ = tx.Rollback(context.WithoutCancel(ctx)) }()
	tag, err := tx.Exec(ctx, `UPDATE p2p_peers
		SET name = $2, endpoint = $3, public_key = $4, updated_at = $5,
		    last_seen_at = $5, expires_at = $6
		WHERE id = $1 AND owner_id = $7`,
		peer.ID, peer.Name, peer.Endpoint, peer.PublicKey[:], peer.UpdatedAt.UTC(),
		peer.ExpiresAt.UTC(), peer.OwnerID)
	if err != nil {
		return domain.P2PPeer{}, fmt.Errorf("update p2p peer: %w", err)
	}
	if tag.RowsAffected() == 0 {
		return domain.P2PPeer{}, domain.ErrNotFound
	}
	if _, err := tx.Exec(ctx, `DELETE FROM p2p_peer_blobs WHERE peer_id = $1`, peer.ID); err != nil {
		return domain.P2PPeer{}, fmt.Errorf("clear p2p peer blobs: %w", err)
	}
	if err := insertPeerBlobs(ctx, tx, peer.ID, blobs); err != nil {
		return domain.P2PPeer{}, err
	}
	if err := tx.Commit(ctx); err != nil {
		return domain.P2PPeer{}, fmt.Errorf("commit p2p peer: %w", err)
	}
	return s.GetP2PPeer(ctx, peer.ID)
}

// DeleteP2PPeer removes a peer advertisement.
func (s *Store) DeleteP2PPeer(ctx context.Context, id, owner uuid.UUID, all bool) (bool, error) {
	tag, err := s.pool.Exec(ctx, `DELETE FROM p2p_peers
		WHERE id = $1 AND ($2::boolean OR owner_id = $3)`, id, all, owner)
	if err != nil {
		return false, fmt.Errorf("delete p2p peer: %w", err)
	}
	return tag.RowsAffected() > 0, nil
}

// DeleteExpiredP2PPeers removes peer rows whose advertisement expired before
// olderThan. Callers keep a grace window so a briefly offline peer can revive.
func (s *Store) DeleteExpiredP2PPeers(ctx context.Context, olderThan time.Time, limit int) (int64, error) {
	if limit <= 0 || limit > 10000 {
		limit = 1000
	}
	tag, err := s.pool.Exec(ctx, `WITH doomed AS (
		SELECT id FROM p2p_peers WHERE expires_at < $1 ORDER BY expires_at LIMIT $2
	) DELETE FROM p2p_peers p USING doomed d WHERE p.id = d.id`, olderThan.UTC(), limit)
	if err != nil {
		return 0, fmt.Errorf("delete expired p2p peers: %w", err)
	}
	return tag.RowsAffected(), nil
}

// ListP2PPeersForHash returns unexpired peers owned by owner that advertise
// hash. The client verifies every chunk; this list is only a routing hint.
func (s *Store) ListP2PPeersForHash(ctx context.Context, owner uuid.UUID, hash [32]byte, now time.Time, limit int) ([]domain.P2PPeer, error) {
	if limit <= 0 || limit > 64 {
		limit = 8
	}
	rows, err := s.pool.Query(ctx, `SELECT `+p2pPeerColumns+` FROM p2p_peers p
		JOIN p2p_peer_blobs pb ON pb.peer_id = p.id
		WHERE p.owner_id = $1 AND pb.blob_hash = $2 AND p.expires_at > $3
		ORDER BY p.last_seen_at DESC LIMIT $4`, owner, hash[:], now.UTC(), limit)
	if err != nil {
		return nil, fmt.Errorf("list p2p peers for hash: %w", err)
	}
	defer rows.Close()
	out := make([]domain.P2PPeer, 0, limit)
	for rows.Next() {
		peer, err := scanP2PPeer(rows)
		if err != nil {
			return nil, fmt.Errorf("scan p2p peer: %w", err)
		}
		out = append(out, peer)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("list p2p peers for hash: %w", err)
	}
	return out, nil
}

// GetP2PManifest loads a cached chunk manifest.
func (s *Store) GetP2PManifest(ctx context.Context, hash [32]byte) (domain.P2PManifest, error) {
	var (
		m     domain.P2PManifest
		raw   []byte
		mHash []byte
	)
	err := s.pool.QueryRow(ctx, `SELECT blob_hash, chunk_size, chunk_count, hashes, created_at
		FROM p2p_manifests WHERE blob_hash = $1`, hash[:]).
		Scan(&mHash, &m.ChunkSize, &m.ChunkCount, &raw, &m.CreatedAt)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return domain.P2PManifest{}, domain.ErrNotFound
		}
		return domain.P2PManifest{}, fmt.Errorf("get p2p manifest: %w", err)
	}
	copy(m.Hash[:], mHash)
	m.Hashes = raw
	if m.ChunkCount <= 0 || m.ChunkSize <= 0 || len(m.Hashes) != m.ChunkCount*32 {
		return domain.P2PManifest{}, fmt.Errorf("p2p manifest %s is corrupt", hashHex(hash))
	}
	return m, nil
}

// PutP2PManifest inserts a manifest if none exists. Concurrent writers are
// harmless because chunking is deterministic for a given blob and size.
func (s *Store) PutP2PManifest(ctx context.Context, m domain.P2PManifest) error {
	_, err := s.pool.Exec(ctx, `INSERT INTO p2p_manifests
		(blob_hash, chunk_size, chunk_count, hashes, created_at)
		VALUES ($1, $2, $3, $4, $5) ON CONFLICT (blob_hash) DO NOTHING`,
		m.Hash[:], m.ChunkSize, m.ChunkCount, m.Hashes, m.CreatedAt.UTC())
	if err != nil {
		return fmt.Errorf("insert p2p manifest: %w", err)
	}
	return nil
}

func scanP2PPeer(row scanner) (domain.P2PPeer, error) {
	var (
		p   domain.P2PPeer
		pub []byte
	)
	if err := row.Scan(&p.ID, &p.OwnerID, &p.Name, &p.Endpoint, &pub,
		&p.CreatedAt, &p.UpdatedAt, &p.LastSeenAt, &p.ExpiresAt, &p.CachedCount); err != nil {
		return domain.P2PPeer{}, err
	}
	if len(pub) != 32 {
		return domain.P2PPeer{}, fmt.Errorf("p2p peer %s has invalid public key length", p.ID)
	}
	copy(p.PublicKey[:], pub)
	return p, nil
}

func hashHex(h [32]byte) string {
	const hexdigits = "0123456789abcdef"
	out := make([]byte, 64)
	for i, b := range h {
		out[i*2] = hexdigits[b>>4]
		out[i*2+1] = hexdigits[b&0x0f]
	}
	return string(out)
}
