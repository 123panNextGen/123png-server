package domain

import (
	"time"

	"github.com/google/uuid"
)

// P2PPeer is a device that advertises cached content and can serve chunks
// directly to other clients. Endpoint is an untrusted URL supplied by the
// owner; the server only stores and returns it after syntactic validation.
type P2PPeer struct {
	ID          uuid.UUID
	OwnerID     uuid.UUID
	Name        string
	Endpoint    string
	PublicKey   [32]byte // X25519 public key for ticket key wrapping
	CreatedAt   time.Time
	UpdatedAt   time.Time
	LastSeenAt  time.Time
	ExpiresAt   time.Time
	CachedCount int
}

// P2PPeerBlob associates a peer advertisement with a content hash. The
// advertisement is only a hint: clients must verify every chunk.
type P2PPeerBlob struct {
	PeerID     uuid.UUID
	Hash       [32]byte
	Size       int64
	LastSeenAt time.Time
}

// P2PManifest caches the per-chunk hashes of a blob. Hashes is the
// concatenation of ChunkCount 32-byte SHA-256 digests.
type P2PManifest struct {
	Hash       [32]byte
	ChunkSize  int64
	ChunkCount int
	Hashes     []byte
	CreatedAt  time.Time
}

// ChunkHash returns the digest of chunk index (zero based).
func (m P2PManifest) ChunkHash(index int) ([32]byte, bool) {
	var out [32]byte
	if index < 0 || index >= m.ChunkCount || len(m.Hashes) < (index+1)*32 {
		return out, false
	}
	copy(out[:], m.Hashes[index*32:(index+1)*32])
	return out, true
}
