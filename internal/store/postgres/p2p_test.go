package postgres

import (
	"context"
	"crypto/sha256"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/123panNextGen/123png-server/internal/domain"
)

func TestP2PPeerAndManifestLifecycle(t *testing.T) {
	pool := testPool(t)
	repo := New(pool)
	ctx := context.Background()
	key := createKey(t, repo)
	now := time.Now().UTC().Truncate(time.Microsecond)

	content := []byte("postgres p2p")
	hash := sha256.Sum256(content)
	file := domain.File{
		ID: uuid.New(), OwnerID: key.UserID, Name: "p2p.txt", ContentType: "text/plain",
		Size: int64(len(content)), Hash: hash, CreatedAt: now,
	}
	blobMeta := domain.Blob{Hash: hash, Size: file.Size, StoredSize: file.Size, Codec: 0}
	if err := repo.CreateFile(ctx, file, blobMeta); err != nil {
		t.Fatal(err)
	}

	peer := domain.P2PPeer{
		ID: uuid.New(), OwnerID: key.UserID, Name: "peer", Endpoint: "http://127.0.0.1:1234",
		PublicKey: [32]byte{1}, CreatedAt: now, UpdatedAt: now, LastSeenAt: now,
		ExpiresAt: now.Add(time.Minute),
	}
	blobs := []domain.P2PPeerBlob{{Hash: hash, Size: file.Size, LastSeenAt: now}}
	if err := repo.CreateP2PPeer(ctx, peer, blobs); err != nil {
		t.Fatal(err)
	}
	got, err := repo.GetP2PPeer(ctx, peer.ID)
	if err != nil || got.CachedCount != 1 {
		t.Fatalf("GetP2PPeer = %+v, %v", got, err)
	}
	peers, err := repo.ListP2PPeersForHash(ctx, key.UserID, hash, now, 10)
	if err != nil || len(peers) != 1 || peers[0].ID != peer.ID {
		t.Fatalf("ListP2PPeersForHash = %+v, %v", peers, err)
	}
	// Expired peers are not routed.
	if peers, err := repo.ListP2PPeersForHash(ctx, key.UserID, hash, now.Add(2*time.Minute), 10); err != nil || len(peers) != 0 {
		t.Fatalf("expired peers = %+v, %v", peers, err)
	}

	peer.Name = "peer2"
	peer.Endpoint = "https://peer.example"
	peer.UpdatedAt = now.Add(time.Second)
	peer.LastSeenAt = peer.UpdatedAt
	peer.ExpiresAt = now.Add(2 * time.Minute)
	updated, err := repo.UpdateP2PPeer(ctx, peer, nil)
	if err != nil || updated.Name != "peer2" || updated.CachedCount != 0 {
		t.Fatalf("UpdateP2PPeer = %+v, %v", updated, err)
	}

	manifest := domain.P2PManifest{
		Hash: hash, ChunkSize: 4, ChunkCount: 4, CreatedAt: now,
		Hashes: make([]byte, 4*32),
	}
	if err := repo.PutP2PManifest(ctx, manifest); err != nil {
		t.Fatal(err)
	}
	stored, err := repo.GetP2PManifest(ctx, hash)
	if err != nil || stored.ChunkCount != 4 || len(stored.Hashes) != 4*32 {
		t.Fatalf("GetP2PManifest = %+v, %v", stored, err)
	}
	if ok, err := repo.DeleteP2PPeer(ctx, peer.ID, key.UserID, false); err != nil || !ok {
		t.Fatalf("DeleteP2PPeer = %v, %v", ok, err)
	}
}

func TestP2PExpiredPeerCleanup(t *testing.T) {
	pool := testPool(t)
	repo := New(pool)
	ctx := context.Background()
	key := createKey(t, repo)
	now := time.Now().UTC()
	for i, expires := range []time.Time{now.Add(-2 * time.Hour), now.Add(time.Hour)} {
		peer := domain.P2PPeer{
			ID: uuid.New(), OwnerID: key.UserID, Name: "peer",
			Endpoint: "http://127.0.0.1:1234", PublicKey: [32]byte{byte(i)},
			CreatedAt: now, UpdatedAt: now, LastSeenAt: now, ExpiresAt: expires,
		}
		if err := repo.CreateP2PPeer(ctx, peer, nil); err != nil {
			t.Fatal(err)
		}
	}
	deleted, err := repo.DeleteExpiredP2PPeers(ctx, now.Add(-time.Hour), 10)
	if err != nil || deleted != 1 {
		t.Fatalf("DeleteExpiredP2PPeers = %d, %v", deleted, err)
	}
	peers, err := repo.ListP2PPeers(ctx, key.UserID, false, 10)
	if err != nil || len(peers) != 1 {
		t.Fatalf("remaining peers = %+v, %v", peers, err)
	}
}
