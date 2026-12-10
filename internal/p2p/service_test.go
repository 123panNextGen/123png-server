package p2p

import (
	"bytes"
	"context"
	"crypto/ecdh"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"

	"golang.org/x/crypto/bcrypt"

	"github.com/123panNextGen/123png-server/internal/auth"
	"github.com/123panNextGen/123png-server/internal/domain"
	"github.com/123panNextGen/123png-server/internal/storage/blob"
)

type memRepo struct {
	files     map[uuid.UUID]domain.File
	manifests map[[32]byte]domain.P2PManifest
	peers     map[uuid.UUID]domain.P2PPeer
	peerBlobs map[uuid.UUID]map[[32]byte]domain.P2PPeerBlob
	shares    map[[32]byte]domain.Share
	audits    []domain.AuditEvent
}

func newMemRepo() *memRepo {
	return &memRepo{
		files: make(map[uuid.UUID]domain.File), manifests: make(map[[32]byte]domain.P2PManifest),
		peers: make(map[uuid.UUID]domain.P2PPeer), peerBlobs: make(map[uuid.UUID]map[[32]byte]domain.P2PPeerBlob),
		shares: make(map[[32]byte]domain.Share),
	}
}

func (m *memRepo) GetFile(_ context.Context, id uuid.UUID) (domain.File, error) {
	f, ok := m.files[id]
	if !ok {
		return domain.File{}, domain.ErrNotFound
	}
	return f, nil
}

func (m *memRepo) FindFileByHash(_ context.Context, owner uuid.UUID, hash [32]byte) (domain.File, error) {
	for _, f := range m.files {
		if f.OwnerID == owner && f.Hash == hash && f.DeletedAt == nil {
			return f, nil
		}
	}
	return domain.File{}, domain.ErrNotFound
}

func (m *memRepo) GetShareByTokenHash(_ context.Context, hash [32]byte) (domain.Share, domain.File, error) {
	s, ok := m.shares[hash]
	if !ok {
		return domain.Share{}, domain.File{}, domain.ErrNotFound
	}
	f, ok := m.files[s.FileID]
	if !ok {
		return domain.Share{}, domain.File{}, domain.ErrNotFound
	}
	return s, f, nil
}

func (m *memRepo) ConsumeShareDownload(_ context.Context, id uuid.UUID, now time.Time) (bool, error) {
	for h, s := range m.shares {
		if s.ID == id && s.Active(now) {
			s.DownloadCount++
			m.shares[h] = s
			return true, nil
		}
	}
	return false, nil
}

func (m *memRepo) CreateP2PPeer(_ context.Context, peer domain.P2PPeer, blobs []domain.P2PPeerBlob) error {
	m.peers[peer.ID] = peer
	m.peerBlobs[peer.ID] = make(map[[32]byte]domain.P2PPeerBlob)
	for _, b := range blobs {
		b.PeerID = peer.ID
		m.peerBlobs[peer.ID][b.Hash] = b
	}
	return nil
}

func (m *memRepo) GetP2PPeer(_ context.Context, id uuid.UUID) (domain.P2PPeer, error) {
	p, ok := m.peers[id]
	if !ok {
		return domain.P2PPeer{}, domain.ErrNotFound
	}
	return p, nil
}

func (m *memRepo) ListP2PPeers(_ context.Context, owner uuid.UUID, all bool, limit int) ([]domain.P2PPeer, error) {
	out := make([]domain.P2PPeer, 0)
	for _, p := range m.peers {
		if all || p.OwnerID == owner {
			out = append(out, p)
		}
		if len(out) >= limit {
			break
		}
	}
	return out, nil
}

func (m *memRepo) UpdateP2PPeer(_ context.Context, peer domain.P2PPeer, blobs []domain.P2PPeerBlob) (domain.P2PPeer, error) {
	if _, ok := m.peers[peer.ID]; !ok {
		return domain.P2PPeer{}, domain.ErrNotFound
	}
	m.peers[peer.ID] = peer
	m.peerBlobs[peer.ID] = make(map[[32]byte]domain.P2PPeerBlob)
	for _, b := range blobs {
		b.PeerID = peer.ID
		m.peerBlobs[peer.ID][b.Hash] = b
	}
	peer.CachedCount = len(blobs)
	return peer, nil
}

func (m *memRepo) DeleteP2PPeer(_ context.Context, id, owner uuid.UUID, all bool) (bool, error) {
	p, ok := m.peers[id]
	if !ok || (!all && p.OwnerID != owner) {
		return false, nil
	}
	delete(m.peers, id)
	delete(m.peerBlobs, id)
	return true, nil
}

func (m *memRepo) DeleteExpiredP2PPeers(_ context.Context, olderThan time.Time, limit int) (int64, error) {
	var deleted int64
	for id, p := range m.peers {
		if p.ExpiresAt.Before(olderThan) {
			delete(m.peers, id)
			delete(m.peerBlobs, id)
			deleted++
			if deleted >= int64(limit) {
				break
			}
		}
	}
	return deleted, nil
}

func (m *memRepo) ListP2PPeersForHash(_ context.Context, owner uuid.UUID, hash [32]byte, now time.Time, limit int) ([]domain.P2PPeer, error) {
	out := make([]domain.P2PPeer, 0)
	for id, p := range m.peers {
		if p.OwnerID != owner || !p.ExpiresAt.After(now) {
			continue
		}
		if _, ok := m.peerBlobs[id][hash]; ok {
			out = append(out, p)
		}
		if len(out) >= limit {
			break
		}
	}
	return out, nil
}

func (m *memRepo) GetP2PManifest(_ context.Context, hash [32]byte) (domain.P2PManifest, error) {
	v, ok := m.manifests[hash]
	if !ok {
		return domain.P2PManifest{}, domain.ErrNotFound
	}
	return v, nil
}

func (m *memRepo) PutP2PManifest(_ context.Context, manifest domain.P2PManifest) error {
	if _, ok := m.manifests[manifest.Hash]; !ok {
		m.manifests[manifest.Hash] = manifest
	}
	return nil
}

func (m *memRepo) RecordAudit(_ context.Context, ev domain.AuditEvent) error {
	m.audits = append(m.audits, ev)
	return nil
}

func testService(t *testing.T) (*Service, *memRepo, domain.File, blob.Store) {
	t.Helper()
	dir := t.TempDir()
	fs, err := blob.NewFS(blob.Options{Dir: dir, Compression: "none", ZstdLevel: 3, MinCompressSize: 512})
	if err != nil {
		t.Fatal(err)
	}
	content := []byte("hello p2p world")
	hash := sha256.Sum256(content)
	if _, _, err := fs.Put(context.Background(), hash, bytes.NewReader(content), int64(len(content))); err != nil {
		t.Fatal(err)
	}
	owner := uuid.New()
	file := domain.File{
		ID: uuid.New(), OwnerID: owner, Name: "hello.txt", ContentType: "text/plain",
		Size: int64(len(content)), Hash: hash, CreatedAt: time.Now().UTC(),
	}
	repo := newMemRepo()
	repo.files[file.ID] = file
	seed := bytes.Repeat([]byte{9}, 32)
	svc, err := New(Options{
		Repository: repo, Blobs: fs, Enabled: true, ChunkSize: 4, TicketTTL: time.Minute,
		PeerTTL: time.Minute, MaxPeers: 4, MaxChunks: 100, MaxCachedHashes: 4,
		SigningSeed: seed,
	})
	if err != nil {
		t.Fatal(err)
	}
	return svc, repo, file, fs
}

func TestRegisterPeerAndManifest(t *testing.T) {
	svc, _, file, _ := testService(t)
	p := auth.Principal{UserID: file.OwnerID, Scopes: map[auth.Scope]bool{auth.ScopeRead: true, auth.ScopeWrite: true}}
	peerKey, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	reg, err := svc.RegisterPeer(context.Background(), p, RegisterPeerRequest{
		Name: "laptop", Endpoint: "http://127.0.0.1:19100",
		PublicKey:    base64.RawURLEncoding.EncodeToString(peerKey.PublicKey().Bytes()),
		CachedHashes: []string{blob.HashHex(file.Hash)},
	})
	if err != nil {
		t.Fatal(err)
	}
	if reg.Peer.CachedCount != 1 || reg.ServerPublicKey == "" {
		t.Fatalf("unexpected registration: %+v", reg)
	}
	view, err := svc.ManifestForFile(context.Background(), p, file.ID)
	if err != nil {
		t.Fatal(err)
	}
	if view.ChunkSize != 4 || view.ChunkCount != 4 || len(view.ChunkHashes) != 4 {
		t.Fatalf("unexpected manifest: %+v", view)
	}
	if len(view.Peers) != 1 || view.Peers[0].PeerID != reg.Peer.ID || len(view.Peers[0].Key) != 32 {
		t.Fatalf("unexpected peers: %+v", view.Peers)
	}
	info, err := svc.signer.VerifyTicket(view.Peers[0].Ticket, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	if info.PeerID != reg.Peer.ID || info.FileHash != file.Hash || info.ChunkCount != 4 {
		t.Fatalf("ticket mismatch: %+v", info)
	}
}

func TestManifestRequiresOwnershipAndSkipsExpiredPeer(t *testing.T) {
	svc, repo, file, _ := testService(t)
	other := auth.Principal{UserID: uuid.New(), Scopes: map[auth.Scope]bool{auth.ScopeRead: true}}
	if _, err := svc.ManifestForFile(context.Background(), other, file.ID); err == nil {
		t.Fatal("other owner read manifest")
	}
	p := auth.Principal{UserID: file.OwnerID, Scopes: map[auth.Scope]bool{auth.ScopeRead: true, auth.ScopeWrite: true}}
	peer := domain.P2PPeer{
		ID: uuid.New(), OwnerID: file.OwnerID, Name: "expired", Endpoint: "http://127.0.0.1:1",
		PublicKey: [32]byte{1}, ExpiresAt: time.Now().Add(-time.Second),
	}
	repo.peers[peer.ID] = peer
	repo.peerBlobs[peer.ID] = map[[32]byte]domain.P2PPeerBlob{
		file.Hash: {Hash: file.Hash, Size: file.Size},
	}
	view, err := svc.ManifestForFile(context.Background(), p, file.ID)
	if err != nil {
		t.Fatal(err)
	}
	if len(view.Peers) != 0 {
		t.Fatalf("expired peer advertised: %+v", view.Peers)
	}
}

func TestEndpointValidation(t *testing.T) {
	good := []string{"http://127.0.0.1:8080", "https://peer.example/base/"}
	for _, raw := range good {
		if _, err := normalizeEndpoint(raw); err != nil {
			t.Errorf("reject %q: %v", raw, err)
		}
	}
	bad := []string{"ftp://x", "http://user:pass@x", "http://x/?q=1", "http://x/#f", "http://x/../y", ""}
	for _, raw := range bad {
		if _, err := normalizeEndpoint(raw); err == nil {
			t.Errorf("accept %q", raw)
		}
	}
}

func TestShareManifestConsumesWhenPeersExist(t *testing.T) {
	svc, repo, file, _ := testService(t)
	svc.share = true
	p := auth.Principal{UserID: file.OwnerID, Scopes: map[auth.Scope]bool{auth.ScopeRead: true, auth.ScopeWrite: true}}
	peerKey, _ := ecdh.X25519().GenerateKey(rand.Reader)
	reg, err := svc.RegisterPeer(context.Background(), p, RegisterPeerRequest{
		Name: "share-peer", Endpoint: "http://127.0.0.1:19101",
		PublicKey:    base64.RawURLEncoding.EncodeToString(peerKey.PublicKey().Bytes()),
		CachedHashes: []string{blob.HashHex(file.Hash)},
	})
	if err != nil {
		t.Fatal(err)
	}
	token := "shr_" + strings.Repeat("a", 43)
	share := domain.Share{
		ID: uuid.New(), FileID: file.ID, OwnerID: file.OwnerID, TokenPrefix: "shr_aaaa",
		TokenHash: auth.HashToken(token), MaxDownloads: 2, CreatedAt: time.Now().UTC(),
	}
	repo.shares[share.TokenHash] = share
	view, err := svc.ManifestForShare(context.Background(), token, "", true)
	if err != nil {
		t.Fatal(err)
	}
	if len(view.Peers) != 1 || view.Peers[0].PeerID != reg.Peer.ID {
		t.Fatalf("share peers = %+v", view.Peers)
	}
	if got := repo.shares[share.TokenHash].DownloadCount; got != 1 {
		t.Fatalf("download count = %d", got)
	}
	svc.share = false
	if _, err := svc.ManifestForShare(context.Background(), token, "", true); !errors.Is(err, ErrDisabled) {
		t.Fatalf("disabled share p2p error = %v", err)
	}
}

func TestCleanupExpiredPeers(t *testing.T) {
	svc, repo, file, _ := testService(t)
	now := time.Now()
	expired := domain.P2PPeer{ID: uuid.New(), OwnerID: file.OwnerID, ExpiresAt: now.Add(-48 * time.Hour)}
	repo.peers[expired.ID] = expired
	active := domain.P2PPeer{ID: uuid.New(), OwnerID: file.OwnerID, ExpiresAt: now.Add(time.Hour)}
	repo.peers[active.ID] = active
	deleted, err := svc.CleanupExpiredPeers(context.Background(), now.Add(-p2pCleanupTestGrace), 10)
	if err != nil || deleted != 1 {
		t.Fatalf("CleanupExpiredPeers = %d, %v", deleted, err)
	}
	if _, ok := repo.peers[active.ID]; !ok {
		t.Fatal("active peer removed")
	}
}

const p2pCleanupTestGrace = time.Hour

func TestShareManifestPassword(t *testing.T) {
	svc, repo, file, _ := testService(t)
	svc.share = true
	token := "shr_" + strings.Repeat("b", 43)
	hash, err := bcrypt.GenerateFromPassword([]byte("secret123"), 4)
	if err != nil {
		t.Fatal(err)
	}
	share := domain.Share{
		ID: uuid.New(), FileID: file.ID, OwnerID: file.OwnerID, TokenPrefix: "shr_bbbb",
		TokenHash: auth.HashToken(token), PasswordHash: string(hash), CreatedAt: time.Now().UTC(),
	}
	repo.shares[share.TokenHash] = share
	if _, err := svc.ManifestForShare(context.Background(), token, "", false); !errors.Is(err, domain.ErrSharePasswordRequired) {
		t.Fatalf("missing password error = %v", err)
	}
	if _, err := svc.ManifestForShare(context.Background(), token, "wrong", false); !errors.Is(err, domain.ErrSharePasswordInvalid) {
		t.Fatalf("wrong password error = %v", err)
	}
	if _, err := svc.ManifestForShare(context.Background(), token, "secret123", false); err != nil {
		t.Fatalf("correct password error = %v", err)
	}
}
