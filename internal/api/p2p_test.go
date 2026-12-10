package api

import (
	"bytes"
	"context"
	"fmt"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/123panNextGen/123png-server/internal/auth"
	"github.com/123panNextGen/123png-server/internal/domain"
	p2pkg "github.com/123panNextGen/123png-server/internal/p2p"
)

type fakeP2P struct {
	enabled       bool
	peer          domain.P2PPeer
	view          p2pkg.Manifest
	sharePassword string
}

func (f *fakeP2P) Enabled() bool           { return f.enabled }
func (f *fakeP2P) ServerPublicKey() string { return "server-key" }
func (f *fakeP2P) ServerKeyID() string     { return "key-id" }
func (f *fakeP2P) RegisterPeer(_ context.Context, _ auth.Principal, req p2pkg.RegisterPeerRequest) (p2pkg.PeerRegistration, error) {
	f.peer.Name = req.Name
	f.peer.Endpoint = req.Endpoint
	return p2pkg.PeerRegistration{Peer: f.peer, ServerPublicKey: "server-key", ServerKeyID: "key-id"}, nil
}
func (f *fakeP2P) UpdatePeer(_ context.Context, _ auth.Principal, id uuid.UUID, _ p2pkg.RegisterPeerRequest) (p2pkg.PeerRegistration, error) {
	f.peer.ID = id
	return p2pkg.PeerRegistration{Peer: f.peer, ServerPublicKey: "server-key", ServerKeyID: "key-id"}, nil
}
func (f *fakeP2P) DeletePeer(_ context.Context, _ auth.Principal, _ uuid.UUID) error { return nil }
func (f *fakeP2P) ListPeers(_ context.Context, _ auth.Principal, _ int) ([]domain.P2PPeer, error) {
	return []domain.P2PPeer{f.peer}, nil
}
func (f *fakeP2P) ManifestForFile(_ context.Context, _ auth.Principal, _ uuid.UUID) (p2pkg.Manifest, error) {
	return f.view, nil
}
func (f *fakeP2P) ManifestForShare(_ context.Context, _, password string, _ bool) (p2pkg.Manifest, error) {
	if f.sharePassword != "" {
		if password == "" {
			return p2pkg.Manifest{}, domain.ErrSharePasswordRequired
		}
		if password != f.sharePassword {
			return p2pkg.Manifest{}, domain.ErrSharePasswordInvalid
		}
	}
	return f.view, nil
}

func TestP2PEndpoints(t *testing.T) {
	t.Parallel()
	api := newTestAPI(t, testAPIOptions{})
	peerID := uuid.New()
	fake := &fakeP2P{
		enabled: true,
		peer: domain.P2PPeer{
			ID: peerID, Name: "laptop", Endpoint: "http://127.0.0.1:9000",
			PublicKey: [32]byte{1}, CreatedAt: time.Now(), LastSeenAt: time.Now(),
			ExpiresAt: time.Now().Add(time.Minute), CachedCount: 1,
		},
		view: p2pkg.Manifest{
			FileID: uuid.New(), Hash: [32]byte{2}, Size: 5, ChunkSize: 4, ChunkCount: 2,
			ChunkHashes: [][32]byte{{3}, {4}}, ManifestETag: "etag",
			Peers: []p2pkg.PeerRoute{{
				PeerID: peerID, Name: "laptop", Endpoint: "http://127.0.0.1:9000",
				Ticket: "ticket", Key: []byte("01234567890123456789012345678901"),
				ExpiresAt: time.Now().Add(time.Minute),
			}},
			ExpiresAt: time.Now().Add(time.Minute),
		},
	}
	api.server.p2p = fake

	body := bytes.NewBufferString(fmt.Sprintf(
		`{"name":"laptop","endpoint":"http://127.0.0.1:9000","public_key":"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA","cached_hashes":["%s"]}`,
		strings.Repeat("a", 64),
	))
	rec := api.request(t, http.MethodPost, "/api/v1/p2p/peers", body, nil)
	if rec.Code != http.StatusCreated {
		t.Fatalf("register status=%d body=%s", rec.Code, rec.Body.String())
	}
	if rec.Header().Get("Location") != "/api/v1/p2p/peers/"+peerID.String() {
		t.Fatalf("location=%q", rec.Header().Get("Location"))
	}

	rec = api.request(t, http.MethodGet, "/api/v1/p2p/peers", nil, nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("list status=%d", rec.Code)
	}

	rec = api.request(t, http.MethodGet, "/api/v1/files/"+uuid.New().String()+"/p2p", nil, nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("manifest status=%d body=%s", rec.Code, rec.Body.String())
	}
	got := decodeJSON[map[string]any](t, rec)
	if got["chunk_count"].(float64) != 2 {
		t.Fatalf("manifest=%v", got)
	}

	rec = api.request(t, http.MethodGet, "/api/v1/shares/shr_token/p2p", nil,
		map[string]string{"Authorization": ""})
	if rec.Code != http.StatusOK {
		t.Fatalf("share manifest status=%d body=%s", rec.Code, rec.Body.String())
	}
}

func TestP2PDisabled(t *testing.T) {
	t.Parallel()
	api := newTestAPI(t, testAPIOptions{})
	api.server.p2p = &fakeP2P{enabled: false}
	rec := api.request(t, http.MethodGet, "/api/v1/p2p/peers", nil, nil)
	if rec.Code != http.StatusNotFound {
		t.Fatalf("status=%d body=%s", rec.Code, rec.Body.String())
	}
}

func TestSharedP2PPassword(t *testing.T) {
	t.Parallel()
	api := newTestAPI(t, testAPIOptions{})
	api.server.p2p = &fakeP2P{
		enabled: true, sharePassword: "secret123",
		view: p2pkg.Manifest{FileID: uuid.New(), Hash: [32]byte{1}, Size: 4, ChunkSize: 4, ChunkCount: 1},
	}
	rec := api.publicRequest(t, http.MethodGet, "/api/v1/shares/shr_token/p2p")
	if rec.Code != http.StatusUnauthorized || rec.Header().Get("WWW-Authenticate") == "" {
		t.Fatalf("missing password = %d headers=%v", rec.Code, rec.Header())
	}
	rec = api.publicRequestHeaders(t, http.MethodGet, "/api/v1/shares/shr_token/p2p",
		map[string]string{"X-Share-Password": "wrong"})
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("wrong password = %d", rec.Code)
	}
	rec = api.publicRequestHeaders(t, http.MethodGet, "/api/v1/shares/shr_token/p2p",
		map[string]string{"X-Share-Password": "secret123"})
	if rec.Code != http.StatusOK {
		t.Fatalf("correct password = %d body=%s", rec.Code, rec.Body.String())
	}
}
