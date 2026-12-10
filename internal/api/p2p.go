package api

import (
	"encoding/base64"
	"errors"
	"net/http"
	"time"

	"github.com/google/uuid"

	"github.com/123panNextGen/123png-server/internal/domain"
	p2pkg "github.com/123panNextGen/123png-server/internal/p2p"
	"github.com/123panNextGen/123png-server/internal/storage/blob"
)

type p2pPeerRequest struct {
	Name         string   `json:"name"`
	Endpoint     string   `json:"endpoint"`
	PublicKey    string   `json:"public_key"`
	CachedHashes []string `json:"cached_hashes"`
}

type p2pPeerResponse struct {
	ID          uuid.UUID `json:"id"`
	Name        string    `json:"name"`
	Endpoint    string    `json:"endpoint"`
	PublicKey   string    `json:"public_key"`
	CreatedAt   time.Time `json:"created_at"`
	LastSeenAt  time.Time `json:"last_seen_at"`
	ExpiresAt   time.Time `json:"expires_at"`
	CachedCount int       `json:"cached_count"`
}

type p2pPeerRegistrationResponse struct {
	Peer            p2pPeerResponse `json:"peer"`
	ServerPublicKey string          `json:"server_public_key"`
	ServerKeyID     string          `json:"server_key_id"`
}

type p2pPeerRouteResponse struct {
	PeerID    uuid.UUID `json:"peer_id"`
	Name      string    `json:"name"`
	Endpoint  string    `json:"endpoint"`
	Ticket    string    `json:"ticket"`
	Key       string    `json:"key"`
	ExpiresAt time.Time `json:"expires_at"`
}

type p2pManifestResponse struct {
	FileID       uuid.UUID              `json:"file_id"`
	Hash         string                 `json:"hash"`
	Size         int64                  `json:"size"`
	ChunkSize    int64                  `json:"chunk_size"`
	ChunkCount   int                    `json:"chunk_count"`
	ChunkHashes  []string               `json:"chunk_hashes"`
	ManifestETag string                 `json:"manifest_etag"`
	Peers        []p2pPeerRouteResponse `json:"peers"`
	ExpiresAt    *time.Time             `json:"expires_at,omitempty"`
}

func (s *Server) requireP2P(w http.ResponseWriter, r *http.Request) bool {
	if s.p2p == nil || !s.p2p.Enabled() {
		writeError(w, r, http.StatusNotFound, "p2p_disabled", "p2p is not enabled")
		return false
	}
	return true
}

func (s *Server) handleRegisterP2PPeer(w http.ResponseWriter, r *http.Request) {
	if !s.requireP2P(w, r) {
		return
	}
	p, _ := PrincipalFrom(r.Context())
	var req p2pPeerRequest
	if !s.decodeJSON(w, r, &req) {
		return
	}
	res, err := s.p2p.RegisterPeer(r.Context(), p, p2pkg.RegisterPeerRequest{
		Name: req.Name, Endpoint: req.Endpoint, PublicKey: req.PublicKey,
		CachedHashes: req.CachedHashes,
	})
	if err != nil {
		s.fail(w, r, err)
		return
	}
	w.Header().Set("Location", "/api/v1/p2p/peers/"+res.Peer.ID.String())
	writeJSON(w, http.StatusCreated, toP2PRegistration(res))
}

func (s *Server) handleUpdateP2PPeer(w http.ResponseWriter, r *http.Request) {
	if !s.requireP2P(w, r) {
		return
	}
	p, _ := PrincipalFrom(r.Context())
	id, err := uuid.Parse(r.PathValue("id"))
	if err != nil || id == uuid.Nil {
		writeError(w, r, http.StatusBadRequest, "invalid_request", "peer id must be a UUID")
		return
	}
	var req p2pPeerRequest
	if !s.decodeJSON(w, r, &req) {
		return
	}
	res, err := s.p2p.UpdatePeer(r.Context(), p, id, p2pkg.RegisterPeerRequest{
		Name: req.Name, Endpoint: req.Endpoint, PublicKey: req.PublicKey,
		CachedHashes: req.CachedHashes,
	})
	if err != nil {
		s.fail(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, toP2PRegistration(res))
}

func (s *Server) handleDeleteP2PPeer(w http.ResponseWriter, r *http.Request) {
	if !s.requireP2P(w, r) {
		return
	}
	p, _ := PrincipalFrom(r.Context())
	id, err := uuid.Parse(r.PathValue("id"))
	if err != nil || id == uuid.Nil {
		writeError(w, r, http.StatusBadRequest, "invalid_request", "peer id must be a UUID")
		return
	}
	if err := s.p2p.DeletePeer(r.Context(), p, id); err != nil {
		s.fail(w, r, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func (s *Server) handleListP2PPeers(w http.ResponseWriter, r *http.Request) {
	if !s.requireP2P(w, r) {
		return
	}
	p, _ := PrincipalFrom(r.Context())
	limit, err := parseIntQuery(r)
	if err != nil {
		writeError(w, r, http.StatusBadRequest, "invalid_request", err.Error())
		return
	}
	if limit > 1000 {
		limit = 1000
	}
	peers, err := s.p2p.ListPeers(r.Context(), p, limit)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	items := make([]p2pPeerResponse, 0, len(peers))
	for _, peer := range peers {
		items = append(items, toP2PPeer(peer))
	}
	writeJSON(w, http.StatusOK, map[string]any{"items": items})
}

func (s *Server) handleFileP2P(w http.ResponseWriter, r *http.Request) {
	if !s.requireP2P(w, r) {
		return
	}
	p, _ := PrincipalFrom(r.Context())
	id, ok := parseID(w, r)
	if !ok {
		return
	}
	view, err := s.p2p.ManifestForFile(r.Context(), p, id)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, toP2PManifest(view))
}

func (s *Server) handleSharedP2P(w http.ResponseWriter, r *http.Request) {
	if !s.requireP2P(w, r) {
		return
	}
	if s.limiter != nil && !s.limiter.Allow("share-ip:"+clientIP(r)) {
		w.Header().Set("Retry-After", "1")
		writeError(w, r, http.StatusTooManyRequests, "rate_limited", "too many requests")
		return
	}
	view, err := s.p2p.ManifestForShare(
		r.Context(), r.PathValue("token"), r.Header.Get("X-Share-Password"),
		r.Method != http.MethodHead,
	)
	if err != nil {
		if errors.Is(err, domain.ErrSharePasswordRequired) || errors.Is(err, domain.ErrSharePasswordInvalid) {
			w.Header().Set("WWW-Authenticate", `Share realm="123png"`)
		}
		s.fail(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, toP2PManifest(view))
}

func toP2PPeer(peer domain.P2PPeer) p2pPeerResponse {
	return p2pPeerResponse{
		ID: peer.ID, Name: peer.Name, Endpoint: peer.Endpoint,
		PublicKey: base64.RawURLEncoding.EncodeToString(peer.PublicKey[:]),
		CreatedAt: peer.CreatedAt.UTC(), LastSeenAt: peer.LastSeenAt.UTC(),
		ExpiresAt: peer.ExpiresAt.UTC(), CachedCount: peer.CachedCount,
	}
}

func toP2PRegistration(res p2pkg.PeerRegistration) p2pPeerRegistrationResponse {
	return p2pPeerRegistrationResponse{
		Peer: toP2PPeer(res.Peer), ServerPublicKey: res.ServerPublicKey,
		ServerKeyID: res.ServerKeyID,
	}
}

func toP2PManifest(view p2pkg.Manifest) p2pManifestResponse {
	hashes := make([]string, 0, len(view.ChunkHashes))
	for _, h := range view.ChunkHashes {
		hashes = append(hashes, blob.HashHex(h))
	}
	routes := make([]p2pPeerRouteResponse, 0, len(view.Peers))
	for _, route := range view.Peers {
		routes = append(routes, p2pPeerRouteResponse{
			PeerID: route.PeerID, Name: route.Name, Endpoint: route.Endpoint,
			Ticket: route.Ticket, Key: base64.RawURLEncoding.EncodeToString(route.Key),
			ExpiresAt: route.ExpiresAt.UTC(),
		})
	}
	var expires *time.Time
	if !view.ExpiresAt.IsZero() {
		t := view.ExpiresAt.UTC()
		expires = &t
	}
	return p2pManifestResponse{
		FileID: view.FileID, Hash: blob.HashHex(view.Hash), Size: view.Size,
		ChunkSize: view.ChunkSize, ChunkCount: view.ChunkCount,
		ChunkHashes: hashes, ManifestETag: view.ManifestETag,
		Peers: routes, ExpiresAt: expires,
	}
}
