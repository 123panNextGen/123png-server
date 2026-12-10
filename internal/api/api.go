// Package api implements the HTTP JSON API.
package api

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"strconv"
	"time"

	"github.com/google/uuid"

	"github.com/123panNextGen/123png-server/internal/account"
	"github.com/123panNextGen/123png-server/internal/auth"
	"github.com/123panNextGen/123png-server/internal/domain"
	"github.com/123panNextGen/123png-server/internal/httpserver"
	"github.com/123panNextGen/123png-server/internal/metrics"
	p2pkg "github.com/123panNextGen/123png-server/internal/p2p"
	"github.com/123panNextGen/123png-server/internal/ratelimit"
	"github.com/123panNextGen/123png-server/internal/service"
	"github.com/123panNextGen/123png-server/internal/storage/blob"
	"github.com/123panNextGen/123png-server/internal/version"
)

// Service is the file service interface required by the API.
type Service interface {
	Upload(ctx context.Context, req service.UploadRequest) (service.UploadResult, error)
	UploadExisting(ctx context.Context, req service.InstantUploadRequest) (service.UploadResult, error)
	HasHash(ctx context.Context, p auth.Principal, hash [32]byte) (size int64, ok bool, err error)
	Download(ctx context.Context, p auth.Principal, id uuid.UUID) (service.Download, error)
	Get(ctx context.Context, p auth.Principal, id uuid.UUID) (domain.File, error)
	List(ctx context.Context, p auth.Principal, state domain.FileState, limit int, cursor string) ([]domain.File, string, error)
	Delete(ctx context.Context, p auth.Principal, id uuid.UUID, purge bool) error
	Restore(ctx context.Context, p auth.Principal, id uuid.UUID) (domain.File, error)
	BatchDelete(ctx context.Context, p auth.Principal, ids []uuid.UUID, purge bool) (service.BatchDeleteResult, error)
	BatchRestore(ctx context.Context, p auth.Principal, ids []uuid.UUID) (service.BatchRestoreResult, error)
	CreateShare(ctx context.Context, req service.CreateShareRequest) (service.ShareResult, error)
	ListShares(ctx context.Context, p auth.Principal, fileID *uuid.UUID, limit int) ([]domain.Share, error)
	RevokeShare(ctx context.Context, p auth.Principal, id uuid.UUID) (domain.Share, error)
	DownloadShared(ctx context.Context, token, password string, consume bool) (service.SharedDownload, error)
	CreateMultipart(ctx context.Context, req service.CreateMultipartRequest) (domain.UploadSession, error)
	UploadMultipartPart(ctx context.Context, req service.UploadPartRequest) (domain.UploadPart, error)
	GetMultipart(ctx context.Context, p auth.Principal, id uuid.UUID) (service.MultipartView, error)
	ListMultipart(ctx context.Context, p auth.Principal, limit int) ([]domain.UploadSession, error)
	CompleteMultipart(ctx context.Context, req service.CompleteMultipartRequest) (service.UploadResult, error)
	AbortMultipart(ctx context.Context, p auth.Principal, id uuid.UUID) error
}

// P2PService is the peer-to-peer coordination interface required by the API.
type P2PService interface {
	Enabled() bool
	ServerPublicKey() string
	ServerKeyID() string
	RegisterPeer(ctx context.Context, p auth.Principal, req p2pkg.RegisterPeerRequest) (p2pkg.PeerRegistration, error)
	UpdatePeer(ctx context.Context, p auth.Principal, id uuid.UUID, req p2pkg.RegisterPeerRequest) (p2pkg.PeerRegistration, error)
	DeletePeer(ctx context.Context, p auth.Principal, id uuid.UUID) error
	ListPeers(ctx context.Context, p auth.Principal, limit int) ([]domain.P2PPeer, error)
	ManifestForFile(ctx context.Context, p auth.Principal, fileID uuid.UUID) (p2pkg.Manifest, error)
	ManifestForShare(ctx context.Context, token, password string, consume bool) (p2pkg.Manifest, error)
}

// AccountService is the user/account use-case interface required by the API.
type AccountService interface {
	Register(ctx context.Context, req account.RegisterRequest) (account.AuthResult, error)
	Login(ctx context.Context, req account.LoginRequest) (account.AuthResult, error)
	Logout(ctx context.Context, p auth.Principal) error
	GetUser(ctx context.Context, id uuid.UUID) (domain.User, error)
	CreateAPIKey(ctx context.Context, req account.CreateAPIKeyRequest) (auth.Key, string, error)
	ListAPIKeys(ctx context.Context, p auth.Principal) ([]auth.Key, error)
	ListSessions(ctx context.Context, p auth.Principal, limit int) ([]domain.Session, error)
	RevokeSession(ctx context.Context, p auth.Principal, id uuid.UUID) error
	RevokeOtherSessions(ctx context.Context, p auth.Principal) (int64, error)
	RevokeAPIKey(ctx context.Context, p auth.Principal, id uuid.UUID) error
	RotateAPIKey(ctx context.Context, req account.RotateAPIKeyRequest) (auth.Key, string, error)
	ListUsers(ctx context.Context, p auth.Principal, limit int) ([]domain.User, error)
	UpdateUser(ctx context.Context, p auth.Principal, id uuid.UUID, params account.UpdateUserParams) (domain.User, error)
}

// Options configures the API server.
type Options struct {
	Service        Service
	P2P            P2PService
	Accounts       AccountService
	Auth           auth.Authenticator
	Logger         *slog.Logger
	Metrics        *metrics.Registry
	RateLimiter    *ratelimit.Limiter
	MaxUploadBytes int64
	MetricsEnabled bool
	Version        version.Info
	// Ready checks dependencies for the readiness probe. Nil means ready.
	Ready func(ctx context.Context) error
}

// Server serves the HTTP API.
type Server struct {
	svc            Service
	p2p            P2PService
	accounts       AccountService
	auth           auth.Authenticator
	logger         *slog.Logger
	metrics        *metrics.Registry
	limiter        *ratelimit.Limiter
	maxUploadBytes int64
	metricsEnabled bool
	version        version.Info
	ready          func(ctx context.Context) error
	handler        http.Handler
	patterns       []string
}

// New builds the API server and its handler chain.
func New(opts Options) (*Server, error) {
	if opts.Service == nil {
		return nil, errors.New("api: service is required")
	}
	if opts.Accounts == nil {
		return nil, errors.New("api: account service is required")
	}
	if opts.Auth == nil {
		return nil, errors.New("api: authenticator is required")
	}
	if opts.Logger == nil {
		opts.Logger = slog.New(slog.DiscardHandler)
	}
	if opts.MaxUploadBytes <= 0 {
		return nil, errors.New("api: MaxUploadBytes must be positive")
	}
	if opts.Version.Version == "" {
		opts.Version = version.Get()
	}
	s := &Server{
		svc:            opts.Service,
		p2p:            opts.P2P,
		accounts:       opts.Accounts,
		auth:           opts.Auth,
		logger:         opts.Logger,
		metrics:        opts.Metrics,
		limiter:        opts.RateLimiter,
		maxUploadBytes: opts.MaxUploadBytes,
		metricsEnabled: opts.MetricsEnabled,
		version:        opts.Version,
		ready:          opts.Ready,
	}

	mux := http.NewServeMux()
	patterns := make([]string, 0, 20)
	register := func(pattern string, handler http.HandlerFunc) {
		mux.HandleFunc(pattern, handler)
		patterns = append(patterns, pattern)
	}
	register("POST /api/v1/auth/register", s.handleRegister)
	register("POST /api/v1/auth/login", s.handleLogin)
	register("POST /api/v1/auth/logout", s.requireAuth(s.handleLogout))
	register("GET /api/v1/me", s.require(auth.ScopeRead, s.handleMe))
	register("GET /api/v1/me/sessions", s.require(auth.ScopeRead, s.handleListSessions))
	register("DELETE /api/v1/me/sessions", s.require(auth.ScopeWrite, s.handleRevokeOtherSessions))
	register("DELETE /api/v1/me/sessions/{id}", s.require(auth.ScopeWrite, s.handleRevokeSession))
	register("GET /api/v1/me/api-keys", s.require(auth.ScopeRead, s.handleListMyKeys))
	register("POST /api/v1/me/api-keys", s.require(auth.ScopeWrite, s.handleCreateMyKey))
	register("DELETE /api/v1/me/api-keys/{id}", s.require(auth.ScopeWrite, s.handleRevokeMyKey))
	register("POST /api/v1/me/api-keys/{id}/rotate", s.require(auth.ScopeWrite, s.handleRotateMyKey))
	register("GET /api/v1/admin/users", s.require(auth.ScopeAdmin, s.handleAdminListUsers))
	register("POST /api/v1/p2p/peers", s.require(auth.ScopeWrite, s.handleRegisterP2PPeer))
	register("GET /api/v1/p2p/peers", s.require(auth.ScopeRead, s.handleListP2PPeers))
	register("PUT /api/v1/p2p/peers/{id}", s.require(auth.ScopeWrite, s.handleUpdateP2PPeer))
	register("DELETE /api/v1/p2p/peers/{id}", s.require(auth.ScopeWrite, s.handleDeleteP2PPeer))
	register("PATCH /api/v1/admin/users/{id}", s.require(auth.ScopeAdmin, s.handleAdminUpdateUser))
	register("GET /healthz", s.handleHealth)
	register("GET /readyz", s.handleReady)
	if s.metricsEnabled {
		register("GET /metrics", s.handleMetrics)
	}
	register("GET /api/v1/whoami", s.require(auth.ScopeRead, s.handleWhoami))
	register("POST /api/v1/uploads", s.require(auth.ScopeWrite, s.handleCreateUpload))
	register("GET /api/v1/uploads", s.require(auth.ScopeRead, s.handleListUploads))
	register("GET /api/v1/uploads/{id}", s.require(auth.ScopeRead, s.handleGetUpload))
	register("PUT /api/v1/uploads/{id}/parts/{part}", s.require(auth.ScopeWrite, s.handleUploadPart))
	register("POST /api/v1/uploads/{id}/complete", s.require(auth.ScopeWrite, s.handleCompleteUpload))
	register("DELETE /api/v1/uploads/{id}", s.require(auth.ScopeWrite, s.handleAbortUpload))
	register("POST /api/v1/files", s.require(auth.ScopeWrite, s.handleUpload))
	register("POST /api/v1/files/instant", s.require(auth.ScopeWrite, s.handleInstantUpload))
	register("POST /api/v1/files/batch-delete", s.require(auth.ScopeWrite, s.handleBatchDelete))
	register("POST /api/v1/files/batch-restore", s.require(auth.ScopeWrite, s.handleBatchRestore))
	register("GET /api/v1/files", s.require(auth.ScopeRead, s.handleList))
	register("POST /api/v1/files/{id}/shares", s.require(auth.ScopeWrite, s.handleCreateShare))
	register("GET /api/v1/shares", s.require(auth.ScopeRead, s.handleListShares))
	register("DELETE /api/v1/shares/{id}", s.require(auth.ScopeWrite, s.handleRevokeShare))
	register("GET /api/v1/shares/{token}/content", s.handleSharedDownload)
	register("GET /api/v1/shares/{token}/p2p", s.handleSharedP2P)
	register("GET /api/v1/blobs/{hash}", s.require(auth.ScopeRead, s.handleByHash))
	register("GET /api/v1/files/{id}", s.require(auth.ScopeRead, s.handleGet))
	register("POST /api/v1/files/{id}/restore", s.require(auth.ScopeWrite, s.handleRestore))
	register("GET /api/v1/files/{id}/content", s.require(auth.ScopeRead, s.handleDownload))
	register("GET /api/v1/files/{id}/p2p", s.require(auth.ScopeRead, s.handleFileP2P))
	register("DELETE /api/v1/files/{id}", s.require(auth.ScopeWrite, s.handleDelete))
	register("/", s.handleNotFound)

	s.patterns = patterns
	s.handler = httpserver.Chain(
		mux,
		httpserver.RequestID(),
		httpserver.RequestMeta(),
		httpserver.AccessLog(s.logger),
		httpserver.Metrics(s.metrics),
		httpserver.Recoverer(s.logger),
	)
	return s, nil
}

// Handler returns the fully wrapped HTTP handler.
func (s *Server) Handler() http.Handler { return s.handler }

func (s *Server) handleHealth(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, http.StatusOK, map[string]any{
		"status":  "ok",
		"version": s.version.Version,
		"commit":  s.version.Commit,
	})
}

func (s *Server) handleReady(w http.ResponseWriter, r *http.Request) {
	if s.ready == nil {
		writeJSON(w, http.StatusOK, map[string]string{"status": "ready"})
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 3*time.Second)
	defer cancel()
	if err := s.ready(ctx); err != nil {
		s.logger.WarnContext(ctx, "readiness check failed", "error", err)
		writeJSON(w, http.StatusServiceUnavailable, map[string]string{"status": "not_ready"})
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{"status": "ready"})
}

func (s *Server) handleMetrics(w http.ResponseWriter, r *http.Request) {
	if s.metrics == nil {
		http.Error(w, "metrics disabled", http.StatusNotFound)
		return
	}
	w.Header().Set("Content-Type", "text/plain; version=0.0.4; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	if err := s.metrics.WritePrometheus(w); err != nil {
		s.logger.WarnContext(r.Context(), "write metrics failed", "error", err)
	}
}

func (s *Server) handleNotFound(w http.ResponseWriter, r *http.Request) {
	writeError(w, r, http.StatusNotFound, "not_found", "resource not found")
}

func (s *Server) handleWhoami(w http.ResponseWriter, r *http.Request) {
	p, _ := PrincipalFrom(r.Context())
	scopes := make([]string, 0, len(p.Scopes))
	for _, sc := range []auth.Scope{auth.ScopeRead, auth.ScopeWrite, auth.ScopeAdmin} {
		if p.Has(sc) {
			scopes = append(scopes, string(sc))
		}
	}
	body := map[string]any{
		"user_id":     p.UserID,
		"username":    p.Username,
		"is_admin":    p.IsAdmin,
		"auth_method": p.AuthMethod,
		"name":        p.Name,
		"scopes":      scopes,
	}
	if p.KeyID != uuid.Nil {
		body["key_id"] = p.KeyID
	}
	if p.SessionID != uuid.Nil {
		body["session_id"] = p.SessionID
	}
	writeJSON(w, http.StatusOK, body)
}

func (s *Server) handleUpload(w http.ResponseWriter, r *http.Request) {
	p, _ := PrincipalFrom(r.Context())

	name := r.Header.Get("X-File-Name")
	if name == "" {
		name = r.URL.Query().Get("name")
	}
	declared := r.ContentLength
	var fileID *uuid.UUID
	if raw := r.Header.Get("X-File-Id"); raw != "" {
		id, err := uuid.Parse(raw)
		if err != nil {
			writeError(w, r, http.StatusBadRequest, "invalid_request", "X-File-Id must be a UUID")
			return
		}
		fileID = &id
	}
	if declared > s.maxUploadBytes {
		writeError(w, r, http.StatusRequestEntityTooLarge, "too_large", "request body exceeds the upload limit")
		return
	}

	body := http.MaxBytesReader(w, r.Body, s.maxUploadBytes+1)
	defer func() { _ = body.Close() }()
	res, err := s.svc.Upload(r.Context(), service.UploadRequest{
		Principal:   p,
		Name:        name,
		ContentType: r.Header.Get("Content-Type"),
		Size:        declared,
		Body:        body,
		FileID:      fileID,
	})
	if err != nil {
		s.fail(w, r, err)
		return
	}
	status := http.StatusCreated
	if !res.FileCreated {
		status = http.StatusOK
	}
	w.Header().Set("Location", "/api/v1/files/"+res.File.ID.String())
	writeJSON(w, status, toFileResponse(res.File, !res.BlobCreated))
}

type instantUploadRequest struct {
	Hash        string  `json:"hash"`
	Name        string  `json:"name"`
	ContentType string  `json:"content_type"`
	Size        *int64  `json:"size"`
	FileID      *string `json:"file_id"`
}

func (s *Server) handleInstantUpload(w http.ResponseWriter, r *http.Request) {
	p, _ := PrincipalFrom(r.Context())
	var req instantUploadRequest
	if !s.decodeJSON(w, r, &req) {
		return
	}
	hash, err := blob.ParseHash(req.Hash)
	if err != nil {
		writeError(w, r, http.StatusBadRequest, "invalid_request", "hash must be a 64 character SHA-256 hex string")
		return
	}
	size := int64(-1)
	if req.Size != nil {
		size = *req.Size
		if size < 0 {
			writeError(w, r, http.StatusBadRequest, "invalid_request", "size must not be negative")
			return
		}
	}
	var fileID *uuid.UUID
	if req.FileID != nil && *req.FileID != "" {
		id, err := uuid.Parse(*req.FileID)
		if err != nil {
			writeError(w, r, http.StatusBadRequest, "invalid_request", "file_id must be a UUID")
			return
		}
		fileID = &id
	}
	res, err := s.svc.UploadExisting(r.Context(), service.InstantUploadRequest{
		Principal:   p,
		Name:        req.Name,
		ContentType: req.ContentType,
		Hash:        hash,
		Size:        size,
		FileID:      fileID,
	})
	if err != nil {
		s.fail(w, r, err)
		return
	}
	status := http.StatusCreated
	if !res.FileCreated {
		status = http.StatusOK
	}
	w.Header().Set("Location", "/api/v1/files/"+res.File.ID.String())
	writeJSON(w, status, toFileResponse(res.File, true))
}

func (s *Server) handleGet(w http.ResponseWriter, r *http.Request) {
	p, _ := PrincipalFrom(r.Context())
	id, ok := parseID(w, r)
	if !ok {
		return
	}
	file, err := s.svc.Get(r.Context(), p, id)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, toFileResponse(file, false))
}

func (s *Server) handleList(w http.ResponseWriter, r *http.Request) {
	p, _ := PrincipalFrom(r.Context())
	limit, err := parseIntQuery(r)
	if err != nil {
		writeError(w, r, http.StatusBadRequest, "invalid_request", err.Error())
		return
	}
	if limit > 1000 {
		limit = 1000
	}
	state, err := domain.ParseFileState(r.URL.Query().Get("state"))
	if err != nil {
		writeError(w, r, http.StatusBadRequest, "invalid_request", err.Error())
		return
	}
	files, next, err := s.svc.List(r.Context(), p, state, limit, r.URL.Query().Get("cursor"))
	if err != nil {
		s.fail(w, r, err)
		return
	}
	items := make([]fileResponse, 0, len(files))
	for _, f := range files {
		items = append(items, toFileResponse(f, false))
	}
	writeJSON(w, http.StatusOK, listResponse{Items: items, NextCursor: next})
}

func (s *Server) handleByHash(w http.ResponseWriter, r *http.Request) {
	p, _ := PrincipalFrom(r.Context())
	hash, err := blob.ParseHash(r.PathValue("hash"))
	if err != nil {
		writeError(w, r, http.StatusBadRequest, "invalid_request", "hash must be a 64 character SHA-256 hex string")
		return
	}
	size, ok, err := s.svc.HasHash(r.Context(), p, hash)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	if !ok {
		writeError(w, r, http.StatusNotFound, "not_found", "no accessible content with this hash")
		return
	}
	h := w.Header()
	h.Set("ETag", `"`+blob.HashHex(hash)+`"`)
	h.Set("X-Blob-Hash", blob.HashHex(hash))
	h.Set("X-Blob-Size", strconv.FormatInt(size, 10))
	if r.Method == http.MethodHead {
		w.WriteHeader(http.StatusOK)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"exists": true,
		"hash":   blob.HashHex(hash),
		"size":   size,
	})
}

func (s *Server) handleRestore(w http.ResponseWriter, r *http.Request) {
	p, _ := PrincipalFrom(r.Context())
	id, ok := parseID(w, r)
	if !ok {
		return
	}
	file, err := s.svc.Restore(r.Context(), p, id)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, toFileResponse(file, false))
}

type batchDeleteRequest struct {
	IDs   []string `json:"ids"`
	Purge bool     `json:"purge"`
}

func (s *Server) handleBatchDelete(w http.ResponseWriter, r *http.Request) {
	p, _ := PrincipalFrom(r.Context())
	var req batchDeleteRequest
	if !s.decodeJSON(w, r, &req) {
		return
	}
	ids, ok := parseBatchIDs(w, r, req.IDs)
	if !ok {
		return
	}
	res, err := s.svc.BatchDelete(r.Context(), p, ids, req.Purge)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, res)
}

func (s *Server) handleBatchRestore(w http.ResponseWriter, r *http.Request) {
	p, _ := PrincipalFrom(r.Context())
	var req batchDeleteRequest
	if !s.decodeJSON(w, r, &req) {
		return
	}
	ids, ok := parseBatchIDs(w, r, req.IDs)
	if !ok {
		return
	}
	res, err := s.svc.BatchRestore(r.Context(), p, ids)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, res)
}

func (s *Server) handleDelete(w http.ResponseWriter, r *http.Request) {
	p, _ := PrincipalFrom(r.Context())
	id, ok := parseID(w, r)
	if !ok {
		return
	}
	purge := false
	if raw := r.URL.Query().Get("purge"); raw != "" {
		v, err := strconv.ParseBool(raw)
		if err != nil {
			writeError(w, r, http.StatusBadRequest, "invalid_request", "purge must be a boolean")
			return
		}
		purge = v
	}
	if err := s.svc.Delete(r.Context(), p, id, purge); err != nil {
		s.fail(w, r, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func (s *Server) handleDownload(w http.ResponseWriter, r *http.Request) {
	p, _ := PrincipalFrom(r.Context())
	id, ok := parseID(w, r)
	if !ok {
		return
	}
	dl, err := s.svc.Download(r.Context(), p, id)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	defer func() { _ = dl.Body.Close() }()
	s.streamContent(w, r, dl.File, dl.Body)
}

// handleSharedDownload serves a public share link. It intentionally has no API
// key authentication: possession of the unguessable token is the credential.
func (s *Server) handleSharedDownload(w http.ResponseWriter, r *http.Request) {
	if s.limiter != nil && !s.limiter.Allow("share-ip:"+clientIP(r)) {
		w.Header().Set("Retry-After", "1")
		writeError(w, r, http.StatusTooManyRequests, "rate_limited", "too many requests")
		return
	}
	token := r.PathValue("token")
	consume := r.Method != http.MethodHead
	dl, err := s.svc.DownloadShared(r.Context(), token, r.Header.Get("X-Share-Password"), consume)
	if err != nil {
		if errors.Is(err, domain.ErrSharePasswordRequired) || errors.Is(err, domain.ErrSharePasswordInvalid) {
			w.Header().Set("WWW-Authenticate", `Share realm="123png"`)
		}
		s.fail(w, r, err)
		return
	}
	defer func() { _ = dl.Body.Close() }()
	s.streamContent(w, r, dl.File, dl.Body)
}

type createShareRequest struct {
	ExpiresInSeconds *int64 `json:"expires_in_seconds"`
	MaxDownloads     int64  `json:"max_downloads"`
	Password         string `json:"password"`
}

func (s *Server) handleCreateShare(w http.ResponseWriter, r *http.Request) {
	p, _ := PrincipalFrom(r.Context())
	id, ok := parseID(w, r)
	if !ok {
		return
	}
	var req createShareRequest
	if !s.decodeJSON(w, r, &req) {
		return
	}
	var expiresIn time.Duration
	if req.ExpiresInSeconds != nil {
		if *req.ExpiresInSeconds < 0 {
			writeError(w, r, http.StatusBadRequest, "invalid_request", "expires_in_seconds must not be negative")
			return
		}
		expiresIn = time.Duration(*req.ExpiresInSeconds) * time.Second
	}
	res, err := s.svc.CreateShare(r.Context(), service.CreateShareRequest{
		Principal:    p,
		FileID:       id,
		ExpiresIn:    expiresIn,
		MaxDownloads: req.MaxDownloads,
		Password:     req.Password,
	})
	if err != nil {
		s.fail(w, r, err)
		return
	}
	writeJSON(w, http.StatusCreated, map[string]any{
		"share": toShareResponse(res.Share, time.Now()),
		"token": res.Token,
		"url":   "/api/v1/shares/" + res.Token + "/content",
	})
}

func (s *Server) handleListShares(w http.ResponseWriter, r *http.Request) {
	p, _ := PrincipalFrom(r.Context())
	limit, err := parseIntQuery(r)
	if err != nil {
		writeError(w, r, http.StatusBadRequest, "invalid_request", err.Error())
		return
	}
	if limit > 1000 {
		limit = 1000
	}
	var fileID *uuid.UUID
	if raw := r.URL.Query().Get("file_id"); raw != "" {
		id, err := uuid.Parse(raw)
		if err != nil {
			writeError(w, r, http.StatusBadRequest, "invalid_request", "file_id must be a UUID")
			return
		}
		fileID = &id
	}
	shares, err := s.svc.ListShares(r.Context(), p, fileID, limit)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	items := make([]shareResponse, 0, len(shares))
	now := time.Now()
	for _, sh := range shares {
		items = append(items, toShareResponse(sh, now))
	}
	writeJSON(w, http.StatusOK, map[string]any{"items": items})
}

func (s *Server) handleRevokeShare(w http.ResponseWriter, r *http.Request) {
	p, _ := PrincipalFrom(r.Context())
	raw := r.PathValue("id")
	id, err := uuid.Parse(raw)
	if err != nil {
		writeError(w, r, http.StatusBadRequest, "invalid_request", "share id must be a UUID")
		return
	}
	if _, err := s.svc.RevokeShare(r.Context(), p, id); err != nil {
		s.fail(w, r, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

// streamContent writes a file body with ETag/Range support. The caller owns the
// body and closes it.
func (s *Server) streamContent(w http.ResponseWriter, r *http.Request, file domain.File, body io.ReadCloser) {
	size := file.Size
	etag := file.ETag()
	h := w.Header()
	h.Set("ETag", etag)
	h.Set("Content-Type", file.ContentType)
	h.Set("X-Content-Type-Options", "nosniff")
	h.Set("Content-Disposition", contentDisposition(file.Name))
	h.Set("Cache-Control", "private, max-age=0, must-revalidate")
	h.Set("Accept-Ranges", "bytes")

	if inm := r.Header.Get("If-None-Match"); inm != "" && etagMatches(inm, etag) {
		w.WriteHeader(http.StatusNotModified)
		return
	}

	start, length, partial, rangeErr := parseRange(r.Header.Get("Range"), size)
	if rangeErr != nil {
		h.Set("Content-Range", fmt.Sprintf("bytes */%d", size))
		writeError(w, r, http.StatusRequestedRangeNotSatisfiable, "range_not_satisfiable", "requested range is not satisfiable")
		return
	}
	if partial && !ifRangeMatches(r.Header.Get("If-Range"), etag) {
		partial = false
	}
	if partial {
		h.Set("Content-Range", fmt.Sprintf("bytes %d-%d/%d", start, start+length-1, size))
		h.Set("Content-Length", strconv.FormatInt(length, 10))
	} else {
		h.Set("Content-Length", strconv.FormatInt(size, 10))
	}
	if r.Method == http.MethodHead {
		if partial {
			w.WriteHeader(http.StatusPartialContent)
		} else {
			w.WriteHeader(http.StatusOK)
		}
		return
	}
	if partial {
		w.WriteHeader(http.StatusPartialContent)
		if seeker, ok := body.(io.Seeker); ok {
			if _, err := seeker.Seek(start, io.SeekStart); err != nil {
				s.logger.ErrorContext(r.Context(), "seek blob for range failed", "file_id", file.ID, "error", err)
				return
			}
		} else if _, err := io.CopyN(io.Discard, body, start); err != nil {
			s.logger.WarnContext(r.Context(), "skip blob bytes for range failed", "file_id", file.ID, "error", err)
			return
		}
		if _, err := io.CopyN(w, body, length); err != nil {
			s.logger.WarnContext(r.Context(), "stream range failed", "file_id", file.ID, "error", err)
		}
		return
	}
	if _, err := io.Copy(w, body); err != nil {
		// Headers are already sent; the connection is the only signal left.
		s.logger.WarnContext(r.Context(), "stream file failed", "file_id", file.ID, "error", err)
	}
}

func clientIP(r *http.Request) string {
	if host, _, err := net.SplitHostPort(r.RemoteAddr); err == nil {
		return host
	}
	return r.RemoteAddr
}

// decodeJSON decodes a small JSON body, writing an error response on failure.
func (s *Server) decodeJSON(w http.ResponseWriter, r *http.Request, dst any) bool {
	r.Body = http.MaxBytesReader(w, r.Body, 1<<20)
	dec := json.NewDecoder(r.Body)
	dec.DisallowUnknownFields()
	if err := dec.Decode(dst); err != nil {
		writeError(w, r, http.StatusBadRequest, "invalid_request", "invalid JSON body: "+err.Error())
		return false
	}
	return true
}

// parseBatchIDs validates and de-duplicates a batch id list.
func parseBatchIDs(w http.ResponseWriter, r *http.Request, rawIDs []string) ([]uuid.UUID, bool) {
	seen := make(map[uuid.UUID]bool, len(rawIDs))
	ids := make([]uuid.UUID, 0, len(rawIDs))
	for _, raw := range rawIDs {
		id, err := uuid.Parse(raw)
		if err != nil {
			writeError(w, r, http.StatusBadRequest, "invalid_request", "ids must be UUIDs")
			return nil, false
		}
		if !seen[id] {
			seen[id] = true
			ids = append(ids, id)
		}
	}
	if len(ids) == 0 {
		writeError(w, r, http.StatusBadRequest, "invalid_request", "ids must not be empty")
		return nil, false
	}
	if len(ids) > service.MaxBatchDelete {
		writeError(w, r, http.StatusBadRequest, "invalid_request", fmt.Sprintf("at most %d ids per batch", service.MaxBatchDelete))
		return nil, false
	}
	return ids, true
}

// fail converts an error into an HTTP response, logging internal failures.
func (s *Server) fail(w http.ResponseWriter, r *http.Request, err error) {
	status, code, msg := classify(err)
	if status >= http.StatusInternalServerError {
		s.logger.ErrorContext(r.Context(), "request failed",
			"request_id", httpserver.RequestIDFrom(r.Context()),
			"method", r.Method, "path", r.URL.Path, "error", err)
	}
	if errors.Is(err, context.Canceled) {
		// Client went away; nothing useful can be written.
		return
	}
	writeError(w, r, status, code, msg)
}
