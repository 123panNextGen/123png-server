// Package api implements the HTTP JSON API.
package api

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"time"

	"github.com/google/uuid"

	"github.com/123panNextGen/123png-server/internal/auth"
	"github.com/123panNextGen/123png-server/internal/domain"
	"github.com/123panNextGen/123png-server/internal/httpserver"
	"github.com/123panNextGen/123png-server/internal/metrics"
	"github.com/123panNextGen/123png-server/internal/ratelimit"
	"github.com/123panNextGen/123png-server/internal/service"
	"github.com/123panNextGen/123png-server/internal/version"
)

// Service is the file service interface required by the API.
type Service interface {
	Upload(ctx context.Context, req service.UploadRequest) (service.UploadResult, error)
	Download(ctx context.Context, p auth.Principal, id uuid.UUID) (service.Download, error)
	Get(ctx context.Context, p auth.Principal, id uuid.UUID) (domain.File, error)
	List(ctx context.Context, p auth.Principal, limit int, cursor string) ([]domain.File, string, error)
	Delete(ctx context.Context, p auth.Principal, id uuid.UUID) error
}

// Options configures the API server.
type Options struct {
	Service        Service
	Keys           auth.Store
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
	keys           auth.Store
	logger         *slog.Logger
	metrics        *metrics.Registry
	limiter        *ratelimit.Limiter
	maxUploadBytes int64
	metricsEnabled bool
	version        version.Info
	ready          func(ctx context.Context) error
	handler        http.Handler
}

// New builds the API server and its handler chain.
func New(opts Options) (*Server, error) {
	if opts.Service == nil {
		return nil, errors.New("api: service is required")
	}
	if opts.Keys == nil {
		return nil, errors.New("api: key store is required")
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
		keys:           opts.Keys,
		logger:         opts.Logger,
		metrics:        opts.Metrics,
		limiter:        opts.RateLimiter,
		maxUploadBytes: opts.MaxUploadBytes,
		metricsEnabled: opts.MetricsEnabled,
		version:        opts.Version,
		ready:          opts.Ready,
	}

	mux := http.NewServeMux()
	mux.HandleFunc("GET /healthz", s.handleHealth)
	mux.HandleFunc("GET /readyz", s.handleReady)
	if s.metricsEnabled {
		mux.HandleFunc("GET /metrics", s.handleMetrics)
	}
	mux.HandleFunc("GET /api/v1/whoami", s.require(auth.ScopeRead, s.handleWhoami))
	mux.HandleFunc("POST /api/v1/files", s.require(auth.ScopeWrite, s.handleUpload))
	mux.HandleFunc("GET /api/v1/files", s.require(auth.ScopeRead, s.handleList))
	mux.HandleFunc("GET /api/v1/files/{id}", s.require(auth.ScopeRead, s.handleGet))
	mux.HandleFunc("GET /api/v1/files/{id}/content", s.require(auth.ScopeRead, s.handleDownload))
	mux.HandleFunc("DELETE /api/v1/files/{id}", s.require(auth.ScopeWrite, s.handleDelete))
	mux.HandleFunc("/", s.handleNotFound)

	s.handler = httpserver.Chain(
		mux,
		httpserver.RequestID(),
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
	writeJSON(w, http.StatusOK, map[string]any{
		"key_id": p.KeyID,
		"name":   p.Name,
		"scopes": scopes,
	})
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
	limit, err := parseIntQuery(r, "limit", 100)
	if err != nil {
		writeError(w, r, http.StatusBadRequest, "invalid_request", err.Error())
		return
	}
	if limit > 1000 {
		limit = 1000
	}
	files, next, err := s.svc.List(r.Context(), p, limit, r.URL.Query().Get("cursor"))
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

func (s *Server) handleDelete(w http.ResponseWriter, r *http.Request) {
	p, _ := PrincipalFrom(r.Context())
	id, ok := parseID(w, r)
	if !ok {
		return
	}
	if err := s.svc.Delete(r.Context(), p, id); err != nil {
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

	etag := dl.File.ETag()
	h := w.Header()
	h.Set("ETag", etag)
	h.Set("Content-Type", dl.File.ContentType)
	h.Set("X-Content-Type-Options", "nosniff")
	h.Set("Content-Disposition", contentDisposition(dl.File.Name))
	h.Set("Cache-Control", "private, max-age=0, must-revalidate")

	if inm := r.Header.Get("If-None-Match"); inm != "" && etagMatches(inm, etag) {
		w.WriteHeader(http.StatusNotModified)
		return
	}
	h.Set("Content-Length", fmt.Sprintf("%d", dl.File.Size))
	if r.Method == http.MethodHead {
		w.WriteHeader(http.StatusOK)
		return
	}
	if _, err := io.Copy(w, dl.Body); err != nil {
		// Headers are already sent; the connection is the only signal left.
		s.logger.WarnContext(r.Context(), "stream file failed", "file_id", dl.File.ID, "error", err)
	}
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
