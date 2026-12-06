package api

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"sort"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/123panNextGen/123png-server/internal/auth"
	"github.com/123panNextGen/123png-server/internal/domain"
	"github.com/123panNextGen/123png-server/internal/metrics"
	"github.com/123panNextGen/123png-server/internal/ratelimit"
	"github.com/123panNextGen/123png-server/internal/service"
	"github.com/123panNextGen/123png-server/internal/version"
)

// fakeService is an in-memory Service implementation for handler tests.
type fakeService struct {
	mu        sync.Mutex
	files     map[uuid.UUID]domain.File
	data      map[uuid.UUID][]byte
	hashes    map[[32]byte]bool
	blobSizes map[[32]byte]int64
	shares    map[uuid.UUID]domain.Share
	max       int64
	quota     int64
}

func newFakeService(max int64) *fakeService {
	return &fakeService{
		files:     make(map[uuid.UUID]domain.File),
		data:      make(map[uuid.UUID][]byte),
		hashes:    make(map[[32]byte]bool),
		blobSizes: make(map[[32]byte]int64),
		shares:    make(map[uuid.UUID]domain.Share),
		max:       max,
	}
}

func (f *fakeService) Upload(_ context.Context, req service.UploadRequest) (service.UploadResult, error) {
	name, err := service.ValidateFileName(req.Name)
	if err != nil {
		return service.UploadResult{}, err
	}
	body, err := io.ReadAll(req.Body)
	if err != nil {
		return service.UploadResult{}, err
	}
	if int64(len(body)) > f.max {
		return service.UploadResult{}, domain.ErrTooLarge
	}
	if f.quota > 0 {
		var used int64
		for _, file := range f.files {
			if file.OwnerID == req.Principal.KeyID && file.DeletedAt == nil {
				used += file.Size
			}
		}
		if used+int64(len(body)) > f.quota {
			return service.UploadResult{}, domain.ErrQuota
		}
	}
	if req.Size >= 0 && int64(len(body)) != req.Size {
		return service.UploadResult{}, domain.ErrInvalid
	}
	hash := sha256.Sum256(body)
	f.mu.Lock()
	defer f.mu.Unlock()
	if req.FileID != nil {
		if existing, ok := f.files[*req.FileID]; ok {
			if existing.OwnerID != req.Principal.KeyID || existing.Hash != hash {
				return service.UploadResult{}, domain.ErrConflict
			}
			return service.UploadResult{File: existing, FileCreated: false, BlobCreated: f.hashes[hash]}, nil
		}
	}
	id := uuid.New()
	if req.FileID != nil {
		id = *req.FileID
	}
	file := domain.File{
		ID:          id,
		OwnerID:     req.Principal.KeyID,
		Name:        name,
		ContentType: "text/plain",
		Size:        int64(len(body)),
		Hash:        hash,
		CreatedAt:   time.Now().UTC(),
	}
	blobCreated := !f.hashes[hash]
	f.hashes[hash] = true
	f.blobSizes[hash] = int64(len(body))
	f.files[id] = file
	f.data[id] = body
	return service.UploadResult{File: file, FileCreated: true, BlobCreated: blobCreated}, nil
}

func (f *fakeService) Download(_ context.Context, p auth.Principal, id uuid.UUID) (service.Download, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	file, ok := f.files[id]
	if !ok {
		return service.Download{}, domain.ErrNotFound
	}
	if !p.Has(auth.ScopeAdmin) && file.OwnerID != p.KeyID {
		return service.Download{}, domain.ErrForbidden
	}
	if file.DeletedAt != nil && !p.Has(auth.ScopeAdmin) {
		return service.Download{}, domain.ErrNotFound
	}
	data := f.data[id]
	return service.Download{File: file, Body: io.NopCloser(bytes.NewReader(data))}, nil
}

func (f *fakeService) Get(_ context.Context, p auth.Principal, id uuid.UUID) (domain.File, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	file, ok := f.files[id]
	if !ok {
		return domain.File{}, domain.ErrNotFound
	}
	if !p.Has(auth.ScopeAdmin) && file.OwnerID != p.KeyID {
		return domain.File{}, domain.ErrForbidden
	}
	if file.DeletedAt != nil && !p.Has(auth.ScopeAdmin) {
		return domain.File{}, domain.ErrNotFound
	}
	return file, nil
}

func (f *fakeService) List(_ context.Context, p auth.Principal, state domain.FileState, limit int, _ string) ([]domain.File, string, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	out := make([]domain.File, 0, len(f.files))
	for _, file := range f.files {
		if !p.Has(auth.ScopeAdmin) && file.OwnerID != p.KeyID {
			continue
		}
		switch state {
		case domain.StateActive:
			if file.DeletedAt != nil {
				continue
			}
		case domain.StateDeleted:
			if file.DeletedAt == nil {
				continue
			}
		}
		out = append(out, file)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].CreatedAt.After(out[j].CreatedAt) })
	if len(out) > limit {
		out = out[:limit]
	}
	return out, "", nil
}

func (f *fakeService) Delete(_ context.Context, p auth.Principal, id uuid.UUID, purge bool) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	file, ok := f.files[id]
	if !ok {
		return domain.ErrNotFound
	}
	if !p.Has(auth.ScopeAdmin) && file.OwnerID != p.KeyID {
		return domain.ErrForbidden
	}
	if purge {
		delete(f.files, id)
		delete(f.data, id)
		return nil
	}
	if file.DeletedAt == nil {
		now := time.Now().UTC()
		file.DeletedAt = &now
		f.files[id] = file
	}
	return nil
}

func (f *fakeService) Restore(_ context.Context, p auth.Principal, id uuid.UUID) (domain.File, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	file, ok := f.files[id]
	if !ok {
		return domain.File{}, domain.ErrNotFound
	}
	if !p.Has(auth.ScopeAdmin) && file.OwnerID != p.KeyID {
		return domain.File{}, domain.ErrForbidden
	}
	file.DeletedAt = nil
	f.files[id] = file
	return file, nil
}

func (f *fakeService) BatchDelete(ctx context.Context, p auth.Principal, ids []uuid.UUID, purge bool) (service.BatchDeleteResult, error) {
	res := service.BatchDeleteResult{Deleted: make([]uuid.UUID, 0, len(ids))}
	for _, id := range ids {
		if err := f.Delete(ctx, p, id, purge); err != nil {
			if res.Errors == nil {
				res.Errors = make(map[uuid.UUID]string)
			}
			res.Errors[id] = err.Error()
			continue
		}
		res.Deleted = append(res.Deleted, id)
	}
	return res, nil
}

func (f *fakeService) BatchRestore(ctx context.Context, p auth.Principal, ids []uuid.UUID) (service.BatchRestoreResult, error) {
	res := service.BatchRestoreResult{Restored: make([]uuid.UUID, 0, len(ids))}
	for _, id := range ids {
		if _, err := f.Restore(ctx, p, id); err != nil {
			if res.Errors == nil {
				res.Errors = make(map[uuid.UUID]string)
			}
			res.Errors[id] = err.Error()
			continue
		}
		res.Restored = append(res.Restored, id)
	}
	return res, nil
}

func (f *fakeService) UploadExisting(_ context.Context, req service.InstantUploadRequest) (service.UploadResult, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	var source *domain.File
	for _, file := range f.files {
		if file.OwnerID == req.Principal.KeyID && file.Hash == req.Hash && file.DeletedAt == nil {
			if source == nil || file.CreatedAt.After(source.CreatedAt) {
				cpy := file
				source = &cpy
			}
		}
	}
	if source == nil {
		return service.UploadResult{}, domain.ErrNotFound
	}
	if req.Size >= 0 && req.Size != source.Size {
		return service.UploadResult{}, domain.ErrInvalid
	}
	id := uuid.New()
	if req.FileID != nil {
		id = *req.FileID
	}
	file := domain.File{
		ID: id, OwnerID: req.Principal.KeyID, Name: req.Name, ContentType: source.ContentType,
		Size: source.Size, Hash: req.Hash, CreatedAt: time.Now().UTC(),
	}
	f.files[id] = file
	f.data[id] = f.data[source.ID]
	f.hashes[req.Hash] = true
	f.blobSizes[req.Hash] = source.Size
	return service.UploadResult{File: file, FileCreated: true, BlobCreated: false}, nil
}

func (f *fakeService) CreateShare(_ context.Context, req service.CreateShareRequest) (service.ShareResult, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	file, ok := f.files[req.FileID]
	if !ok || file.OwnerID != req.Principal.KeyID {
		return service.ShareResult{}, domain.ErrNotFound
	}
	if file.DeletedAt != nil {
		return service.ShareResult{}, domain.ErrConflict
	}
	token, hash, prefix, err := auth.GenerateShareToken()
	if err != nil {
		return service.ShareResult{}, err
	}
	now := time.Now().UTC()
	share := domain.Share{
		ID: uuid.New(), FileID: file.ID, OwnerID: req.Principal.KeyID,
		TokenPrefix: prefix, TokenHash: hash, MaxDownloads: req.MaxDownloads, CreatedAt: now,
	}
	if req.ExpiresIn > 0 {
		expires := now.Add(req.ExpiresIn)
		share.ExpiresAt = &expires
	}
	f.shares[share.ID] = share
	return service.ShareResult{Share: share, Token: token}, nil
}

func (f *fakeService) ListShares(_ context.Context, p auth.Principal, fileID *uuid.UUID, limit int) ([]domain.Share, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	out := make([]domain.Share, 0, len(f.shares))
	for _, sh := range f.shares {
		if !p.Has(auth.ScopeAdmin) && sh.OwnerID != p.KeyID {
			continue
		}
		if fileID != nil && sh.FileID != *fileID {
			continue
		}
		out = append(out, sh)
	}
	if len(out) > limit {
		out = out[:limit]
	}
	return out, nil
}

func (f *fakeService) RevokeShare(_ context.Context, p auth.Principal, id uuid.UUID) (domain.Share, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	share, ok := f.shares[id]
	if !ok {
		return domain.Share{}, domain.ErrNotFound
	}
	if !p.Has(auth.ScopeAdmin) && share.OwnerID != p.KeyID {
		return domain.Share{}, domain.ErrForbidden
	}
	now := time.Now().UTC()
	share.RevokedAt = &now
	f.shares[id] = share
	return share, nil
}

func (f *fakeService) DownloadShared(_ context.Context, token string, consume bool) (service.SharedDownload, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	hash := auth.HashToken(token)
	var share domain.Share
	found := false
	for _, sh := range f.shares {
		if sh.TokenHash == hash {
			share, found = sh, true
			break
		}
	}
	if !found {
		return service.SharedDownload{}, domain.ErrNotFound
	}
	if !share.Active(time.Now().UTC()) {
		return service.SharedDownload{}, domain.ErrGone
	}
	file, ok := f.files[share.FileID]
	if !ok || file.DeletedAt != nil {
		return service.SharedDownload{}, domain.ErrNotFound
	}
	if consume {
		share.DownloadCount++
		f.shares[share.ID] = share
	}
	return service.SharedDownload{
		Share: share, File: file, Body: io.NopCloser(bytes.NewReader(f.data[file.ID])),
	}, nil
}

func (f *fakeService) HasHash(_ context.Context, p auth.Principal, hash [32]byte) (int64, bool, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	for _, file := range f.files {
		if file.Hash == hash && file.DeletedAt == nil && (file.OwnerID == p.KeyID || p.Has(auth.ScopeAdmin)) {
			return file.Size, true, nil
		}
	}
	return 0, false, nil
}

type fakeKeys struct {
	keys map[[32]byte]auth.Key
}

func (f *fakeKeys) FindAPIKey(_ context.Context, hash [32]byte) (auth.Key, error) {
	if k, ok := f.keys[hash]; ok {
		return k, nil
	}
	return auth.Key{}, auth.ErrKeyNotFound
}

type testAPI struct {
	server *Server
	svc    *fakeService
	keys   *fakeKeys
	token  string
	key    auth.Key
}

type testAPIOptions struct {
	maxUpload      int64
	metricsEnabled bool
	limiter        *ratelimit.Limiter
	ready          func(context.Context) error
	scopes         []auth.Scope
	quota          int64
}

func newTestAPI(t *testing.T, opts testAPIOptions) *testAPI {
	t.Helper()
	if opts.maxUpload == 0 {
		opts.maxUpload = 1 << 20
	}
	if opts.scopes == nil {
		opts.scopes = []auth.Scope{auth.ScopeRead, auth.ScopeWrite}
	}
	token, hash, prefix, err := auth.GenerateToken()
	if err != nil {
		t.Fatal(err)
	}
	key := auth.Key{
		ID: uuid.New(), Name: "test", Hash: hash, Prefix: prefix, Scopes: opts.scopes, CreatedAt: time.Now(),
	}
	keys := &fakeKeys{keys: map[[32]byte]auth.Key{hash: key}}
	svc := newFakeService(opts.maxUpload)
	svc.quota = opts.quota
	srv, err := New(Options{
		Service:        svc,
		Keys:           keys,
		Logger:         slog.New(slog.DiscardHandler),
		Metrics:        metrics.NewRegistry(),
		RateLimiter:    opts.limiter,
		MaxUploadBytes: opts.maxUpload,
		MetricsEnabled: opts.metricsEnabled,
		Version:        version.Info{Version: "test"},
		Ready:          opts.ready,
	})
	if err != nil {
		t.Fatal(err)
	}
	return &testAPI{server: srv, svc: svc, keys: keys, token: token, key: key}
}

func (a *testAPI) request(t *testing.T, method, path string, body io.Reader, headers map[string]string) *httptest.ResponseRecorder {
	t.Helper()
	req := httptest.NewRequest(method, path, body)
	if headers == nil || headers["Authorization"] == "" {
		req.Header.Set("Authorization", "Bearer "+a.token)
	}
	for k, v := range headers {
		req.Header.Set(k, v)
	}
	rec := httptest.NewRecorder()
	a.server.Handler().ServeHTTP(rec, req)
	return rec
}

func decodeJSON[T any](t *testing.T, rec *httptest.ResponseRecorder) T {
	t.Helper()
	var out T
	if err := json.Unmarshal(rec.Body.Bytes(), &out); err != nil {
		t.Fatalf("decode response: %v (body=%s)", err, rec.Body.String())
	}
	return out
}

func TestAuthentication(t *testing.T) {
	t.Parallel()
	api := newTestAPI(t, testAPIOptions{})

	cases := []struct {
		name   string
		header string
		status int
	}{
		{"missing", "", http.StatusUnauthorized},
		{"malformed", "Basic abc", http.StatusUnauthorized},
		{"bad shape", "Bearer nope", http.StatusUnauthorized},
		{"unknown", "Bearer pnk_aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa", http.StatusUnauthorized},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			rec := api.request(t, http.MethodGet, "/api/v1/files", nil, map[string]string{"Authorization": tc.header})
			if rec.Code != tc.status {
				t.Fatalf("status = %d, want %d", rec.Code, tc.status)
			}
			var body errorResponse
			if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil {
				t.Fatalf("error body: %v", err)
			}
			if body.Error.Code != "unauthorized" {
				t.Fatalf("code = %q", body.Error.Code)
			}
			if tc.status == http.StatusUnauthorized && rec.Header().Get("WWW-Authenticate") == "" {
				t.Fatal("missing WWW-Authenticate header")
			}
		})
	}

	rec := api.request(t, http.MethodGet, "/api/v1/whoami", nil, nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("whoami status = %d", rec.Code)
	}
	who := decodeJSON[map[string]any](t, rec)
	if who["key_id"] != api.key.ID.String() {
		t.Fatalf("whoami key_id = %v", who["key_id"])
	}
}

func TestScopeEnforcement(t *testing.T) {
	t.Parallel()
	api := newTestAPI(t, testAPIOptions{scopes: []auth.Scope{auth.ScopeRead}})
	rec := api.request(t, http.MethodPost, "/api/v1/files", bytes.NewReader([]byte("x")), map[string]string{
		"X-File-Name": "a.txt",
	})
	if rec.Code != http.StatusForbidden {
		t.Fatalf("status = %d, want 403", rec.Code)
	}
	var body errorResponse
	_ = json.Unmarshal(rec.Body.Bytes(), &body)
	if body.Error.Code != "forbidden" {
		t.Fatalf("code = %q", body.Error.Code)
	}
}

func TestFileLifecycle(t *testing.T) {
	t.Parallel()
	api := newTestAPI(t, testAPIOptions{})

	// Upload.
	rec := api.request(t, http.MethodPost, "/api/v1/files?name=greeting.txt", bytes.NewReader([]byte("hello world")), map[string]string{
		"Content-Type": "text/plain",
	})
	if rec.Code != http.StatusCreated {
		t.Fatalf("upload status = %d body=%s", rec.Code, rec.Body.String())
	}
	created := decodeJSON[fileResponse](t, rec)
	if created.Name != "greeting.txt" || created.Size != 11 {
		t.Fatalf("created = %+v", created)
	}
	if loc := rec.Header().Get("Location"); loc != "/api/v1/files/"+created.ID.String() {
		t.Fatalf("Location = %q", loc)
	}
	if rec.Header().Get("X-Request-Id") == "" {
		t.Fatal("missing request id header")
	}

	// A second file with identical content shares the blob.
	rec = api.request(t, http.MethodPost, "/api/v1/files", bytes.NewReader([]byte("hello world")), map[string]string{
		"X-File-Name": "copy.txt",
	})
	if rec.Code != http.StatusCreated {
		t.Fatalf("second upload status = %d", rec.Code)
	}
	second := decodeJSON[fileResponse](t, rec)
	if !second.Deduplicated {
		t.Fatal("expected deduplicated=true")
	}
	if second.Hash != created.Hash {
		t.Fatal("hash mismatch")
	}

	// Metadata.
	rec = api.request(t, http.MethodGet, "/api/v1/files/"+created.ID.String(), nil, nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("get status = %d", rec.Code)
	}
	got := decodeJSON[fileResponse](t, rec)
	if got.ETag != created.ETag {
		t.Fatalf("etag mismatch: %q != %q", got.ETag, created.ETag)
	}

	// List.
	rec = api.request(t, http.MethodGet, "/api/v1/files?limit=10", nil, nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("list status = %d", rec.Code)
	}
	list := decodeJSON[listResponse](t, rec)
	if len(list.Items) != 2 {
		t.Fatalf("list items = %d", len(list.Items))
	}

	// Content.
	rec = api.request(t, http.MethodGet, "/api/v1/files/"+created.ID.String()+"/content", nil, nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("download status = %d", rec.Code)
	}
	if rec.Body.String() != "hello world" {
		t.Fatalf("body = %q", rec.Body.String())
	}
	if rec.Header().Get("Content-Length") != "11" {
		t.Fatalf("Content-Length = %q", rec.Header().Get("Content-Length"))
	}
	if cd := rec.Header().Get("Content-Disposition"); cd == "" {
		t.Fatal("missing Content-Disposition")
	}
	if rec.Header().Get("ETag") != created.ETag {
		t.Fatal("download ETag mismatch")
	}

	// Conditional GET.
	rec = api.request(t, http.MethodGet, "/api/v1/files/"+created.ID.String()+"/content", nil, map[string]string{
		"If-None-Match": created.ETag,
	})
	if rec.Code != http.StatusNotModified || rec.Body.Len() != 0 {
		t.Fatalf("conditional get = %d, %d bytes", rec.Code, rec.Body.Len())
	}

	// HEAD.
	rec = api.request(t, http.MethodHead, "/api/v1/files/"+created.ID.String()+"/content", nil, nil)
	if rec.Code != http.StatusOK || rec.Body.Len() != 0 {
		t.Fatalf("head = %d, %d bytes", rec.Code, rec.Body.Len())
	}
	if rec.Header().Get("Content-Length") != "11" {
		t.Fatalf("head Content-Length = %q", rec.Header().Get("Content-Length"))
	}

	// Delete.
	rec = api.request(t, http.MethodDelete, "/api/v1/files/"+created.ID.String(), nil, nil)
	if rec.Code != http.StatusNoContent {
		t.Fatalf("delete status = %d", rec.Code)
	}
	rec = api.request(t, http.MethodGet, "/api/v1/files/"+created.ID.String(), nil, nil)
	if rec.Code != http.StatusNotFound {
		t.Fatalf("get after delete = %d", rec.Code)
	}
}

func TestUploadValidation(t *testing.T) {
	t.Parallel()
	api := newTestAPI(t, testAPIOptions{maxUpload: 10})

	// Missing name.
	rec := api.request(t, http.MethodPost, "/api/v1/files", bytes.NewReader([]byte("x")), nil)
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("missing name status = %d", rec.Code)
	}

	// Invalid UUID.
	rec = api.request(t, http.MethodPost, "/api/v1/files", bytes.NewReader([]byte("x")), map[string]string{
		"X-File-Name": "a.txt",
		"X-File-Id":   "not-a-uuid",
	})
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("bad uuid status = %d", rec.Code)
	}

	// Declared Content-Length above the limit is rejected before reading.
	rec = api.request(t, http.MethodPost, "/api/v1/files", bytes.NewReader([]byte("0123456789abc")), map[string]string{
		"X-File-Name": "big.txt",
	})
	if rec.Code != http.StatusRequestEntityTooLarge {
		t.Fatalf("too large status = %d body=%s", rec.Code, rec.Body.String())
	}

	// Chunked body above the limit (no Content-Length).
	req := httptest.NewRequest(http.MethodPost, "/api/v1/files", io.NopCloser(bytes.NewReader([]byte("0123456789abc"))))
	req.ContentLength = -1
	req.Header.Set("Authorization", "Bearer "+api.token)
	req.Header.Set("X-File-Name", "big.txt")
	rec = httptest.NewRecorder()
	api.server.Handler().ServeHTTP(rec, req)
	if rec.Code != http.StatusRequestEntityTooLarge {
		t.Fatalf("chunked too large status = %d body=%s", rec.Code, rec.Body.String())
	}
}

func TestFileNotFoundAndInvalidID(t *testing.T) {
	t.Parallel()
	api := newTestAPI(t, testAPIOptions{})
	rec := api.request(t, http.MethodGet, "/api/v1/files/"+uuid.New().String(), nil, nil)
	if rec.Code != http.StatusNotFound {
		t.Fatalf("status = %d", rec.Code)
	}
	rec = api.request(t, http.MethodGet, "/api/v1/files/not-a-uuid", nil, nil)
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("status = %d", rec.Code)
	}
	rec = api.request(t, http.MethodGet, "/nope", nil, nil)
	if rec.Code != http.StatusNotFound {
		t.Fatalf("unknown route status = %d", rec.Code)
	}
}

func TestHealthAndMetrics(t *testing.T) {
	t.Parallel()
	api := newTestAPI(t, testAPIOptions{metricsEnabled: true, ready: func(context.Context) error {
		return errors.New("db down")
	}})

	rec := api.request(t, http.MethodGet, "/healthz", nil, nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("healthz = %d", rec.Code)
	}
	rec = api.request(t, http.MethodGet, "/readyz", nil, nil)
	if rec.Code != http.StatusServiceUnavailable {
		t.Fatalf("readyz = %d", rec.Code)
	}
	api.request(t, http.MethodGet, "/healthz", nil, nil)
	rec = api.request(t, http.MethodGet, "/metrics", nil, nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("metrics = %d", rec.Code)
	}
	out := rec.Body.String()
	for _, want := range []string{"http_requests_total", "http_request_duration_seconds"} {
		if !bytes.Contains(rec.Body.Bytes(), []byte(want)) {
			t.Fatalf("metrics missing %q:\n%s", want, out)
		}
	}
}

func TestMetricsDisabled(t *testing.T) {
	t.Parallel()
	api := newTestAPI(t, testAPIOptions{})
	rec := api.request(t, http.MethodGet, "/metrics", nil, nil)
	if rec.Code != http.StatusNotFound {
		t.Fatalf("metrics = %d", rec.Code)
	}
}

func TestRateLimit(t *testing.T) {
	t.Parallel()
	api := newTestAPI(t, testAPIOptions{limiter: ratelimit.New(0.001, 1)})
	rec := api.request(t, http.MethodGet, "/api/v1/files", nil, nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("first request = %d", rec.Code)
	}
	rec = api.request(t, http.MethodGet, "/api/v1/files", nil, nil)
	if rec.Code != http.StatusTooManyRequests {
		t.Fatalf("second request = %d, want 429", rec.Code)
	}
	if rec.Header().Get("Retry-After") != "1" {
		t.Fatal("missing Retry-After header")
	}
}

func TestDownloadPermissionDenied(t *testing.T) {
	t.Parallel()
	owner := newTestAPI(t, testAPIOptions{})
	other := newTestAPI(t, testAPIOptions{})

	rec := owner.request(t, http.MethodPost, "/api/v1/files", bytes.NewReader([]byte("secret")), map[string]string{
		"X-File-Name": "secret.txt",
	})
	if rec.Code != http.StatusCreated {
		t.Fatalf("upload = %d", rec.Code)
	}
	file := decodeJSON[fileResponse](t, rec)

	// Share the service instance with a different key.
	other.server.svc = owner.svc
	rec = other.request(t, http.MethodGet, "/api/v1/files/"+file.ID.String()+"/content", nil, nil)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("status = %d, want 403", rec.Code)
	}
}

func TestIdempotentUploadViaHeader(t *testing.T) {
	t.Parallel()
	api := newTestAPI(t, testAPIOptions{})
	id := uuid.New()
	headers := map[string]string{"X-File-Name": "a.txt", "X-File-Id": id.String()}
	rec := api.request(t, http.MethodPost, "/api/v1/files", bytes.NewReader([]byte("data")), headers)
	if rec.Code != http.StatusCreated {
		t.Fatalf("first = %d", rec.Code)
	}
	rec = api.request(t, http.MethodPost, "/api/v1/files", bytes.NewReader([]byte("data")), headers)
	if rec.Code != http.StatusOK {
		t.Fatalf("retry = %d", rec.Code)
	}
	resp := decodeJSON[fileResponse](t, rec)
	if resp.ID != id {
		t.Fatalf("id = %s, want %s", resp.ID, id)
	}
	rec = api.request(t, http.MethodPost, "/api/v1/files", bytes.NewReader([]byte("other")), headers)
	if rec.Code != http.StatusConflict {
		t.Fatalf("conflict = %d", rec.Code)
	}
}

func TestRangeRequests(t *testing.T) {
	t.Parallel()
	api := newTestAPI(t, testAPIOptions{})
	rec := api.request(t, http.MethodPost, "/api/v1/files", bytes.NewReader([]byte("0123456789")), map[string]string{
		"X-File-Name": "digits.txt",
	})
	if rec.Code != http.StatusCreated {
		t.Fatalf("upload = %d", rec.Code)
	}
	file := decodeJSON[fileResponse](t, rec)
	path := "/api/v1/files/" + file.ID.String() + "/content"

	cases := []struct {
		name        string
		rangeHeader string
		ifRange     string
		wantStatus  int
		wantBody    string
		wantRange   string
		wantLength  string
	}{
		{"bounded", "bytes=2-5", "", http.StatusPartialContent, "2345", "bytes 2-5/10", "4"},
		{"open ended", "bytes=7-", "", http.StatusPartialContent, "789", "bytes 7-9/10", "3"},
		{"suffix", "bytes=-3", "", http.StatusPartialContent, "789", "bytes 7-9/10", "3"},
		{"clamped end", "bytes=8-100", "", http.StatusPartialContent, "89", "bytes 8-9/10", "2"},
		{"unsatisfiable", "bytes=20-", "", http.StatusRequestedRangeNotSatisfiable, "", "bytes */10", ""},
		{"multiple ignored", "bytes=0-1,5-6", "", http.StatusOK, "0123456789", "", "10"},
		{"if-range mismatch", "bytes=2-5", `"deadbeef"`, http.StatusOK, "0123456789", "", "10"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			headers := map[string]string{"Range": tc.rangeHeader}
			if tc.ifRange != "" {
				headers["If-Range"] = tc.ifRange
			}
			rec := api.request(t, http.MethodGet, path, nil, headers)
			if rec.Code != tc.wantStatus {
				t.Fatalf("status = %d, want %d (body=%s)", rec.Code, tc.wantStatus, rec.Body.String())
			}
			if tc.wantBody != "" && rec.Body.String() != tc.wantBody {
				t.Fatalf("body = %q, want %q", rec.Body.String(), tc.wantBody)
			}
			if tc.wantRange != "" && rec.Header().Get("Content-Range") != tc.wantRange {
				t.Fatalf("Content-Range = %q, want %q", rec.Header().Get("Content-Range"), tc.wantRange)
			}
			if tc.wantLength != "" && rec.Header().Get("Content-Length") != tc.wantLength {
				t.Fatalf("Content-Length = %q, want %q", rec.Header().Get("Content-Length"), tc.wantLength)
			}
		})
	}

	rec = api.request(t, http.MethodHead, path, nil, map[string]string{"Range": "bytes=0-3"})
	if rec.Code != http.StatusPartialContent || rec.Body.Len() != 0 {
		t.Fatalf("HEAD range = %d, %d bytes", rec.Code, rec.Body.Len())
	}
	if rec.Header().Get("Content-Length") != "4" {
		t.Fatalf("HEAD Content-Length = %q", rec.Header().Get("Content-Length"))
	}
	if rec.Header().Get("Accept-Ranges") != "bytes" {
		t.Fatal("missing Accept-Ranges")
	}
}

func TestRecycleBinAPI(t *testing.T) {
	t.Parallel()
	api := newTestAPI(t, testAPIOptions{})
	rec := api.request(t, http.MethodPost, "/api/v1/files", bytes.NewReader([]byte("recycle me")), map[string]string{
		"X-File-Name": "trash.txt",
	})
	file := decodeJSON[fileResponse](t, rec)
	path := "/api/v1/files/" + file.ID.String()

	rec = api.request(t, http.MethodDelete, path, nil, nil)
	if rec.Code != http.StatusNoContent {
		t.Fatalf("soft delete = %d", rec.Code)
	}
	rec = api.request(t, http.MethodGet, path, nil, nil)
	if rec.Code != http.StatusNotFound {
		t.Fatalf("deleted file get = %d", rec.Code)
	}
	rec = api.request(t, http.MethodGet, "/api/v1/files?state=deleted", nil, nil)
	list := decodeJSON[listResponse](t, rec)
	if len(list.Items) != 1 || list.Items[0].DeletedAt == nil {
		t.Fatalf("trash list = %+v", list)
	}
	if rec = api.request(t, http.MethodGet, "/api/v1/files?state=bogus", nil, nil); rec.Code != http.StatusBadRequest {
		t.Fatalf("invalid state = %d", rec.Code)
	}

	rec = api.request(t, http.MethodPost, path+"/restore", nil, nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("restore = %d body=%s", rec.Code, rec.Body.String())
	}
	restored := decodeJSON[fileResponse](t, rec)
	if restored.DeletedAt != nil {
		t.Fatal("restored file still has deleted_at")
	}

	if rec = api.request(t, http.MethodDelete, path+"?purge=true", nil, nil); rec.Code != http.StatusNoContent {
		t.Fatalf("purge = %d", rec.Code)
	}
	if rec = api.request(t, http.MethodGet, path, nil, nil); rec.Code != http.StatusNotFound {
		t.Fatalf("purged file get = %d", rec.Code)
	}
}

func TestInstantUploadAndHashProbe(t *testing.T) {
	t.Parallel()
	api := newTestAPI(t, testAPIOptions{})
	rec := api.request(t, http.MethodPost, "/api/v1/files", bytes.NewReader([]byte("instant bytes")), map[string]string{
		"X-File-Name":  "source.txt",
		"Content-Type": "text/plain",
	})
	if rec.Code != http.StatusCreated {
		t.Fatalf("upload = %d", rec.Code)
	}
	source := decodeJSON[fileResponse](t, rec)

	// HEAD probe is owner-scoped and returns the size.
	rec = api.request(t, http.MethodHead, "/api/v1/blobs/"+source.Hash, nil, nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("hash probe = %d", rec.Code)
	}
	if rec.Header().Get("X-Blob-Size") != "13" || rec.Body.Len() != 0 {
		t.Fatalf("probe headers = %v, body=%d", rec.Header(), rec.Body.Len())
	}
	rec = api.request(t, http.MethodGet, "/api/v1/blobs/"+source.Hash, nil, nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("hash get = %d", rec.Code)
	}
	probe := decodeJSON[map[string]any](t, rec)
	if probe["exists"] != true || probe["size"].(float64) != 13 {
		t.Fatalf("probe = %+v", probe)
	}

	// Instant upload creates a second file without re-uploading bytes.
	body, _ := json.Marshal(map[string]any{
		"hash": source.Hash, "name": "copy.txt", "content_type": "text/plain", "size": 13,
	})
	rec = api.request(t, http.MethodPost, "/api/v1/files/instant", bytes.NewReader(body), nil)
	if rec.Code != http.StatusCreated {
		t.Fatalf("instant upload = %d body=%s", rec.Code, rec.Body.String())
	}
	copied := decodeJSON[fileResponse](t, rec)
	if !copied.Deduplicated || copied.Hash != source.Hash {
		t.Fatalf("instant result = %+v", copied)
	}
	rec = api.request(t, http.MethodGet, "/api/v1/files/"+copied.ID.String()+"/content", nil, nil)
	if rec.Body.String() != "instant bytes" {
		t.Fatalf("content = %q", rec.Body.String())
	}

	// Unknown hash and size mismatch.
	unknown := strings.Repeat("ab", 32)
	rec = api.request(t, http.MethodHead, "/api/v1/blobs/"+unknown, nil, nil)
	if rec.Code != http.StatusNotFound {
		t.Fatalf("unknown probe = %d", rec.Code)
	}
	body, _ = json.Marshal(map[string]any{"hash": source.Hash, "name": "bad.txt", "size": 1})
	if rec = api.request(t, http.MethodPost, "/api/v1/files/instant", bytes.NewReader(body), nil); rec.Code != http.StatusBadRequest {
		t.Fatalf("size mismatch = %d", rec.Code)
	}

	// Another key cannot probe or claim the content.
	other := newTestAPI(t, testAPIOptions{})
	other.server.svc = api.svc
	if rec = other.request(t, http.MethodHead, "/api/v1/blobs/"+source.Hash, nil, nil); rec.Code != http.StatusNotFound {
		t.Fatalf("foreign probe = %d", rec.Code)
	}
	if rec = other.request(t, http.MethodPost, "/api/v1/files/instant", bytes.NewReader(body), nil); rec.Code != http.StatusNotFound {
		t.Fatalf("foreign instant = %d", rec.Code)
	}
}

func TestBatchDeleteAPI(t *testing.T) {
	t.Parallel()
	api := newTestAPI(t, testAPIOptions{})
	var ids []string
	for i := 0; i < 2; i++ {
		rec := api.request(t, http.MethodPost, "/api/v1/files", bytes.NewReader([]byte{byte('a' + i)}), map[string]string{
			"X-File-Name": "f.txt",
		})
		file := decodeJSON[fileResponse](t, rec)
		ids = append(ids, file.ID.String())
	}
	body, _ := json.Marshal(map[string]any{"ids": ids})
	rec := api.request(t, http.MethodPost, "/api/v1/files/batch-delete", bytes.NewReader(body), nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("batch = %d body=%s", rec.Code, rec.Body.String())
	}
	var res service.BatchDeleteResult
	if err := json.Unmarshal(rec.Body.Bytes(), &res); err != nil {
		t.Fatal(err)
	}
	if len(res.Deleted) != 2 || len(res.Errors) != 0 {
		t.Fatalf("batch result = %+v", res)
	}
	rec = api.request(t, http.MethodGet, "/api/v1/files?state=deleted", nil, nil)
	if list := decodeJSON[listResponse](t, rec); len(list.Items) != 2 {
		t.Fatalf("trash items = %d", len(list.Items))
	}
}

func TestQuotaErrorMapping(t *testing.T) {
	t.Parallel()
	api := newTestAPI(t, testAPIOptions{quota: 5})
	rec := api.request(t, http.MethodPost, "/api/v1/files", bytes.NewReader([]byte("1234")), map[string]string{
		"X-File-Name": "a.txt",
	})
	if rec.Code != http.StatusCreated {
		t.Fatalf("first upload = %d", rec.Code)
	}
	rec = api.request(t, http.MethodPost, "/api/v1/files", bytes.NewReader([]byte("5678")), map[string]string{
		"X-File-Name": "b.txt",
	})
	if rec.Code != http.StatusInsufficientStorage {
		t.Fatalf("quota status = %d body=%s", rec.Code, rec.Body.String())
	}
	var body errorResponse
	_ = json.Unmarshal(rec.Body.Bytes(), &body)
	if body.Error.Code != "quota_exceeded" {
		t.Fatalf("code = %q", body.Error.Code)
	}
}

type shareCreateResponse struct {
	Share shareResponse `json:"share"`
	Token string        `json:"token"`
	URL   string        `json:"url"`
}

func (a *testAPI) publicRequest(t *testing.T, method, path string) *httptest.ResponseRecorder {
	t.Helper()
	req := httptest.NewRequest(method, path, nil)
	rec := httptest.NewRecorder()
	a.server.Handler().ServeHTTP(rec, req)
	return rec
}

func TestShareLinks(t *testing.T) {
	t.Parallel()
	api := newTestAPI(t, testAPIOptions{})
	rec := api.request(t, http.MethodPost, "/api/v1/files", bytes.NewReader([]byte("shared via link")), map[string]string{
		"X-File-Name": "shared.txt",
	})
	if rec.Code != http.StatusCreated {
		t.Fatalf("upload = %d", rec.Code)
	}
	file := decodeJSON[fileResponse](t, rec)

	body, _ := json.Marshal(map[string]any{"expires_in_seconds": 3600, "max_downloads": 2})
	rec = api.request(t, http.MethodPost, "/api/v1/files/"+file.ID.String()+"/shares", bytes.NewReader(body), nil)
	if rec.Code != http.StatusCreated {
		t.Fatalf("create share = %d body=%s", rec.Code, rec.Body.String())
	}
	created := decodeJSON[shareCreateResponse](t, rec)
	if !strings.HasPrefix(created.Token, auth.ShareTokenPrefix) {
		t.Fatalf("token = %q", created.Token)
	}
	if created.URL != "/api/v1/shares/"+created.Token+"/content" {
		t.Fatalf("url = %q", created.URL)
	}
	if !created.Share.Active || created.Share.MaxDownloads != 2 {
		t.Fatalf("share = %+v", created.Share)
	}

	// Public access needs no API key. HEAD does not consume the budget.
	rec = api.publicRequest(t, http.MethodHead, created.URL)
	if rec.Code != http.StatusOK || rec.Header().Get("Content-Length") != "15" {
		t.Fatalf("public HEAD = %d len=%q", rec.Code, rec.Header().Get("Content-Length"))
	}
	for i := 0; i < 2; i++ {
		rec = api.publicRequest(t, http.MethodGet, created.URL)
		if rec.Code != http.StatusOK || rec.Body.String() != "shared via link" {
			t.Fatalf("public GET %d = %d %q", i, rec.Code, rec.Body.String())
		}
	}
	rec = api.publicRequest(t, http.MethodGet, created.URL)
	if rec.Code != http.StatusGone {
		t.Fatalf("exhausted share = %d", rec.Code)
	}

	// Listing hides tokens and shows counters.
	rec = api.request(t, http.MethodGet, "/api/v1/shares?file_id="+file.ID.String(), nil, nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("list shares = %d", rec.Code)
	}
	if bytes.Contains(rec.Body.Bytes(), []byte(created.Token)) {
		t.Fatal("share token leaked in listing")
	}
	var listed struct {
		Items []shareResponse `json:"items"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &listed); err != nil {
		t.Fatal(err)
	}
	if len(listed.Items) != 1 || listed.Items[0].DownloadCount != 2 || listed.Items[0].Active {
		t.Fatalf("listed = %+v", listed.Items)
	}

	// Revocation is owner-only and immediate.
	other := newTestAPI(t, testAPIOptions{})
	other.server.svc = api.svc
	if rec = other.request(t, http.MethodDelete, "/api/v1/shares/"+created.Share.ID.String(), nil, nil); rec.Code != http.StatusForbidden {
		t.Fatalf("foreign revoke = %d", rec.Code)
	}
	if rec = api.request(t, http.MethodDelete, "/api/v1/shares/"+created.Share.ID.String(), nil, nil); rec.Code != http.StatusNoContent {
		t.Fatalf("revoke = %d", rec.Code)
	}
	if rec = api.publicRequest(t, http.MethodGet, created.URL); rec.Code != http.StatusGone {
		t.Fatalf("revoked share = %d", rec.Code)
	}
}

func TestShareValidationAndTrash(t *testing.T) {
	t.Parallel()
	api := newTestAPI(t, testAPIOptions{})
	rec := api.request(t, http.MethodPost, "/api/v1/files", bytes.NewReader([]byte("trash share")), map[string]string{
		"X-File-Name": "a.txt",
	})
	file := decodeJSON[fileResponse](t, rec)

	// Negative expiry is rejected.
	body, _ := json.Marshal(map[string]any{"expires_in_seconds": -1})
	if rec = api.request(t, http.MethodPost, "/api/v1/files/"+file.ID.String()+"/shares", bytes.NewReader(body), nil); rec.Code != http.StatusBadRequest {
		t.Fatalf("negative expiry = %d", rec.Code)
	}
	// Unknown file.
	body, _ = json.Marshal(map[string]any{})
	if rec = api.request(t, http.MethodPost, "/api/v1/files/"+uuid.New().String()+"/shares", bytes.NewReader(body), nil); rec.Code != http.StatusNotFound {
		t.Fatalf("unknown file share = %d", rec.Code)
	}

	// Once the file is in the recycle bin the link stops working.
	rec = api.request(t, http.MethodPost, "/api/v1/files/"+file.ID.String()+"/shares", bytes.NewReader(body), nil)
	created := decodeJSON[shareCreateResponse](t, rec)
	if rec = api.request(t, http.MethodDelete, "/api/v1/files/"+file.ID.String(), nil, nil); rec.Code != http.StatusNoContent {
		t.Fatalf("soft delete = %d", rec.Code)
	}
	if rec = api.publicRequest(t, http.MethodGet, created.URL); rec.Code != http.StatusNotFound {
		t.Fatalf("trashed share = %d", rec.Code)
	}
}

func TestBatchRestoreAPI(t *testing.T) {
	t.Parallel()
	api := newTestAPI(t, testAPIOptions{})
	var ids []string
	for i := 0; i < 2; i++ {
		rec := api.request(t, http.MethodPost, "/api/v1/files", bytes.NewReader([]byte{byte('a' + i)}), map[string]string{
			"X-File-Name": "r.txt",
		})
		ids = append(ids, decodeJSON[fileResponse](t, rec).ID.String())
	}
	body, _ := json.Marshal(map[string]any{"ids": ids})
	if rec := api.request(t, http.MethodPost, "/api/v1/files/batch-delete", bytes.NewReader(body), nil); rec.Code != http.StatusOK {
		t.Fatalf("batch delete = %d", rec.Code)
	}
	rec := api.request(t, http.MethodPost, "/api/v1/files/batch-restore", bytes.NewReader(body), nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("batch restore = %d body=%s", rec.Code, rec.Body.String())
	}
	var res service.BatchRestoreResult
	if err := json.Unmarshal(rec.Body.Bytes(), &res); err != nil {
		t.Fatal(err)
	}
	if len(res.Restored) != 2 || len(res.Errors) != 0 {
		t.Fatalf("restore = %+v", res)
	}
	rec = api.request(t, http.MethodGet, "/api/v1/files?state=deleted", nil, nil)
	if list := decodeJSON[listResponse](t, rec); len(list.Items) != 0 {
		t.Fatalf("trash not empty: %d", len(list.Items))
	}
}
