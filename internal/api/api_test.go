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
	mu     sync.Mutex
	files  map[uuid.UUID]domain.File
	data   map[uuid.UUID][]byte
	hashes map[[32]byte]bool
	max    int64
}

func newFakeService(max int64) *fakeService {
	return &fakeService{
		files:  make(map[uuid.UUID]domain.File),
		data:   make(map[uuid.UUID][]byte),
		hashes: make(map[[32]byte]bool),
		max:    max,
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
	return file, nil
}

func (f *fakeService) List(_ context.Context, p auth.Principal, limit int, _ string) ([]domain.File, string, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	out := make([]domain.File, 0, len(f.files))
	for _, file := range f.files {
		if p.Has(auth.ScopeAdmin) || file.OwnerID == p.KeyID {
			out = append(out, file)
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].CreatedAt.After(out[j].CreatedAt) })
	if len(out) > limit {
		out = out[:limit]
	}
	return out, "", nil
}

func (f *fakeService) Delete(_ context.Context, p auth.Principal, id uuid.UUID) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	file, ok := f.files[id]
	if !ok {
		return domain.ErrNotFound
	}
	if !p.Has(auth.ScopeAdmin) && file.OwnerID != p.KeyID {
		return domain.ErrForbidden
	}
	delete(f.files, id)
	delete(f.data, id)
	return nil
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
