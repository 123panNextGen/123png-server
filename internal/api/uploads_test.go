package api

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"io"
	"net/http"
	"strconv"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/123panNextGen/123png-server/internal/auth"
	"github.com/123panNextGen/123png-server/internal/domain"
	"github.com/123panNextGen/123png-server/internal/service"
)

func (f *fakeService) CreateMultipart(_ context.Context, req service.CreateMultipartRequest) (domain.UploadSession, error) {
	name, err := service.ValidateFileName(req.Name)
	if err != nil {
		return domain.UploadSession{}, err
	}
	if req.Size <= 0 || req.Size > f.max {
		return domain.UploadSession{}, domain.ErrTooLarge
	}
	partSize := req.PartSize
	if partSize == 0 {
		partSize = 1 << 20
	}
	if req.Size > partSize*service.MaxUploadParts {
		return domain.UploadSession{}, domain.ErrInvalid
	}
	now := time.Now().UTC()
	fileID := uuid.New()
	up := domain.UploadSession{
		ID: uuid.New(), OwnerID: req.Principal.UserID, Name: name,
		ContentType: req.ContentType, Size: req.Size, PartSize: partSize,
		Hash: req.Hash, Status: domain.UploadActive, FileID: &fileID,
		CreatedAt: now, ExpiresAt: now.Add(time.Hour),
	}
	f.mu.Lock()
	f.uploads[up.ID] = up
	f.upParts[up.ID] = make(map[int][]byte)
	f.upMeta[up.ID] = make(map[int]domain.UploadPart)
	f.mu.Unlock()
	return up, nil
}

func (f *fakeService) UploadMultipartPart(_ context.Context, req service.UploadPartRequest) (domain.UploadPart, error) {
	f.mu.Lock()
	up, ok := f.uploads[req.UploadID]
	if !ok {
		f.mu.Unlock()
		return domain.UploadPart{}, domain.ErrNotFound
	}
	if !req.Principal.Has(auth.ScopeAdmin) && up.OwnerID != req.Principal.UserID {
		f.mu.Unlock()
		return domain.UploadPart{}, domain.ErrNotFound
	}
	f.mu.Unlock()
	if up.Status != domain.UploadActive {
		return domain.UploadPart{}, domain.ErrConflict
	}
	count := up.PartCount()
	if req.PartNumber < 1 || req.PartNumber > count {
		return domain.UploadPart{}, domain.ErrInvalid
	}
	data, err := io.ReadAll(req.Body)
	if err != nil {
		return domain.UploadPart{}, err
	}
	want := up.PartSize
	if req.PartNumber == count {
		want = up.Size - int64(count-1)*up.PartSize
	}
	if int64(len(data)) != want {
		return domain.UploadPart{}, domain.ErrInvalid
	}
	h := sha256.Sum256(data)
	part := domain.UploadPart{UploadID: up.ID, Number: req.PartNumber, Size: int64(len(data)), Hash: h, CreatedAt: time.Now().UTC()}
	f.mu.Lock()
	f.upParts[up.ID][req.PartNumber] = data
	f.upMeta[up.ID][req.PartNumber] = part
	f.mu.Unlock()
	return part, nil
}

func (f *fakeService) GetMultipart(_ context.Context, p auth.Principal, id uuid.UUID) (service.MultipartView, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	up, ok := f.uploads[id]
	if !ok || (!p.Has(auth.ScopeAdmin) && up.OwnerID != p.UserID) {
		return service.MultipartView{}, domain.ErrNotFound
	}
	view := service.MultipartView{Session: up}
	for _, part := range f.upMeta[id] {
		view.Parts = append(view.Parts, part)
		view.UploadedBytes += part.Size
	}
	return view, nil
}

func (f *fakeService) ListMultipart(_ context.Context, p auth.Principal, limit int) ([]domain.UploadSession, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	var out []domain.UploadSession
	for _, up := range f.uploads {
		if up.OwnerID == p.UserID && up.Status == domain.UploadActive {
			out = append(out, up)
		}
	}
	if len(out) > limit {
		out = out[:limit]
	}
	return out, nil
}

func (f *fakeService) CompleteMultipart(ctx context.Context, req service.CompleteMultipartRequest) (service.UploadResult, error) {
	f.mu.Lock()
	up, ok := f.uploads[req.UploadID]
	if !ok || (!req.Principal.Has(auth.ScopeAdmin) && up.OwnerID != req.Principal.UserID) {
		f.mu.Unlock()
		return service.UploadResult{}, domain.ErrNotFound
	}
	if up.Status == domain.UploadCompleted {
		file := f.files[*up.FileID]
		f.mu.Unlock()
		return service.UploadResult{File: file}, nil
	}
	if up.Status != domain.UploadActive {
		f.mu.Unlock()
		return service.UploadResult{}, domain.ErrGone
	}
	parts := f.upParts[up.ID]
	if len(parts) != up.PartCount() {
		f.mu.Unlock()
		return service.UploadResult{}, domain.ErrInvalid
	}
	var content []byte
	for i := 1; i <= up.PartCount(); i++ {
		content = append(content, parts[i]...)
	}
	f.mu.Unlock()
	if req.Hash != nil && sha256.Sum256(content) != *req.Hash {
		return service.UploadResult{}, domain.ErrInvalid
	}
	res, err := f.Upload(ctx, service.UploadRequest{
		Principal: req.Principal, Name: up.Name, ContentType: up.ContentType,
		Size: int64(len(content)), Body: bytes.NewReader(content),
	})
	if err != nil {
		return service.UploadResult{}, err
	}
	f.mu.Lock()
	up.Status = domain.UploadCompleted
	up.FileID = &res.File.ID
	f.uploads[up.ID] = up
	delete(f.upParts, up.ID)
	delete(f.upMeta, up.ID)
	f.mu.Unlock()
	return res, nil
}

func (f *fakeService) AbortMultipart(_ context.Context, p auth.Principal, id uuid.UUID) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	up, ok := f.uploads[id]
	if !ok || (!p.Has(auth.ScopeAdmin) && up.OwnerID != p.UserID) {
		return domain.ErrNotFound
	}
	if up.Status == domain.UploadCompleted {
		return domain.ErrConflict
	}
	if up.Status == domain.UploadAborted {
		return nil
	}
	up.Status = domain.UploadAborted
	f.uploads[id] = up
	delete(f.upParts, id)
	delete(f.upMeta, id)
	return nil
}

func TestMultipartAPIFlow(t *testing.T) {
	a := newTestAPI(t, testAPIOptions{maxUpload: 4 << 20})
	body := `{"name":"big.bin","content_type":"application/octet-stream","size":2097152}`
	rec := a.request(t, http.MethodPost, "/api/v1/uploads", bytes.NewBufferString(body), nil)
	if rec.Code != http.StatusCreated {
		t.Fatalf("create = %d: %s", rec.Code, rec.Body)
	}
	var created uploadSessionResponse
	if err := json.Unmarshal(rec.Body.Bytes(), &created); err != nil {
		t.Fatal(err)
	}
	if created.PartSize != 1<<20 || created.PartsTotal != 2 || created.Status != domain.UploadActive {
		t.Fatalf("session = %+v", created)
	}

	first := bytes.Repeat([]byte("a"), 1<<20)
	second := bytes.Repeat([]byte("b"), 1<<20)
	for i, chunk := range [][]byte{first, second} {
		path := "/api/v1/uploads/" + created.ID.String() + "/parts/" + strconv.Itoa(i+1)
		rec = a.request(t, http.MethodPut, path, bytes.NewReader(chunk), map[string]string{"Content-Type": "application/octet-stream"})
		if rec.Code != http.StatusOK {
			t.Fatalf("part %d = %d: %s", i+1, rec.Code, rec.Body)
		}
	}
	rec = a.request(t, http.MethodGet, "/api/v1/uploads/"+created.ID.String(), nil, nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("get = %d: %s", rec.Code, rec.Body)
	}
	var view uploadSessionResponse
	_ = json.Unmarshal(rec.Body.Bytes(), &view)
	if view.UploadedBytes != 2<<20 || len(view.Parts) != 2 {
		t.Fatalf("view = %+v", view)
	}

	rec = a.request(t, http.MethodPost, "/api/v1/uploads/"+created.ID.String()+"/complete", nil, nil)
	if rec.Code != http.StatusCreated {
		t.Fatalf("complete = %d: %s", rec.Code, rec.Body)
	}
	file := decodeJSON[fileResponse](t, rec)
	want := sha256.Sum256(append(first, second...))
	if file.Size != 2<<20 || file.Hash != hex.EncodeToString(want[:]) {
		t.Fatalf("file = %+v", file)
	}

	// Completing again is idempotent.
	rec = a.request(t, http.MethodPost, "/api/v1/uploads/"+created.ID.String()+"/complete", nil, nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("repeat complete = %d: %s", rec.Code, rec.Body)
	}
	if got := decodeJSON[fileResponse](t, rec); got.ID != file.ID {
		t.Fatalf("repeat file = %+v", got)
	}

	// Completed sessions disappear from the active list.
	rec = a.request(t, http.MethodGet, "/api/v1/uploads", nil, nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("list = %d", rec.Code)
	}

	// Abort a second session.
	body = `{"name":"abort.bin","size":1048576}`
	rec = a.request(t, http.MethodPost, "/api/v1/uploads", bytes.NewBufferString(body), nil)
	var secondSession uploadSessionResponse
	_ = json.Unmarshal(rec.Body.Bytes(), &secondSession)
	rec = a.request(t, http.MethodDelete, "/api/v1/uploads/"+secondSession.ID.String(), nil, nil)
	if rec.Code != http.StatusNoContent {
		t.Fatalf("abort = %d: %s", rec.Code, rec.Body)
	}
	rec = a.request(t, http.MethodGet, "/api/v1/uploads/"+secondSession.ID.String(), nil, nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("get aborted = %d", rec.Code)
	}
	var aborted uploadSessionResponse
	_ = json.Unmarshal(rec.Body.Bytes(), &aborted)
	if aborted.Status != domain.UploadAborted {
		t.Fatalf("status = %s", aborted.Status)
	}
}
