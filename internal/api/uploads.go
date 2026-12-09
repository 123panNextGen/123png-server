package api

import (
	"bytes"
	"encoding/json"
	"io"
	"net/http"
	"strconv"
	"time"

	"github.com/google/uuid"

	"github.com/123panNextGen/123png-server/internal/domain"
	"github.com/123panNextGen/123png-server/internal/service"
	"github.com/123panNextGen/123png-server/internal/storage/blob"
)

type uploadPartResponse struct {
	PartNumber int       `json:"part_number"`
	Size       int64     `json:"size"`
	Hash       string    `json:"hash"`
	ETag       string    `json:"etag"`
	CreatedAt  time.Time `json:"created_at"`
}

type uploadSessionResponse struct {
	ID            uuid.UUID            `json:"id"`
	Name          string               `json:"name"`
	ContentType   string               `json:"content_type"`
	Size          int64                `json:"size"`
	PartSize      int64                `json:"part_size"`
	PartsTotal    int                  `json:"parts_total"`
	Hash          string               `json:"hash,omitempty"`
	Status        domain.UploadStatus  `json:"status"`
	FileID        *uuid.UUID           `json:"file_id,omitempty"`
	CreatedAt     time.Time            `json:"created_at"`
	ExpiresAt     time.Time            `json:"expires_at"`
	CompletedAt   *time.Time           `json:"completed_at,omitempty"`
	UploadedBytes int64                `json:"uploaded_bytes"`
	Parts         []uploadPartResponse `json:"parts,omitempty"`
}

type createUploadRequest struct {
	Name        string `json:"name"`
	ContentType string `json:"content_type"`
	Size        *int64 `json:"size"`
	Hash        string `json:"hash"`
	PartSize    int64  `json:"part_size"`
}

type completeUploadRequest struct {
	Hash string `json:"hash"`
}

func toUploadSessionResponse(up domain.UploadSession, parts []domain.UploadPart, uploaded int64) uploadSessionResponse {
	resp := uploadSessionResponse{
		ID: up.ID, Name: up.Name, ContentType: up.ContentType, Size: up.Size,
		PartSize: up.PartSize, PartsTotal: up.PartCount(), Status: up.Status,
		FileID: up.FileID, CreatedAt: up.CreatedAt.UTC(), ExpiresAt: up.ExpiresAt.UTC(),
		CompletedAt: up.CompletedAt, UploadedBytes: uploaded,
	}
	if up.Hash != nil {
		resp.Hash = blob.HashHex(*up.Hash)
	}
	if up.CompletedAt != nil {
		t := up.CompletedAt.UTC()
		resp.CompletedAt = &t
	}
	for i := range parts {
		resp.Parts = append(resp.Parts, uploadPartResponse{
			PartNumber: parts[i].Number, Size: parts[i].Size,
			Hash: blob.HashHex(parts[i].Hash), ETag: `"` + blob.HashHex(parts[i].Hash) + `"`,
			CreatedAt: parts[i].CreatedAt.UTC(),
		})
	}
	return resp
}

func (s *Server) handleCreateUpload(w http.ResponseWriter, r *http.Request) {
	p, _ := PrincipalFrom(r.Context())
	var req createUploadRequest
	if !s.decodeJSON(w, r, &req) {
		return
	}
	if req.Size == nil || *req.Size <= 0 {
		writeError(w, r, http.StatusBadRequest, "invalid_request", "size must be a positive integer")
		return
	}
	var hash *[32]byte
	if req.Hash != "" {
		h, err := blob.ParseHash(req.Hash)
		if err != nil {
			writeError(w, r, http.StatusBadRequest, "invalid_request", "hash must be a 64 character SHA-256 hex string")
			return
		}
		hash = &h
	}
	up, err := s.svc.CreateMultipart(r.Context(), service.CreateMultipartRequest{
		Principal: p, Name: req.Name, ContentType: req.ContentType,
		Size: *req.Size, Hash: hash, PartSize: req.PartSize,
	})
	if err != nil {
		s.fail(w, r, err)
		return
	}
	w.Header().Set("Location", "/api/v1/uploads/"+up.ID.String())
	writeJSON(w, http.StatusCreated, toUploadSessionResponse(up, nil, 0))
}

func (s *Server) handleListUploads(w http.ResponseWriter, r *http.Request) {
	p, _ := PrincipalFrom(r.Context())
	limit, err := parseIntQuery(r)
	if err != nil {
		writeError(w, r, http.StatusBadRequest, "invalid_request", err.Error())
		return
	}
	if limit > 1000 {
		limit = 1000
	}
	uploads, err := s.svc.ListMultipart(r.Context(), p, limit)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	items := make([]uploadSessionResponse, 0, len(uploads))
	for _, up := range uploads {
		items = append(items, toUploadSessionResponse(up, nil, 0))
	}
	writeJSON(w, http.StatusOK, map[string]any{"items": items})
}

func (s *Server) handleGetUpload(w http.ResponseWriter, r *http.Request) {
	p, _ := PrincipalFrom(r.Context())
	id, ok := parsePathUUID(w, r)
	if !ok {
		return
	}
	view, err := s.svc.GetMultipart(r.Context(), p, id)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, toUploadSessionResponse(view.Session, view.Parts, view.UploadedBytes))
}

func (s *Server) handleUploadPart(w http.ResponseWriter, r *http.Request) {
	p, _ := PrincipalFrom(r.Context())
	id, ok := parsePathUUID(w, r)
	if !ok {
		return
	}
	number, err := strconv.Atoi(r.PathValue("part"))
	if err != nil || number < 1 || number > service.MaxUploadParts {
		writeError(w, r, http.StatusBadRequest, "invalid_request", "part number must be a positive integer")
		return
	}
	body := http.MaxBytesReader(w, r.Body, service.MaxUploadPartSize+1)
	defer func() { _ = body.Close() }()
	part, err := s.svc.UploadMultipartPart(r.Context(), service.UploadPartRequest{
		Principal: p, UploadID: id, PartNumber: number, Body: body,
	})
	if err != nil {
		s.fail(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, uploadPartResponse{
		PartNumber: part.Number, Size: part.Size, Hash: blob.HashHex(part.Hash),
		ETag: `"` + blob.HashHex(part.Hash) + `"`, CreatedAt: part.CreatedAt.UTC(),
	})
}

func (s *Server) handleCompleteUpload(w http.ResponseWriter, r *http.Request) {
	p, _ := PrincipalFrom(r.Context())
	id, ok := parsePathUUID(w, r)
	if !ok {
		return
	}
	var req completeUploadRequest
	if err := s.decodeOptionalJSON(w, r, &req); err != nil {
		writeError(w, r, http.StatusBadRequest, "invalid_request", "invalid JSON body: "+err.Error())
		return
	}
	var hash *[32]byte
	if req.Hash != "" {
		h, err := blob.ParseHash(req.Hash)
		if err != nil {
			writeError(w, r, http.StatusBadRequest, "invalid_request", "hash must be a 64 character SHA-256 hex string")
			return
		}
		hash = &h
	}
	res, err := s.svc.CompleteMultipart(r.Context(), service.CompleteMultipartRequest{
		Principal: p, UploadID: id, Hash: hash,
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

func (s *Server) handleAbortUpload(w http.ResponseWriter, r *http.Request) {
	p, _ := PrincipalFrom(r.Context())
	id, ok := parsePathUUID(w, r)
	if !ok {
		return
	}
	if err := s.svc.AbortMultipart(r.Context(), p, id); err != nil {
		s.fail(w, r, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

// decodeOptionalJSON decodes a small JSON body when present. An empty body is
// accepted, which lets clients POST /complete without a payload.
func (s *Server) decodeOptionalJSON(w http.ResponseWriter, r *http.Request, dst any) error {
	body := http.MaxBytesReader(w, r.Body, 1<<20)
	data, err := io.ReadAll(body)
	if err != nil {
		return err
	}
	if len(bytes.TrimSpace(data)) == 0 {
		return nil
	}
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	return dec.Decode(dst)
}

func parsePathUUID(w http.ResponseWriter, r *http.Request) (uuid.UUID, bool) {
	raw := r.PathValue("id")
	id, err := uuid.Parse(raw)
	if err != nil || id == uuid.Nil {
		writeError(w, r, http.StatusBadRequest, "invalid_request", "upload id must be a UUID")
		return uuid.Nil, false
	}
	return id, true
}
