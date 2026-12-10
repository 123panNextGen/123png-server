package api

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"mime"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/google/uuid"

	"github.com/123panNextGen/123png-server/internal/account"
	"github.com/123panNextGen/123png-server/internal/domain"
	"github.com/123panNextGen/123png-server/internal/httpserver"
	p2pkg "github.com/123panNextGen/123png-server/internal/p2p"
	"github.com/123panNextGen/123png-server/internal/storage/blob"
)

type fileResponse struct {
	ID           uuid.UUID  `json:"id"`
	Name         string     `json:"name"`
	ContentType  string     `json:"content_type"`
	Size         int64      `json:"size"`
	Hash         string     `json:"hash"`
	ETag         string     `json:"etag"`
	CreatedAt    time.Time  `json:"created_at"`
	DeletedAt    *time.Time `json:"deleted_at,omitempty"`
	Deduplicated bool       `json:"deduplicated,omitempty"`
}

type listResponse struct {
	Items      []fileResponse `json:"items"`
	NextCursor string         `json:"next_cursor,omitempty"`
}

type shareResponse struct {
	ID                uuid.UUID  `json:"id"`
	FileID            uuid.UUID  `json:"file_id"`
	TokenPrefix       string     `json:"token_prefix"`
	ExpiresAt         *time.Time `json:"expires_at,omitempty"`
	MaxDownloads      int64      `json:"max_downloads"`
	DownloadCount     int64      `json:"download_count"`
	PasswordProtected bool       `json:"password_protected"`
	CreatedAt         time.Time  `json:"created_at"`
	RevokedAt         *time.Time `json:"revoked_at,omitempty"`
	Active            bool       `json:"active"`
}

func toShareResponse(s domain.Share, now time.Time) shareResponse {
	var expires, revoked *time.Time
	if s.ExpiresAt != nil {
		t := s.ExpiresAt.UTC()
		expires = &t
	}
	if s.RevokedAt != nil {
		t := s.RevokedAt.UTC()
		revoked = &t
	}
	return shareResponse{
		ID:                s.ID,
		FileID:            s.FileID,
		TokenPrefix:       s.TokenPrefix,
		ExpiresAt:         expires,
		MaxDownloads:      s.MaxDownloads,
		DownloadCount:     s.DownloadCount,
		PasswordProtected: s.HasPassword(),
		CreatedAt:         s.CreatedAt.UTC(),
		RevokedAt:         revoked,
		Active:            s.Active(now),
	}
}

type errorResponse struct {
	Error errorDetail `json:"error"`
}

type errorDetail struct {
	Code      string `json:"code"`
	Message   string `json:"message"`
	RequestID string `json:"request_id,omitempty"`
}

func toFileResponse(f domain.File, deduplicated bool) fileResponse {
	var deletedAt *time.Time
	if f.DeletedAt != nil {
		t := f.DeletedAt.UTC()
		deletedAt = &t
	}
	return fileResponse{
		ID:           f.ID,
		Name:         f.Name,
		ContentType:  f.ContentType,
		Size:         f.Size,
		Hash:         blob.HashHex(f.Hash),
		ETag:         f.ETag(),
		CreatedAt:    f.CreatedAt.UTC(),
		DeletedAt:    deletedAt,
		Deduplicated: deduplicated,
	}
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	body, err := json.Marshal(v)
	if err != nil {
		http.Error(w, `{"error":{"code":"internal","message":"failed to encode response"}}`, http.StatusInternalServerError)
		return
	}
	h := w.Header()
	h.Set("Content-Type", "application/json; charset=utf-8")
	h.Set("Cache-Control", "no-store")
	h.Set("X-Content-Type-Options", "nosniff")
	w.WriteHeader(status)
	_, _ = w.Write(body)
}

func writeError(w http.ResponseWriter, r *http.Request, status int, code, msg string) {
	writeJSON(w, status, errorResponse{Error: errorDetail{
		Code:      code,
		Message:   msg,
		RequestID: httpserver.RequestIDFrom(r.Context()),
	}})
}

// classify maps domain errors to HTTP status codes without leaking internals.
func classify(err error) (status int, code, msg string) {
	var maxBytes *http.MaxBytesError
	switch {
	case errors.Is(err, domain.ErrNotFound):
		return http.StatusNotFound, "not_found", "file not found"
	case errors.Is(err, account.ErrInvalidCredentials):
		return http.StatusUnauthorized, "invalid_credentials", "invalid username or password"
	case errors.Is(err, domain.ErrForbidden):
		return http.StatusForbidden, "forbidden", "access denied"
	case errors.Is(err, domain.ErrInvalid):
		return http.StatusBadRequest, "invalid_request", err.Error()
	case errors.Is(err, domain.ErrTooLarge), errors.As(err, &maxBytes):
		return http.StatusRequestEntityTooLarge, "too_large", "request body exceeds the upload limit"
	case errors.Is(err, p2pkg.ErrDisabled):
		return http.StatusNotFound, "p2p_disabled", "p2p is not enabled"
	case errors.Is(err, domain.ErrSharePasswordRequired):
		return http.StatusUnauthorized, "share_password_required", "a share password is required"
	case errors.Is(err, domain.ErrSharePasswordInvalid):
		return http.StatusUnauthorized, "share_password_invalid", "share password is incorrect"
	case errors.Is(err, domain.ErrGone):
		return http.StatusGone, "gone", err.Error()
	case errors.Is(err, domain.ErrQuota):
		return http.StatusInsufficientStorage, "quota_exceeded", err.Error()
	case errors.Is(err, domain.ErrConflict):
		return http.StatusConflict, "conflict", err.Error()
	case errors.Is(err, context.DeadlineExceeded):
		return http.StatusGatewayTimeout, "timeout", "request timed out"
	default:
		return http.StatusInternalServerError, "internal", "internal server error"
	}
}

func parseID(w http.ResponseWriter, r *http.Request) (uuid.UUID, bool) {
	raw := r.PathValue("id")
	id, err := uuid.Parse(raw)
	if err != nil || id == uuid.Nil {
		writeError(w, r, http.StatusBadRequest, "invalid_request", "file id must be a UUID")
		return uuid.Nil, false
	}
	return id, true
}

func parseIntQuery(r *http.Request) (int, error) {
	raw := r.URL.Query().Get("limit")
	if raw == "" {
		return 100, nil
	}
	n, err := strconv.Atoi(raw)
	if err != nil || n <= 0 {
		return 0, fmt.Errorf("limit must be a positive integer")
	}
	return n, nil
}

// contentDisposition builds a safe Content-Disposition header (RFC 6266).
func contentDisposition(name string) string {
	if v := mime.FormatMediaType("attachment", map[string]string{"filename": name}); v != "" {
		return v
	}
	return "attachment"
}

var errInvalidRange = errors.New("invalid range")

// parseRange parses a single byte range. Multiple ranges are deliberately not
// supported: ok=false means the caller should serve the full representation.
func parseRange(header string, size int64) (start, length int64, ok bool, err error) {
	header = strings.TrimSpace(header)
	if header == "" {
		return 0, 0, false, nil
	}
	const prefix = "bytes="
	if len(header) < len(prefix) || !strings.EqualFold(header[:len(prefix)], prefix) {
		return 0, 0, false, nil
	}
	spec := strings.TrimSpace(header[len(prefix):])
	if spec == "" || strings.Contains(spec, ",") {
		return 0, 0, false, nil
	}
	if size <= 0 {
		return 0, 0, false, errInvalidRange
	}
	dash := strings.Index(spec, "-")
	if dash < 0 {
		return 0, 0, false, errInvalidRange
	}
	startRaw := strings.TrimSpace(spec[:dash])
	endRaw := strings.TrimSpace(spec[dash+1:])

	if startRaw == "" {
		n, parseErr := strconv.ParseInt(endRaw, 10, 64)
		if parseErr != nil || n <= 0 {
			return 0, 0, false, errInvalidRange
		}
		if n > size {
			n = size
		}
		return size - n, n, true, nil
	}

	start, parseErr := strconv.ParseInt(startRaw, 10, 64)
	if parseErr != nil || start < 0 || start >= size {
		return 0, 0, false, errInvalidRange
	}
	end := size - 1
	if endRaw != "" {
		end, parseErr = strconv.ParseInt(endRaw, 10, 64)
		if parseErr != nil || end < start {
			return 0, 0, false, errInvalidRange
		}
		if end >= size {
			end = size - 1
		}
	}
	return start, end - start + 1, true, nil
}

// ifRangeMatches reports whether an If-Range validator allows a partial
// response. Only strong ETag validators are supported; dates fall back to a
// full response, which is always safe.
func ifRangeMatches(header, etag string) bool {
	header = strings.TrimSpace(header)
	if header == "" {
		return true
	}
	return strings.TrimPrefix(header, "W/") == etag
}

func etagMatches(header, etag string) bool {
	for _, part := range strings.Split(header, ",") {
		candidate := strings.TrimSpace(part)
		if candidate == "*" {
			return true
		}
		candidate = strings.TrimPrefix(candidate, "W/")
		if candidate == etag {
			return true
		}
	}
	return false
}
