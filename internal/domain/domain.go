// Package domain contains the core data types and sentinel errors shared by the
// service, storage and API layers.
package domain

import (
	"encoding/base64"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/google/uuid"

	"github.com/123panNextGen/123png-server/internal/storage/blob"
)

// Sentinel errors. The API layer maps these to HTTP status codes.
var (
	ErrNotFound  = errors.New("not found")
	ErrForbidden = errors.New("forbidden")
	ErrConflict  = errors.New("conflict")
	ErrDuplicate = errors.New("duplicate")
	ErrInvalid   = errors.New("invalid")
	ErrTooLarge  = errors.New("too large")
	// ErrQuota indicates that a per-key or global storage quota was exceeded.
	ErrQuota = errors.New("quota exceeded")
	// ErrGone indicates a share link that existed but is expired, revoked or
	// exhausted. It is distinct from ErrNotFound so token holders get a useful
	// 410 response without revealing other content.
	ErrGone = errors.New("gone")
	// ErrSharePasswordRequired indicates a protected share without a password.
	ErrSharePasswordRequired = errors.New("share password required")
	// ErrSharePasswordInvalid indicates a wrong password for a protected share.
	ErrSharePasswordInvalid = errors.New("share password invalid")
)

// File is a logical file entry. Multiple files may reference the same Blob.
type File struct {
	ID          uuid.UUID
	OwnerID     uuid.UUID
	Name        string
	ContentType string
	Size        int64
	Hash        [32]byte
	CreatedAt   time.Time
	// DeletedAt is set when the file is in the recycle bin (soft deleted).
	DeletedAt *time.Time
}

// ETag returns a strong entity tag derived from the content hash.
func (f File) ETag() string { return `"` + blob.HashHex(f.Hash) + `"` }

// FileState selects which lifecycle states a listing returns.
type FileState string

// Supported file listing states.
const (
	StateActive  FileState = "active"
	StateDeleted FileState = "deleted"
	StateAll     FileState = "all"
)

// Valid reports whether s is a supported listing state.
func (s FileState) Valid() bool {
	return s == StateActive || s == StateDeleted || s == StateAll
}

// ParseFileState parses a query parameter value, defaulting to StateActive.
func ParseFileState(v string) (FileState, error) {
	switch strings.ToLower(strings.TrimSpace(v)) {
	case "", string(StateActive):
		return StateActive, nil
	case string(StateDeleted):
		return StateDeleted, nil
	case string(StateAll):
		return StateAll, nil
	default:
		return "", fmt.Errorf("%w: state must be active, deleted or all", ErrInvalid)
	}
}

// Blob is the database metadata for a content-addressed blob.
type Blob struct {
	Hash       [32]byte
	Size       int64
	StoredSize int64
	Codec      blob.Codec
	RefCount   int
	CreatedAt  time.Time
}

// Audit actions recorded by the service.
const (
	ActionFileUpload          = "file.upload"
	ActionUploadCreate        = "upload.create"
	ActionUploadAbort         = "upload.abort"
	ActionFileInstant         = "file.instant"
	ActionFileDownload        = "file.download"
	ActionFileDelete          = "file.delete"
	ActionFileRestore         = "file.restore"
	ActionFilePurge           = "file.purge"
	ActionShareCreate         = "share.create"
	ActionShareRevoke         = "share.revoke"
	ActionShareDownload       = "share.download"
	ActionShareUnlock         = "share.unlock"
	ActionUserRegister        = "user.register"
	ActionUserLogin           = "user.login"
	ActionUserLogout          = "user.logout"
	ActionUserStatus          = "user.status"
	ActionKeyCreate           = "key.create"
	ActionKeyRevoke           = "key.revoke"
	ActionKeyRotate           = "key.rotate"
	ActionSessionRevoke       = "session.revoke"
	ActionSessionRevokeOthers = "session.revoke_others"
	ActionP2PPeerCreate       = "p2p.peer.create"
	ActionP2PPeerUpdate       = "p2p.peer.update"
	ActionP2PPeerDelete       = "p2p.peer.delete"
	ActionP2PManifest         = "p2p.manifest"
)

// Share is a signed public link to a file. Only the hash of the bearer token
// is persisted; the plaintext token is returned once at creation time.
type Share struct {
	ID          uuid.UUID
	FileID      uuid.UUID
	OwnerID     uuid.UUID
	TokenPrefix string
	// TokenHash is the SHA-256 of the plaintext token. It is populated by the
	// service for persistence and never exposed by the API.
	TokenHash [32]byte
	// PasswordHash is a bcrypt hash for protected shares. It is never exposed
	// by the API and is empty for unprotected links.
	PasswordHash  string
	ExpiresAt     *time.Time
	MaxDownloads  int64
	DownloadCount int64
	CreatedAt     time.Time
	RevokedAt     *time.Time
}

// HasPassword reports whether the share requires a password.
func (s Share) HasPassword() bool { return s.PasswordHash != "" }

// Active reports whether the share may serve a download at now.
func (s Share) Active(now time.Time) bool {
	if s.RevokedAt != nil {
		return false
	}
	if s.ExpiresAt != nil && !now.Before(*s.ExpiresAt) {
		return false
	}
	if s.MaxDownloads > 0 && s.DownloadCount >= s.MaxDownloads {
		return false
	}
	return true
}

// UserStatus controls whether a user can authenticate.
type UserStatus string

// Supported user statuses.
const (
	UserActive   UserStatus = "active"
	UserDisabled UserStatus = "disabled"
)

// Valid reports whether s is a supported status.
func (s UserStatus) Valid() bool { return s == UserActive || s == UserDisabled }

// User is an account. PasswordHash is never exposed by the API.
type User struct {
	ID          uuid.UUID
	Username    string
	Email       *string
	IsAdmin     bool
	Status      UserStatus
	CreatedAt   time.Time
	UpdatedAt   time.Time
	LastLoginAt *time.Time
}

// Session is a login session. Only the token hash is persisted.
type Session struct {
	ID          uuid.UUID
	UserID      uuid.UUID
	TokenPrefix string
	TokenHash   [32]byte
	CreatedAt   time.Time
	ExpiresAt   time.Time
	LastSeenAt  *time.Time
	RevokedAt   *time.Time
	// UserAgent and RemoteAddr are captured at login for device/session
	// management. They are never exposed as credentials.
	UserAgent  string
	RemoteAddr string
}

// Active reports whether the session may be used at now.
func (s Session) Active(now time.Time) bool {
	return s.RevokedAt == nil && now.Before(s.ExpiresAt)
}

// UploadStatus tracks a multipart upload session.
type UploadStatus string

// Supported multipart upload statuses.
const (
	UploadActive     UploadStatus = "active"
	UploadCompleting UploadStatus = "completing"
	UploadCompleted  UploadStatus = "completed"
	UploadAborted    UploadStatus = "aborted"
)

// Valid reports whether s is a supported upload status.
func (s UploadStatus) Valid() bool {
	return s == UploadActive || s == UploadCompleting || s == UploadCompleted || s == UploadAborted
}

// UploadSession is a resumable multipart upload. Hash is the optional expected
// SHA-256 of the complete plaintext; FileID is set once completion registers
// the file.
type UploadSession struct {
	ID          uuid.UUID
	OwnerID     uuid.UUID
	Name        string
	ContentType string
	Size        int64
	PartSize    int64
	Hash        *[32]byte
	Status      UploadStatus
	FileID      *uuid.UUID
	CreatedAt   time.Time
	ExpiresAt   time.Time
	CompletedAt *time.Time
}

// PartCount returns the number of parts required for the declared size.
func (u UploadSession) PartCount() int {
	if u.PartSize <= 0 || u.Size <= 0 {
		return 0
	}
	return int((u.Size + u.PartSize - 1) / u.PartSize)
}

// UploadPart is one received chunk of a multipart upload.
type UploadPart struct {
	UploadID  uuid.UUID
	Number    int
	Size      int64
	Hash      [32]byte
	CreatedAt time.Time
}

// AuditEvent is an append-only security/operations record.
type AuditEvent struct {
	ID          int64
	ActorKeyID  uuid.UUID // uuid.Nil for sessions/system actions
	ActorUserID uuid.UUID // uuid.Nil for legacy/system actions
	Action      string
	Outcome     string
	FileID      uuid.UUID // uuid.Nil when not applicable
	Hash        *[32]byte
	Size        int64
	RequestID   string
	RemoteAddr  string
	CreatedAt   time.Time
}

// AuditQuery filters audit event listings. Zero values mean "no filter".
type AuditQuery struct {
	Limit       int
	After       *time.Time // inclusive lower bound on created_at
	Before      *time.Time // exclusive upper bound on created_at
	Action      string
	ActorKeyID  uuid.UUID
	ActorUserID uuid.UUID
	FileID      uuid.UUID
	Hash        *[32]byte
}

// EncodeCursor serialises a keyset pagination position.
func EncodeCursor(createdAt time.Time, id uuid.UUID) string {
	raw := fmt.Sprintf("%d|%s", createdAt.UTC().UnixNano(), id.String())
	return base64.RawURLEncoding.EncodeToString([]byte(raw))
}

// DecodeCursor parses a cursor produced by EncodeCursor.
func DecodeCursor(cursor string) (time.Time, uuid.UUID, error) {
	if cursor == "" {
		return time.Time{}, uuid.Nil, nil
	}
	raw, err := base64.RawURLEncoding.DecodeString(cursor)
	if err != nil {
		return time.Time{}, uuid.Nil, fmt.Errorf("%w: malformed cursor", ErrInvalid)
	}
	parts := strings.SplitN(string(raw), "|", 2)
	if len(parts) != 2 {
		return time.Time{}, uuid.Nil, fmt.Errorf("%w: malformed cursor", ErrInvalid)
	}
	var nanos int64
	if _, err := fmt.Sscanf(parts[0], "%d", &nanos); err != nil {
		return time.Time{}, uuid.Nil, fmt.Errorf("%w: malformed cursor", ErrInvalid)
	}
	id, err := uuid.Parse(parts[1])
	if err != nil {
		return time.Time{}, uuid.Nil, fmt.Errorf("%w: malformed cursor", ErrInvalid)
	}
	return time.Unix(0, nanos).UTC(), id, nil
}
