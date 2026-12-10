// Package service implements the file upload/download/delete use cases, tying
// the metadata repository and the content-addressed blob store together.
package service

import (
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"mime"
	"os"
	"strings"
	"sync"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/google/uuid"
	"golang.org/x/crypto/bcrypt"

	"github.com/123panNextGen/123png-server/internal/alert"
	"github.com/123panNextGen/123png-server/internal/auth"
	"github.com/123panNextGen/123png-server/internal/domain"
	"github.com/123panNextGen/123png-server/internal/metrics"
	"github.com/123panNextGen/123png-server/internal/reqmeta"
	"github.com/123panNextGen/123png-server/internal/storage/blob"
	partstore "github.com/123panNextGen/123png-server/internal/storage/upload"
)

// Defaults for batch operations.
const (
	MaxBatchDelete = 1000
	MaxVerifyLimit = 10000

	// MaxShareExpiry bounds share link lifetimes (10 years).
	MaxShareExpiry = 10 * 365 * 24 * time.Hour
	// MaxShareDownloads bounds the download counter (1 billion).
	MaxShareDownloads = 1_000_000_000
)

// Repository is the metadata persistence interface required by the service.
// It is defined here (at the consumer) to keep the service testable.
type Repository interface {
	CreateFile(ctx context.Context, f domain.File, b domain.Blob) error
	GetFile(ctx context.Context, id uuid.UUID) (domain.File, error)
	FindFileByHash(ctx context.Context, owner uuid.UUID, hash [32]byte) (domain.File, error)
	ListFiles(ctx context.Context, owner uuid.UUID, all bool, state domain.FileState, limit int, cursor string) ([]domain.File, string, error)
	SoftDeleteFile(ctx context.Context, id, owner uuid.UUID, admin bool, now time.Time) (domain.File, error)
	RestoreFile(ctx context.Context, id, owner uuid.UUID, admin bool) (domain.File, error)
	PurgeFile(ctx context.Context, id, owner uuid.UUID, admin bool) (domain.File, bool, error)
	ListExpiredDeleted(ctx context.Context, cutoff time.Time, limit int) ([]domain.File, error)
	OwnerUsage(ctx context.Context, owner uuid.UUID) (files int64, bytes int64, err error)
	BlobExists(ctx context.Context, hash [32]byte) (bool, error)
	GetBlob(ctx context.Context, hash [32]byte) (domain.Blob, error)
	DeleteBlobRow(ctx context.Context, hash [32]byte) (bool, error)
	ListUnreferencedBlobs(ctx context.Context, olderThan time.Time, limit int) ([][32]byte, error)
	StorageStats(ctx context.Context) (storedBytes int64, err error)
	RecordAudit(ctx context.Context, ev domain.AuditEvent) error
	PruneAudit(ctx context.Context, cutoff time.Time) (int64, error)
	CreateShare(ctx context.Context, share domain.Share) error
	ListShares(ctx context.Context, owner uuid.UUID, all bool, fileID *uuid.UUID, limit int) ([]domain.Share, error)
	RevokeShare(ctx context.Context, id, owner uuid.UUID, admin bool, now time.Time) (domain.Share, error)
	GetShareByTokenHash(ctx context.Context, hash [32]byte) (domain.Share, domain.File, error)
	ConsumeShareDownload(ctx context.Context, id uuid.UUID, now time.Time) (bool, error)
	TryGCLease(ctx context.Context) (release func(), ok bool, err error)
	CreateUploadSession(ctx context.Context, up domain.UploadSession) error
	GetUploadSession(ctx context.Context, id uuid.UUID) (domain.UploadSession, error)
	ListUploadSessions(ctx context.Context, owner uuid.UUID, limit int) ([]domain.UploadSession, error)
	CountActiveUploadSessions(ctx context.Context, owner uuid.UUID, now time.Time) (int64, error)
	ListUploadParts(ctx context.Context, uploadID uuid.UUID) ([]domain.UploadPart, error)
	PutUploadPart(ctx context.Context, part domain.UploadPart, now time.Time) (bool, error)
	ClaimUploadSession(ctx context.Context, id uuid.UUID) (bool, error)
	ReleaseUploadSession(ctx context.Context, id uuid.UUID) error
	CompleteUploadSession(ctx context.Context, id uuid.UUID, now time.Time) (bool, error)
	AbortUploadSession(ctx context.Context, id uuid.UUID, now time.Time) (bool, error)
	ListExpiredUploadSessions(ctx context.Context, cutoff time.Time, limit int) ([]domain.UploadSession, error)
	DeleteUploadSession(ctx context.Context, id uuid.UUID) error
}

// Spooler creates temporary files on the blob store filesystem.
type Spooler interface {
	NewSpool(ctx context.Context) (*os.File, error)
}

// trustedPutter is implemented by blob stores that can skip re-hashing a
// source the service has already hashed (streamed to a local spool).
type trustedPutter interface {
	PutTrusted(ctx context.Context, hash [32]byte, src io.ReadSeeker, size int64) (blob.Descriptor, bool, error)
}

// PartStore stages multipart chunks on the blob filesystem.
type PartStore interface {
	PutPart(ctx context.Context, uploadID uuid.UUID, number int, src io.Reader, limit int64) (partstore.Part, error)
	OpenPart(ctx context.Context, uploadID uuid.UUID, number int) (io.ReadCloser, error)
	RemovePart(ctx context.Context, uploadID uuid.UUID, number int) error
	RemoveUpload(ctx context.Context, uploadID uuid.UUID) error
}

// Multipart upload bounds. They mirror the API contract and config validation.
const (
	MinUploadPartSize = 1 << 20
	MaxUploadPartSize = 64 << 20
	MaxUploadParts    = 10000
)

// Options configures a Service.
type Options struct {
	Repository       Repository
	Blobs            blob.Store
	Spooler          Spooler
	Parts            PartStore
	PartSize         int64
	UploadTTL        time.Duration
	MaxActiveUploads int
	MaxUploadBytes   int64
	Logger           *slog.Logger
	Metrics          *metrics.Registry
	Now              func() time.Time
	NewID            func() uuid.UUID

	// Quotas are optional; zero means unlimited.
	QuotaBytesPerKey  int64
	QuotaFilesPerKey  int64
	QuotaStorageBytes int64

	// AllowedContentTypes optionally restricts upload media types.
	AllowedContentTypes []string

	// TrashRetention is the recycle-bin lifetime used by GC.
	TrashRetention time.Duration
	// AuditRetention is the audit log lifetime used by GC.
	AuditRetention time.Duration
	// Alerts optionally delivers selected audit events to a webhook.
	Alerts *alert.Dispatcher

	// SharePasswordCost is the bcrypt cost for optional share passwords.
	// Zero uses 12.
	SharePasswordCost int
}

// Service implements the file use cases.
type Service struct {
	repo       Repository
	blobs      blob.Store
	spool      Spooler
	parts      PartStore
	partSize   int64
	uploadTTL  time.Duration
	maxUploads int
	maxUpload  int64
	bufPool    sync.Pool
	alerts     *alert.Dispatcher
	logger     *slog.Logger
	shareCost  int
	metrics    *metrics.Registry
	now        func() time.Time
	newID      func() uuid.UUID

	quotaBytes   int64
	quotaFiles   int64
	quotaStorage int64
	allowed      []string
	trashTTL     time.Duration
	auditTTL     time.Duration

	uploadNew     *metrics.Counter
	uploadDedup   *metrics.Counter
	uploadIdem    *metrics.Counter
	uploadedB     *metrics.Counter
	deletedSoft   *metrics.Counter
	deletedPurge  *metrics.Counter
	restored      *metrics.Counter
	gcBlobs       *metrics.Counter
	downloadOK    *metrics.Counter
	downloadErr   *metrics.Counter
	verifyChecked *metrics.Counter
	verifyFailed  *metrics.Counter
	shareServed   *metrics.Counter
	shareFailed   *metrics.Counter
}

// New validates options and builds a Service.
func New(opts Options) (*Service, error) {
	if opts.Repository == nil {
		return nil, errors.New("service: repository is required")
	}
	if opts.Blobs == nil {
		return nil, errors.New("service: blob store is required")
	}
	if opts.Spooler == nil {
		return nil, errors.New("service: spooler is required")
	}
	if opts.MaxUploadBytes <= 0 {
		return nil, errors.New("service: MaxUploadBytes must be positive")
	}
	for _, ct := range opts.AllowedContentTypes {
		if err := validateContentTypePattern(ct); err != nil {
			return nil, err
		}
	}
	if opts.Logger == nil {
		opts.Logger = slog.New(slog.DiscardHandler)
	}
	if opts.Now == nil {
		opts.Now = time.Now
	}
	if opts.NewID == nil {
		opts.NewID = uuid.New
	}
	s := &Service{
		repo:         opts.Repository,
		blobs:        opts.Blobs,
		spool:        opts.Spooler,
		parts:        opts.Parts,
		partSize:     opts.PartSize,
		uploadTTL:    opts.UploadTTL,
		maxUploads:   opts.MaxActiveUploads,
		maxUpload:    opts.MaxUploadBytes,
		logger:       opts.Logger,
		metrics:      opts.Metrics,
		now:          opts.Now,
		newID:        opts.NewID,
		quotaBytes:   opts.QuotaBytesPerKey,
		quotaFiles:   opts.QuotaFilesPerKey,
		quotaStorage: opts.QuotaStorageBytes,
		allowed:      opts.AllowedContentTypes,
		trashTTL:     opts.TrashRetention,
		auditTTL:     opts.AuditRetention,
		alerts:       opts.Alerts,
		shareCost:    opts.SharePasswordCost,
	}
	if s.trashTTL <= 0 {
		s.trashTTL = 7 * 24 * time.Hour
	}
	if s.partSize <= 0 {
		s.partSize = 8 << 20
	}
	if s.uploadTTL <= 0 {
		s.uploadTTL = 24 * time.Hour
	}
	if s.maxUploads <= 0 {
		s.maxUploads = 20
	}
	if s.shareCost == 0 {
		s.shareCost = 12
	}
	if s.shareCost < 4 || s.shareCost > 16 {
		return nil, fmt.Errorf("service: SharePasswordCost must be between 4 and 16")
	}
	s.bufPool.New = func() any {
		b := make([]byte, 64<<10)
		return &b
	}
	if opts.Metrics != nil {
		s.uploadNew = opts.Metrics.Counter("storage_uploads_total", "Completed file uploads.", map[string]string{"result": "new_blob"})
		s.uploadDedup = opts.Metrics.Counter("storage_uploads_total", "Completed file uploads.", map[string]string{"result": "deduplicated"})
		s.uploadIdem = opts.Metrics.Counter("storage_uploads_total", "Completed file uploads.", map[string]string{"result": "idempotent"})
		s.uploadedB = opts.Metrics.Counter("storage_bytes_uploaded_total", "Plaintext bytes uploaded.", nil)
		s.deletedSoft = opts.Metrics.Counter("storage_files_deleted_total", "Files deleted.", map[string]string{"result": "soft"})
		s.deletedPurge = opts.Metrics.Counter("storage_files_deleted_total", "Files deleted.", map[string]string{"result": "purged"})
		s.restored = opts.Metrics.Counter("storage_files_restored_total", "Files restored from the recycle bin.", nil)
		s.gcBlobs = opts.Metrics.Counter("storage_gc_blobs_deleted_total", "Blobs deleted by garbage collection.", nil)
		s.downloadOK = opts.Metrics.Counter("storage_downloads_total", "File download requests.", map[string]string{"result": "served"})
		s.downloadErr = opts.Metrics.Counter("storage_downloads_total", "File download requests.", map[string]string{"result": "failed"})
		s.verifyChecked = opts.Metrics.Counter("storage_blob_verifications_total", "Blob integrity checks.", map[string]string{"result": "checked"})
		s.verifyFailed = opts.Metrics.Counter("storage_blob_verifications_total", "Blob integrity checks.", map[string]string{"result": "failed"})
		s.shareServed = opts.Metrics.Counter("storage_share_downloads_total", "Public share downloads.", map[string]string{"result": "served"})
		s.shareFailed = opts.Metrics.Counter("storage_share_downloads_total", "Public share downloads.", map[string]string{"result": "failed"})
	}
	return s, nil
}

// UploadRequest describes a single upload.
type UploadRequest struct {
	Principal   auth.Principal
	Name        string
	ContentType string
	// Size is the declared plaintext size, or -1 when unknown.
	Size int64
	Body io.Reader
	// FileID optionally supplies the file UUID, enabling idempotent retries.
	FileID *uuid.UUID
}

// UploadResult is returned after a successful upload.
type UploadResult struct {
	File domain.File
	// FileCreated is false when an idempotent retry matched an existing file.
	FileCreated bool
	// BlobCreated is false when the content already existed (deduplicated).
	BlobCreated bool
}

// Upload stores the request body as a new file, deduplicating by content hash.
func (s *Service) Upload(ctx context.Context, req UploadRequest) (UploadResult, error) {
	name, err := ValidateFileName(req.Name)
	if err != nil {
		return UploadResult{}, err
	}
	if req.Body == nil {
		return UploadResult{}, fmt.Errorf("%w: request body is required", domain.ErrInvalid)
	}
	if req.Size > s.maxUpload {
		return UploadResult{}, fmt.Errorf("%w: declared size %d exceeds limit %d", domain.ErrTooLarge, req.Size, s.maxUpload)
	}
	contentType, err := s.normalizeAndAuthorizeContentType(req.ContentType)
	if err != nil {
		return UploadResult{}, err
	}

	spool, err := s.spool.NewSpool(ctx)
	if err != nil {
		return UploadResult{}, fmt.Errorf("create upload spool: %w", err)
	}
	spoolName := spool.Name()
	defer func() {
		_ = spool.Close()
		_ = os.Remove(spoolName)
	}()

	hasher := sha256.New()
	written, err := s.copyWithLimit(ctx, io.MultiWriter(spool, hasher), req.Body, s.maxUpload)
	if err != nil {
		if errors.Is(err, errLimitExceeded) {
			return UploadResult{}, fmt.Errorf("%w: upload exceeds limit %d", domain.ErrTooLarge, s.maxUpload)
		}
		return UploadResult{}, fmt.Errorf("read upload body: %w", err)
	}
	if req.Size >= 0 && written != req.Size {
		return UploadResult{}, fmt.Errorf("%w: declared size %d does not match received %d", domain.ErrInvalid, req.Size, written)
	}
	var hash [32]byte
	copy(hash[:], hasher.Sum(nil))

	if err := s.checkQuota(ctx, req.Principal.UserID, 1, written, hash); err != nil {
		return UploadResult{}, err
	}

	fileID := s.newID()
	if req.FileID != nil {
		fileID = *req.FileID
	}

	desc, blobCreated, err := s.ensureBlob(ctx, hash, spool, written)
	if err != nil {
		return UploadResult{}, err
	}

	file := domain.File{
		ID:          fileID,
		OwnerID:     req.Principal.UserID,
		Name:        name,
		ContentType: contentType,
		Size:        written,
		Hash:        hash,
		CreatedAt:   s.now().UTC(),
	}
	meta := domain.Blob{
		Hash:       hash,
		Size:       written,
		StoredSize: desc.StoredSize,
		Codec:      desc.Codec,
	}
	res, err := s.registerFile(ctx, req.Principal, file, meta)
	if err != nil {
		return UploadResult{}, err
	}
	res.BlobCreated = blobCreated
	if blobCreated {
		s.observe(s.uploadNew)
	} else {
		s.observe(s.uploadDedup)
	}
	if res.FileCreated {
		s.audit(ctx, req.Principal, domain.ActionFileUpload, "success", &res.File)
	}
	if s.uploadedB != nil && res.FileCreated {
		s.uploadedB.Add(uint64(written)) //nolint:gosec // written is non-negative
	}
	s.logger.InfoContext(ctx, "file uploaded",
		"file_id", res.File.ID, "owner_id", res.File.OwnerID, "size", res.File.Size,
		"hash", blob.HashHex(hash), "codec", desc.Codec.String(), "blob_created", blobCreated,
	)
	return res, nil
}

// registerFile inserts the file row, handling idempotent retries.
func (s *Service) registerFile(ctx context.Context, p auth.Principal, file domain.File, meta domain.Blob) (UploadResult, error) {
	if err := s.repo.CreateFile(ctx, file, meta); err != nil {
		if !errors.Is(err, domain.ErrDuplicate) {
			return UploadResult{}, fmt.Errorf("register file: %w", err)
		}
		existing, getErr := s.repo.GetFile(ctx, file.ID)
		if getErr != nil {
			return UploadResult{}, fmt.Errorf("resolve duplicate file: %w", getErr)
		}
		if existing.OwnerID != p.UserID && !p.Has(auth.ScopeAdmin) {
			return UploadResult{}, fmt.Errorf("%w: file id %s belongs to another owner", domain.ErrConflict, file.ID)
		}
		if existing.DeletedAt != nil {
			return UploadResult{}, fmt.Errorf("%w: file id %s is in the recycle bin", domain.ErrConflict, file.ID)
		}
		if existing.Hash != file.Hash {
			return UploadResult{}, fmt.Errorf("%w: file id %s already exists with different content", domain.ErrConflict, file.ID)
		}
		s.observe(s.uploadIdem)
		return UploadResult{File: existing, FileCreated: false, BlobCreated: false}, nil
	}
	return UploadResult{File: file, FileCreated: true}, nil
}

// InstantUploadRequest creates a new file record referencing content that the
// caller already owns, without transferring the bytes again (client-side
// "instant upload"). Ownership is proven by an existing active file with the
// same hash, so this cannot be used to probe or access foreign content.
type InstantUploadRequest struct {
	Principal   auth.Principal
	Name        string
	ContentType string
	Hash        [32]byte
	Size        int64
	FileID      *uuid.UUID
}

// UploadExisting registers a new file for content the caller already owns.
func (s *Service) UploadExisting(ctx context.Context, req InstantUploadRequest) (UploadResult, error) {
	name, err := ValidateFileName(req.Name)
	if err != nil {
		return UploadResult{}, err
	}
	contentType, err := s.normalizeAndAuthorizeContentType(req.ContentType)
	if err != nil {
		return UploadResult{}, err
	}
	if _, err := s.repo.FindFileByHash(ctx, req.Principal.UserID, req.Hash); err != nil {
		if errors.Is(err, domain.ErrNotFound) {
			return UploadResult{}, fmt.Errorf("%w: no active file with this content hash", domain.ErrNotFound)
		}
		return UploadResult{}, err
	}
	meta, err := s.repo.GetBlob(ctx, req.Hash)
	if err != nil {
		return UploadResult{}, err
	}
	if req.Size >= 0 && req.Size != meta.Size {
		return UploadResult{}, fmt.Errorf("%w: size %d does not match stored content size %d", domain.ErrInvalid, req.Size, meta.Size)
	}
	if _, err := s.blobs.Stat(ctx, req.Hash); err != nil {
		return UploadResult{}, fmt.Errorf("content payload unavailable: %w", err)
	}
	if err := s.checkQuota(ctx, req.Principal.UserID, 1, meta.Size, req.Hash); err != nil {
		return UploadResult{}, err
	}
	fileID := s.newID()
	if req.FileID != nil {
		fileID = *req.FileID
	}
	file := domain.File{
		ID:          fileID,
		OwnerID:     req.Principal.UserID,
		Name:        name,
		ContentType: contentType,
		Size:        meta.Size,
		Hash:        req.Hash,
		CreatedAt:   s.now().UTC(),
	}
	res, err := s.registerFile(ctx, req.Principal, file, meta)
	if err != nil {
		return UploadResult{}, err
	}
	res.BlobCreated = false
	if res.FileCreated {
		s.observe(s.uploadDedup)
		s.audit(ctx, req.Principal, domain.ActionFileInstant, "success", &res.File)
	}
	return res, nil
}

// HasHash reports whether the principal already owns active content with the
// given hash. Administrators may probe the global blob store. When ok is true,
// size is the plaintext size.
func (s *Service) HasHash(ctx context.Context, p auth.Principal, hash [32]byte) (size int64, ok bool, err error) {
	f, err := s.repo.FindFileByHash(ctx, p.UserID, hash)
	if err == nil {
		return f.Size, true, nil
	}
	if !errors.Is(err, domain.ErrNotFound) {
		return 0, false, err
	}
	if !p.Has(auth.ScopeAdmin) {
		return 0, false, nil
	}
	b, err := s.repo.GetBlob(ctx, hash)
	if err != nil {
		if errors.Is(err, domain.ErrNotFound) {
			return 0, false, nil
		}
		return 0, false, err
	}
	return b.Size, true, nil
}

// ensureBlob guarantees the blob payload exists in the content-addressed store
// and returns its descriptor. A missing blob file for an existing metadata row
// is repaired by rewriting it from the spool.
func (s *Service) ensureBlob(ctx context.Context, hash [32]byte, spool *os.File, size int64) (blob.Descriptor, bool, error) {
	exists, err := s.repo.BlobExists(ctx, hash)
	if err != nil {
		return blob.Descriptor{}, false, err
	}
	if exists {
		if desc, statErr := s.blobs.Stat(ctx, hash); statErr == nil {
			if desc.Size == size {
				return desc, false, nil
			}
			// Never overwrite a shared blob with a different size: it would
			// corrupt every other file referencing it.
			s.logger.ErrorContext(ctx, "blob size mismatch with metadata", "hash", blob.HashHex(hash), "metadata_size", size, "stored_size", desc.Size)
			return blob.Descriptor{}, false, fmt.Errorf("blob %s size mismatch: metadata=%d stored=%d", blob.HashHex(hash), size, desc.Size)
		} else if !blob.IsNotFound(statErr) {
			return blob.Descriptor{}, false, fmt.Errorf("stat existing blob: %w", statErr)
		}
		s.logger.WarnContext(ctx, "blob payload missing, repairing", "hash", blob.HashHex(hash))
	}
	if _, err := spool.Seek(0, io.SeekStart); err != nil {
		return blob.Descriptor{}, false, fmt.Errorf("rewind upload spool: %w", err)
	}
	var (
		desc    blob.Descriptor
		created bool
	)
	if tp, ok := s.blobs.(trustedPutter); ok {
		desc, created, err = tp.PutTrusted(ctx, hash, spool, size)
	} else {
		desc, created, err = s.blobs.Put(ctx, hash, spool, size)
	}
	if err != nil {
		return blob.Descriptor{}, false, fmt.Errorf("store blob: %w", err)
	}
	return desc, created, nil
}

// checkQuota enforces per-key and global storage quotas. deltaFiles/deltaBytes
// describe the resources the operation would add; hash identifies the blob so
// deduplicated writes can bypass the global capacity check.
func (s *Service) checkQuota(ctx context.Context, owner uuid.UUID, deltaFiles, deltaBytes int64, hash [32]byte) error {
	if s.quotaFiles > 0 || s.quotaBytes > 0 {
		files, bytes, err := s.repo.OwnerUsage(ctx, owner)
		if err != nil {
			return err
		}
		if s.quotaFiles > 0 && files+deltaFiles > s.quotaFiles {
			return fmt.Errorf("%w: file count limit %d reached", domain.ErrQuota, s.quotaFiles)
		}
		if s.quotaBytes > 0 && bytes+deltaBytes > s.quotaBytes {
			return fmt.Errorf("%w: storage limit %d bytes reached", domain.ErrQuota, s.quotaBytes)
		}
	}
	if s.quotaStorage > 0 {
		exists, err := s.repo.BlobExists(ctx, hash)
		if err != nil {
			return err
		}
		if !exists {
			stored, err := s.repo.StorageStats(ctx)
			if err != nil {
				return err
			}
			if stored+deltaBytes > s.quotaStorage {
				return fmt.Errorf("%w: global storage limit %d bytes reached", domain.ErrQuota, s.quotaStorage)
			}
		}
	}
	return nil
}

// CreateMultipartRequest starts a resumable upload.
type CreateMultipartRequest struct {
	Principal   auth.Principal
	Name        string
	ContentType string
	// Size is the exact plaintext size and must be known up front.
	Size int64
	// Hash optionally declares the expected SHA-256 of the complete content.
	Hash *[32]byte
	// PartSize optionally overrides the configured chunk size.
	PartSize int64
}

// UploadPartRequest uploads one chunk of a multipart upload.
type UploadPartRequest struct {
	Principal  auth.Principal
	UploadID   uuid.UUID
	PartNumber int
	Body       io.Reader
}

// CompleteMultipartRequest finishes an upload and registers the file.
type CompleteMultipartRequest struct {
	Principal auth.Principal
	UploadID  uuid.UUID
	// Hash optionally supplies the expected content hash. It must agree with a
	// hash declared when the session was created.
	Hash *[32]byte
}

// MultipartView is a session plus the parts received so far.
type MultipartView struct {
	Session       domain.UploadSession
	Parts         []domain.UploadPart
	UploadedBytes int64
}

// CreateMultipart starts a resumable multipart upload.
func (s *Service) CreateMultipart(ctx context.Context, req CreateMultipartRequest) (domain.UploadSession, error) {
	if s.parts == nil {
		return domain.UploadSession{}, errors.New("multipart uploads are not configured")
	}
	name, err := ValidateFileName(req.Name)
	if err != nil {
		return domain.UploadSession{}, err
	}
	contentType, err := s.normalizeAndAuthorizeContentType(req.ContentType)
	if err != nil {
		return domain.UploadSession{}, err
	}
	if req.Size <= 0 {
		return domain.UploadSession{}, fmt.Errorf("%w: size must be positive", domain.ErrInvalid)
	}
	if req.Size > s.maxUpload {
		return domain.UploadSession{}, fmt.Errorf("%w: declared size %d exceeds limit %d", domain.ErrTooLarge, req.Size, s.maxUpload)
	}
	partSize := req.PartSize
	if partSize == 0 {
		partSize = s.partSize
	}
	if partSize < MinUploadPartSize || partSize > MaxUploadPartSize {
		return domain.UploadSession{}, fmt.Errorf("%w: part size must be between %d and %d bytes", domain.ErrInvalid, MinUploadPartSize, MaxUploadPartSize)
	}
	parts := (req.Size + partSize - 1) / partSize
	if parts > MaxUploadParts {
		return domain.UploadSession{}, fmt.Errorf("%w: upload needs %d parts (max %d); use a larger part size", domain.ErrInvalid, parts, MaxUploadParts)
	}
	now := s.now().UTC()
	active, err := s.repo.CountActiveUploadSessions(ctx, req.Principal.UserID, now)
	if err != nil {
		return domain.UploadSession{}, err
	}
	if active >= int64(s.maxUploads) {
		return domain.UploadSession{}, fmt.Errorf("%w: at most %d active upload sessions per user", domain.ErrQuota, s.maxUploads)
	}
	fileID := s.newID()
	session := domain.UploadSession{
		ID:          s.newID(),
		OwnerID:     req.Principal.UserID,
		Name:        name,
		ContentType: contentType,
		Size:        req.Size,
		PartSize:    partSize,
		Hash:        req.Hash,
		Status:      domain.UploadActive,
		FileID:      &fileID,
		CreatedAt:   now,
		ExpiresAt:   now.Add(s.uploadTTL),
	}
	if err := s.repo.CreateUploadSession(ctx, session); err != nil {
		return domain.UploadSession{}, err
	}
	s.audit(ctx, req.Principal, domain.ActionUploadCreate, "success", nil)
	s.logger.InfoContext(ctx, "multipart upload created", "upload_id", session.ID, "owner_id", session.OwnerID,
		"size", session.Size, "part_size", session.PartSize, "parts", session.PartCount())
	return session, nil
}

// UploadMultipartPart stores one chunk. Re-uploading a part number is
// idempotent and replaces the previous chunk.
func (s *Service) UploadMultipartPart(ctx context.Context, req UploadPartRequest) (domain.UploadPart, error) {
	if s.parts == nil {
		return domain.UploadPart{}, errors.New("multipart uploads are not configured")
	}
	if req.Body == nil {
		return domain.UploadPart{}, fmt.Errorf("%w: request body is required", domain.ErrInvalid)
	}
	up, err := s.repo.GetUploadSession(ctx, req.UploadID)
	if err != nil {
		return domain.UploadPart{}, err
	}
	if err := checkUploadAccess(req.Principal, up); err != nil {
		return domain.UploadPart{}, err
	}
	count := up.PartCount()
	if req.PartNumber < 1 || req.PartNumber > count {
		return domain.UploadPart{}, fmt.Errorf("%w: part number must be between 1 and %d", domain.ErrInvalid, count)
	}
	now := s.now().UTC()
	if up.Status != domain.UploadActive {
		return domain.UploadPart{}, fmt.Errorf("%w: upload is %s", domain.ErrConflict, up.Status)
	}
	if !now.Before(up.ExpiresAt) {
		return domain.UploadPart{}, fmt.Errorf("%w: upload session expired", domain.ErrGone)
	}
	expectedSize := up.PartSize
	if req.PartNumber == count {
		expectedSize = up.Size - int64(count-1)*up.PartSize
	}
	part, err := s.parts.PutPart(ctx, up.ID, req.PartNumber, req.Body, expectedSize)
	if err != nil {
		if errors.Is(err, partstore.ErrTooLarge) {
			return domain.UploadPart{}, fmt.Errorf("%w: part exceeds %d bytes", domain.ErrTooLarge, expectedSize)
		}
		return domain.UploadPart{}, fmt.Errorf("store upload part: %w", err)
	}
	if part.Size != expectedSize {
		_ = s.parts.RemovePart(ctx, up.ID, req.PartNumber)
		return domain.UploadPart{}, fmt.Errorf("%w: part %d has %d bytes, expected %d", domain.ErrInvalid, req.PartNumber, part.Size, expectedSize)
	}
	meta := domain.UploadPart{
		UploadID:  up.ID,
		Number:    req.PartNumber,
		Size:      part.Size,
		Hash:      part.Hash,
		CreatedAt: now,
	}
	ok, err := s.repo.PutUploadPart(ctx, meta, now)
	if err != nil {
		return domain.UploadPart{}, err
	}
	if !ok {
		return domain.UploadPart{}, fmt.Errorf("%w: upload is no longer active", domain.ErrConflict)
	}
	return meta, nil
}

// GetMultipart returns a session and its received parts. It is used to resume
// an interrupted upload.
func (s *Service) GetMultipart(ctx context.Context, p auth.Principal, id uuid.UUID) (MultipartView, error) {
	up, err := s.repo.GetUploadSession(ctx, id)
	if err != nil {
		return MultipartView{}, err
	}
	if err := checkUploadAccess(p, up); err != nil {
		return MultipartView{}, err
	}
	parts, err := s.repo.ListUploadParts(ctx, id)
	if err != nil {
		return MultipartView{}, err
	}
	var received int64
	for i := range parts {
		received += parts[i].Size
	}
	return MultipartView{Session: up, Parts: parts, UploadedBytes: received}, nil
}

// ListMultipart lists the caller's active upload sessions.
func (s *Service) ListMultipart(ctx context.Context, p auth.Principal, limit int) ([]domain.UploadSession, error) {
	if limit <= 0 || limit > 1000 {
		limit = 100
	}
	return s.repo.ListUploadSessions(ctx, p.UserID, limit)
}

// AbortMultipart cancels an upload and deletes its staged parts. Aborting an
// already aborted upload is a no-op.
func (s *Service) AbortMultipart(ctx context.Context, p auth.Principal, id uuid.UUID) error {
	if s.parts == nil {
		return errors.New("multipart uploads are not configured")
	}
	up, err := s.repo.GetUploadSession(ctx, id)
	if err != nil {
		return err
	}
	if err := checkUploadAccess(p, up); err != nil {
		return err
	}
	switch up.Status {
	case domain.UploadAborted:
		if err := s.parts.RemoveUpload(context.WithoutCancel(ctx), up.ID); err != nil {
			s.logger.WarnContext(ctx, "remove aborted upload parts failed", "upload_id", up.ID, "error", err)
		}
		return nil
	case domain.UploadCompleted, domain.UploadCompleting:
		return fmt.Errorf("%w: upload is %s", domain.ErrConflict, up.Status)
	}
	ok, err := s.repo.AbortUploadSession(ctx, id, s.now().UTC())
	if err != nil {
		return err
	}
	if !ok {
		return fmt.Errorf("%w: upload is no longer active", domain.ErrConflict)
	}
	if err := s.parts.RemoveUpload(context.WithoutCancel(ctx), id); err != nil {
		s.logger.WarnContext(ctx, "remove upload parts failed", "upload_id", id, "error", err)
	}
	s.audit(ctx, p, domain.ActionUploadAbort, "success", nil)
	return nil
}

// CompleteMultipart validates all parts, assembles the blob and registers the
// file. It is idempotent: repeating a completed upload returns the file.
func (s *Service) CompleteMultipart(ctx context.Context, req CompleteMultipartRequest) (UploadResult, error) {
	if s.parts == nil {
		return UploadResult{}, errors.New("multipart uploads are not configured")
	}
	up, err := s.repo.GetUploadSession(ctx, req.UploadID)
	if err != nil {
		return UploadResult{}, err
	}
	if err := checkUploadAccess(req.Principal, up); err != nil {
		return UploadResult{}, err
	}
	if req.Hash != nil && up.Hash != nil && *req.Hash != *up.Hash {
		return UploadResult{}, fmt.Errorf("%w: hash does not match the session's declared hash", domain.ErrInvalid)
	}
	expected := up.Hash
	if req.Hash != nil {
		expected = req.Hash
	}
	now := s.now().UTC()
	switch up.Status {
	case domain.UploadCompleted, domain.UploadCompleting:
		return s.recoverCompleted(ctx, req.Principal, up, expected, now)
	case domain.UploadAborted:
		return UploadResult{}, fmt.Errorf("%w: upload was aborted", domain.ErrGone)
	}
	if !now.Before(up.ExpiresAt) {
		return UploadResult{}, fmt.Errorf("%w: upload session expired", domain.ErrGone)
	}
	claimed, err := s.repo.ClaimUploadSession(ctx, up.ID)
	if err != nil {
		return UploadResult{}, err
	}
	if !claimed {
		latest, getErr := s.repo.GetUploadSession(ctx, up.ID)
		if getErr != nil {
			return UploadResult{}, getErr
		}
		return s.recoverCompleted(ctx, req.Principal, latest, expected, now)
	}
	completed := false
	defer func() {
		if !completed {
			if err := s.repo.ReleaseUploadSession(context.WithoutCancel(ctx), up.ID); err != nil {
				s.logger.WarnContext(ctx, "release upload session failed", "upload_id", up.ID, "error", err)
			}
		}
	}()

	parts, err := s.repo.ListUploadParts(ctx, up.ID)
	if err != nil {
		return UploadResult{}, err
	}
	if err := validateUploadParts(up, parts); err != nil {
		return UploadResult{}, err
	}
	spool, hash, err := s.assembleParts(ctx, up, parts)
	if err != nil {
		return UploadResult{}, err
	}
	spoolName := spool.Name()
	defer func() {
		_ = spool.Close()
		_ = os.Remove(spoolName)
	}()
	if expected != nil && hash != *expected {
		return UploadResult{}, fmt.Errorf("%w: content hash mismatch", domain.ErrInvalid)
	}
	spoolSize, err := spool.Seek(0, io.SeekEnd)
	if err != nil {
		return UploadResult{}, fmt.Errorf("seek assembled upload: %w", err)
	}
	if spoolSize != up.Size {
		return UploadResult{}, fmt.Errorf("%w: assembled size %d does not match declared %d", domain.ErrInvalid, spoolSize, up.Size)
	}
	if err := s.checkQuota(ctx, up.OwnerID, 1, up.Size, hash); err != nil {
		return UploadResult{}, err
	}
	desc, blobCreated, err := s.ensureBlob(ctx, hash, spool, up.Size)
	if err != nil {
		return UploadResult{}, err
	}
	fileID := s.newID()
	if up.FileID != nil {
		fileID = *up.FileID
	}
	file := domain.File{
		ID:          fileID,
		OwnerID:     up.OwnerID,
		Name:        up.Name,
		ContentType: up.ContentType,
		Size:        up.Size,
		Hash:        hash,
		CreatedAt:   s.now().UTC(),
	}
	meta := domain.Blob{Hash: hash, Size: up.Size, StoredSize: desc.StoredSize, Codec: desc.Codec}
	res, err := s.registerFile(ctx, req.Principal, file, meta)
	if err != nil {
		return UploadResult{}, err
	}
	if _, err := s.repo.CompleteUploadSession(ctx, up.ID, now); err != nil {
		return UploadResult{}, err
	}
	completed = true
	if err := s.parts.RemoveUpload(context.WithoutCancel(ctx), up.ID); err != nil {
		s.logger.WarnContext(ctx, "remove upload parts failed", "upload_id", up.ID, "error", err)
	}
	res.BlobCreated = blobCreated
	if res.FileCreated {
		if blobCreated {
			s.observe(s.uploadNew)
		} else {
			s.observe(s.uploadDedup)
		}
		s.audit(ctx, req.Principal, domain.ActionFileUpload, "success", &res.File)
		if s.uploadedB != nil {
			s.uploadedB.Add(uint64(up.Size)) //nolint:gosec // size is positive
		}
	}
	s.logger.InfoContext(ctx, "multipart upload completed", "upload_id", up.ID, "file_id", res.File.ID,
		"size", res.File.Size, "hash", blob.HashHex(hash), "blob_created", blobCreated)
	return res, nil
}

// recoverCompleted resolves retries of an already completed (or interrupted
// finalisation) upload without re-reading parts.
func (s *Service) recoverCompleted(ctx context.Context, p auth.Principal, up domain.UploadSession, expected *[32]byte, now time.Time) (UploadResult, error) {
	if up.FileID == nil {
		return UploadResult{}, fmt.Errorf("%w: upload has no file", domain.ErrConflict)
	}
	file, err := s.repo.GetFile(ctx, *up.FileID)
	if err != nil {
		if errors.Is(err, domain.ErrNotFound) {
			return UploadResult{}, fmt.Errorf("%w: upload is being completed, retry shortly", domain.ErrConflict)
		}
		return UploadResult{}, err
	}
	if file.OwnerID != p.UserID && !p.Has(auth.ScopeAdmin) {
		return UploadResult{}, domain.ErrForbidden
	}
	if file.Size != up.Size {
		return UploadResult{}, fmt.Errorf("%w: completed file size does not match", domain.ErrConflict)
	}
	if expected != nil && file.Hash != *expected {
		return UploadResult{}, fmt.Errorf("%w: completed file hash does not match", domain.ErrConflict)
	}
	if up.Status == domain.UploadCompleting {
		if _, err := s.repo.CompleteUploadSession(ctx, up.ID, now); err != nil {
			return UploadResult{}, err
		}
	}
	if err := s.parts.RemoveUpload(context.WithoutCancel(ctx), up.ID); err != nil {
		s.logger.WarnContext(ctx, "remove upload parts failed", "upload_id", up.ID, "error", err)
	}
	return UploadResult{File: file, FileCreated: false, BlobCreated: false}, nil
}

func validateUploadParts(up domain.UploadSession, parts []domain.UploadPart) error {
	count := up.PartCount()
	if count <= 0 || count > MaxUploadParts {
		return fmt.Errorf("%w: invalid part count", domain.ErrInvalid)
	}
	if len(parts) != count {
		return fmt.Errorf("%w: received %d of %d parts", domain.ErrInvalid, len(parts), count)
	}
	for i := range parts {
		want := up.PartSize
		if parts[i].Number == count {
			want = up.Size - int64(count-1)*up.PartSize
		}
		if parts[i].Number != i+1 {
			return fmt.Errorf("%w: missing or out of order part %d", domain.ErrInvalid, i+1)
		}
		if parts[i].Size != want {
			return fmt.Errorf("%w: part %d has %d bytes, expected %d", domain.ErrInvalid, parts[i].Number, parts[i].Size, want)
		}
	}
	return nil
}

func (s *Service) assembleParts(ctx context.Context, up domain.UploadSession, parts []domain.UploadPart) (*os.File, [32]byte, error) {
	spool, err := s.spool.NewSpool(ctx)
	if err != nil {
		return nil, [32]byte{}, fmt.Errorf("create completion spool: %w", err)
	}
	ok := false
	defer func() {
		if !ok {
			_ = spool.Close()
			_ = os.Remove(spool.Name())
		}
	}()
	total := sha256.New()
	var written int64
	for i := range parts {
		r, err := s.parts.OpenPart(ctx, up.ID, parts[i].Number)
		if err != nil {
			return nil, [32]byte{}, fmt.Errorf("open part %d: %w", parts[i].Number, err)
		}
		partHash := sha256.New()
		n, copyErr := s.copyWithLimit(ctx, io.MultiWriter(spool, total, partHash), r, parts[i].Size)
		closeErr := r.Close()
		if copyErr != nil {
			if errors.Is(copyErr, errLimitExceeded) {
				return nil, [32]byte{}, fmt.Errorf("%w: stored part %d is larger than recorded", domain.ErrInvalid, parts[i].Number)
			}
			return nil, [32]byte{}, fmt.Errorf("assemble part %d: %w", parts[i].Number, copyErr)
		}
		if closeErr != nil {
			return nil, [32]byte{}, fmt.Errorf("close part %d: %w", parts[i].Number, closeErr)
		}
		if n != parts[i].Size {
			return nil, [32]byte{}, fmt.Errorf("%w: stored part %d has %d bytes, expected %d", domain.ErrInvalid, parts[i].Number, n, parts[i].Size)
		}
		var got [32]byte
		copy(got[:], partHash.Sum(nil))
		if got != parts[i].Hash {
			return nil, [32]byte{}, fmt.Errorf("%w: stored part %d checksum mismatch", domain.ErrInvalid, parts[i].Number)
		}
		written += n
	}
	if written != up.Size {
		return nil, [32]byte{}, fmt.Errorf("%w: assembled %d bytes, expected %d", domain.ErrInvalid, written, up.Size)
	}
	var hash [32]byte
	copy(hash[:], total.Sum(nil))
	ok = true
	return spool, hash, nil
}

func checkUploadAccess(p auth.Principal, up domain.UploadSession) error {
	if p.Has(auth.ScopeAdmin) || up.OwnerID == p.UserID {
		return nil
	}
	return domain.ErrNotFound
}

// Download is an open file payload.
type Download struct {
	File domain.File
	Body io.ReadCloser
	// Codec is the on-disk payload codec (useful for metrics/logging).
	Codec blob.Codec
}

// Download returns a reader over the plaintext content of a file after
// authorisation. Soft-deleted files are only accessible to administrators.
func (s *Service) Download(ctx context.Context, p auth.Principal, id uuid.UUID) (dl Download, err error) {
	defer func() {
		if err != nil {
			s.observe(s.downloadErr)
			return
		}
		s.observe(s.downloadOK)
	}()
	file, err := s.repo.GetFile(ctx, id)
	if err != nil {
		return Download{}, err
	}
	if err := checkAccess(p, file); err != nil {
		return Download{}, err
	}
	if file.DeletedAt != nil && !p.Has(auth.ScopeAdmin) {
		return Download{}, domain.ErrNotFound
	}
	body, desc, err := s.blobs.Open(ctx, file.Hash)
	if err != nil {
		if blob.IsNotFound(err) {
			s.logger.ErrorContext(ctx, "blob payload missing for file", "file_id", file.ID, "hash", blob.HashHex(file.Hash))
			return Download{}, fmt.Errorf("blob payload missing for file %s", file.ID)
		}
		return Download{}, fmt.Errorf("open blob: %w", err)
	}
	if desc.Size != file.Size {
		_ = body.Close()
		s.logger.ErrorContext(ctx, "blob size mismatch on download", "file_id", file.ID, "metadata_size", file.Size, "blob_size", desc.Size)
		return Download{}, fmt.Errorf("blob size mismatch for file %s", file.ID)
	}
	s.audit(ctx, p, domain.ActionFileDownload, "success", &file)
	return Download{File: file, Body: body, Codec: desc.Codec}, nil
}

// Get returns file metadata after authorisation.
func (s *Service) Get(ctx context.Context, p auth.Principal, id uuid.UUID) (domain.File, error) {
	file, err := s.repo.GetFile(ctx, id)
	if err != nil {
		return domain.File{}, err
	}
	if err := checkAccess(p, file); err != nil {
		return domain.File{}, err
	}
	if file.DeletedAt != nil && !p.Has(auth.ScopeAdmin) {
		return domain.File{}, domain.ErrNotFound
	}
	return file, nil
}

// List returns a page of files visible to the principal.
func (s *Service) List(ctx context.Context, p auth.Principal, state domain.FileState, limit int, cursor string) ([]domain.File, string, error) {
	if limit <= 0 {
		limit = 100
	}
	if limit > 1000 {
		limit = 1000
	}
	if !state.Valid() {
		return nil, "", fmt.Errorf("%w: invalid state", domain.ErrInvalid)
	}
	return s.repo.ListFiles(ctx, p.UserID, p.Has(auth.ScopeAdmin), state, limit, cursor)
}

// Delete moves a file to the recycle bin, or permanently purges it when purge
// is true. Purging the last reference removes the physical blob.
func (s *Service) Delete(ctx context.Context, p auth.Principal, id uuid.UUID, purge bool) error {
	if purge {
		file, orphaned, err := s.repo.PurgeFile(ctx, id, p.UserID, p.Has(auth.ScopeAdmin))
		if err != nil {
			return err
		}
		if orphaned {
			if err := s.blobs.Delete(ctx, file.Hash); err != nil {
				s.logger.ErrorContext(ctx, "delete orphaned blob failed", "hash", blob.HashHex(file.Hash), "error", err)
			} else {
				s.observe(s.gcBlobs)
			}
		}
		s.observe(s.deletedPurge)
		s.audit(ctx, p, domain.ActionFilePurge, "success", &file)
		s.logger.InfoContext(ctx, "file purged", "file_id", file.ID, "owner_id", file.OwnerID, "hash", blob.HashHex(file.Hash))
		return nil
	}
	file, err := s.repo.SoftDeleteFile(ctx, id, p.UserID, p.Has(auth.ScopeAdmin), s.now())
	if err != nil {
		return err
	}
	s.observe(s.deletedSoft)
	s.audit(ctx, p, domain.ActionFileDelete, "success", &file)
	s.logger.InfoContext(ctx, "file moved to recycle bin", "file_id", file.ID, "owner_id", file.OwnerID)
	return nil
}

// Restore brings a soft-deleted file back from the recycle bin.
func (s *Service) Restore(ctx context.Context, p auth.Principal, id uuid.UUID) (domain.File, error) {
	file, err := s.repo.RestoreFile(ctx, id, p.UserID, p.Has(auth.ScopeAdmin))
	if err != nil {
		return domain.File{}, err
	}
	s.observe(s.restored)
	s.audit(ctx, p, domain.ActionFileRestore, "success", &file)
	return file, nil
}

// BatchDeleteResult reports per-file outcomes for a batch operation.
type BatchDeleteResult struct {
	Deleted []uuid.UUID          `json:"deleted"`
	Errors  map[uuid.UUID]string `json:"errors,omitempty"`
}

// BatchDelete deletes (or purges) up to MaxBatchDelete files.
func (s *Service) BatchDelete(ctx context.Context, p auth.Principal, ids []uuid.UUID, purge bool) (BatchDeleteResult, error) {
	if len(ids) == 0 {
		return BatchDeleteResult{}, fmt.Errorf("%w: at least one file id is required", domain.ErrInvalid)
	}
	if len(ids) > MaxBatchDelete {
		return BatchDeleteResult{}, fmt.Errorf("%w: at most %d files per batch", domain.ErrInvalid, MaxBatchDelete)
	}
	res := BatchDeleteResult{Deleted: make([]uuid.UUID, 0, len(ids)), Errors: make(map[uuid.UUID]string)}
	for _, id := range ids {
		if err := s.Delete(ctx, p, id, purge); err != nil {
			res.Errors[id] = publicError(err)
			continue
		}
		res.Deleted = append(res.Deleted, id)
	}
	return res, nil
}

// publicError converts an internal error into a safe client-facing message.
func publicError(err error) string {
	switch {
	case errors.Is(err, domain.ErrNotFound):
		return "not found"
	case errors.Is(err, domain.ErrForbidden):
		return "forbidden"
	case errors.Is(err, domain.ErrConflict):
		return "conflict"
	case errors.Is(err, domain.ErrQuota):
		return "quota exceeded"
	case errors.Is(err, domain.ErrInvalid):
		return "invalid request"
	case errors.Is(err, context.Canceled), errors.Is(err, context.DeadlineExceeded):
		return "request cancelled"
	default:
		return "internal error"
	}
}

// CreateShareRequest creates a signed public link for an owned file.
type CreateShareRequest struct {
	Principal    auth.Principal
	FileID       uuid.UUID
	ExpiresIn    time.Duration // 0 means the link never expires
	MaxDownloads int64         // 0 means unlimited
	Password     string        // optional bcrypt-protected share password
}

// ShareResult contains the share metadata and the plaintext token, which is
// only returned at creation time.
type ShareResult struct {
	Share domain.Share
	Token string
}

// CreateShare creates a public share link for a file owned by the principal.
func (s *Service) CreateShare(ctx context.Context, req CreateShareRequest) (ShareResult, error) {
	if req.ExpiresIn < 0 || req.ExpiresIn > MaxShareExpiry {
		return ShareResult{}, fmt.Errorf("%w: expires_in must be between 0 and %s", domain.ErrInvalid, MaxShareExpiry)
	}
	if req.MaxDownloads < 0 || req.MaxDownloads > MaxShareDownloads {
		return ShareResult{}, fmt.Errorf("%w: max_downloads must be between 0 and %d", domain.ErrInvalid, MaxShareDownloads)
	}
	if req.Password != "" {
		if len(req.Password) < 8 || len(req.Password) > 72 {
			return ShareResult{}, fmt.Errorf("%w: share password must be 8-72 bytes", domain.ErrInvalid)
		}
	}
	file, err := s.repo.GetFile(ctx, req.FileID)
	if err != nil {
		return ShareResult{}, err
	}
	if err := checkAccess(req.Principal, file); err != nil {
		return ShareResult{}, err
	}
	if file.DeletedAt != nil {
		return ShareResult{}, fmt.Errorf("%w: cannot share a file in the recycle bin", domain.ErrConflict)
	}
	token, hash, prefix, err := auth.GenerateShareToken()
	if err != nil {
		return ShareResult{}, err
	}
	now := s.now().UTC()
	share := domain.Share{
		ID:           s.newID(),
		FileID:       file.ID,
		OwnerID:      req.Principal.UserID,
		TokenPrefix:  prefix,
		TokenHash:    hash,
		MaxDownloads: req.MaxDownloads,
		CreatedAt:    now,
	}
	if req.Password != "" {
		passwordHash, err := bcrypt.GenerateFromPassword([]byte(req.Password), s.shareCost)
		if err != nil {
			return ShareResult{}, fmt.Errorf("hash share password: %w", err)
		}
		share.PasswordHash = string(passwordHash)
	}
	if req.ExpiresIn > 0 {
		expires := now.Add(req.ExpiresIn)
		share.ExpiresAt = &expires
	}
	if err := s.repo.CreateShare(ctx, share); err != nil {
		return ShareResult{}, err
	}
	s.audit(ctx, req.Principal, domain.ActionShareCreate, "success", &file)
	s.logger.InfoContext(ctx, "share created",
		"share_id", share.ID, "file_id", file.ID, "prefix", share.TokenPrefix,
		"expires_at", share.ExpiresAt, "max_downloads", share.MaxDownloads)
	return ShareResult{Share: share, Token: token}, nil
}

// ListShares lists shares visible to the principal, optionally for one file.
func (s *Service) ListShares(ctx context.Context, p auth.Principal, fileID *uuid.UUID, limit int) ([]domain.Share, error) {
	if limit <= 0 {
		limit = 100
	}
	if limit > 1000 {
		limit = 1000
	}
	return s.repo.ListShares(ctx, p.UserID, p.Has(auth.ScopeAdmin), fileID, limit)
}

// RevokeShare disables a share link immediately.
func (s *Service) RevokeShare(ctx context.Context, p auth.Principal, id uuid.UUID) (domain.Share, error) {
	share, err := s.repo.RevokeShare(ctx, id, p.UserID, p.Has(auth.ScopeAdmin), s.now())
	if err != nil {
		return domain.Share{}, err
	}
	s.audit(ctx, p, domain.ActionShareRevoke, "success", &domain.File{ID: share.FileID})
	return share, nil
}

// SharedDownload is an open payload for a public share link.
type SharedDownload struct {
	Share domain.Share
	File  domain.File
	Body  io.ReadCloser
	Codec blob.Codec
}

// DownloadShared resolves a public share token and opens the payload. When
// consume is true the download counter is incremented atomically and the link
// becomes invalid once its limit is reached. HEAD requests pass consume=false.
func (s *Service) DownloadShared(ctx context.Context, token, password string, consume bool) (sd SharedDownload, err error) {
	defer func() {
		if err != nil {
			s.observe(s.shareFailed)
			return
		}
		s.observe(s.shareServed)
	}()
	if !auth.ValidTokenShapeWithPrefix(token, auth.ShareTokenPrefix) {
		return SharedDownload{}, domain.ErrNotFound
	}
	share, file, err := s.repo.GetShareByTokenHash(ctx, auth.HashToken(token))
	if err != nil {
		return SharedDownload{}, err
	}
	now := s.now()
	if !share.Active(now) {
		return SharedDownload{}, fmt.Errorf("%w: share link is no longer valid", domain.ErrGone)
	}
	if err := s.verifySharePassword(share, password); err != nil {
		return SharedDownload{}, err
	}
	if consume {
		ok, err := s.repo.ConsumeShareDownload(ctx, share.ID, now)
		if err != nil {
			return SharedDownload{}, err
		}
		if !ok {
			return SharedDownload{}, fmt.Errorf("%w: share link is no longer valid", domain.ErrGone)
		}
		share.DownloadCount++
	}
	body, desc, err := s.blobs.Open(ctx, file.Hash)
	if err != nil {
		if blob.IsNotFound(err) {
			s.logger.ErrorContext(ctx, "share payload missing", "share_id", share.ID, "file_id", file.ID, "hash", blob.HashHex(file.Hash))
			return SharedDownload{}, fmt.Errorf("blob payload missing for file %s", file.ID)
		}
		return SharedDownload{}, fmt.Errorf("open blob: %w", err)
	}
	if desc.Size != file.Size {
		_ = body.Close()
		return SharedDownload{}, fmt.Errorf("blob size mismatch for file %s", file.ID)
	}
	s.audit(ctx, auth.Principal{UserID: share.OwnerID, Username: "share"}, domain.ActionShareDownload, "shared", &file)
	return SharedDownload{Share: share, File: file, Body: body, Codec: desc.Codec}, nil
}

func (s *Service) verifySharePassword(share domain.Share, password string) error {
	if !share.HasPassword() {
		return nil
	}
	if password == "" {
		return domain.ErrSharePasswordRequired
	}
	if bcrypt.CompareHashAndPassword([]byte(share.PasswordHash), []byte(password)) != nil {
		return domain.ErrSharePasswordInvalid
	}
	return nil
}

// BatchRestoreResult reports per-file outcomes for a batch restore.
type BatchRestoreResult struct {
	Restored []uuid.UUID          `json:"restored"`
	Errors   map[uuid.UUID]string `json:"errors,omitempty"`
}

// BatchRestore restores up to MaxBatchDelete files from the recycle bin.
func (s *Service) BatchRestore(ctx context.Context, p auth.Principal, ids []uuid.UUID) (BatchRestoreResult, error) {
	if len(ids) == 0 {
		return BatchRestoreResult{}, fmt.Errorf("%w: at least one file id is required", domain.ErrInvalid)
	}
	if len(ids) > MaxBatchDelete {
		return BatchRestoreResult{}, fmt.Errorf("%w: at most %d files per batch", domain.ErrInvalid, MaxBatchDelete)
	}
	res := BatchRestoreResult{Restored: make([]uuid.UUID, 0, len(ids)), Errors: make(map[uuid.UUID]string)}
	for _, id := range ids {
		if _, err := s.Restore(ctx, p, id); err != nil {
			res.Errors[id] = publicError(err)
			continue
		}
		res.Restored = append(res.Restored, id)
	}
	return res, nil
}

// GCReport summarises a garbage collection run.
type GCReport struct {
	BlobRowsDeleted   int
	BlobFilesDeleted  int
	OrphanFilesFound  int
	OrphanFilesDelete int
	TrashPurged       int
	UploadsDeleted    int
	AuditPruned       int64
	DryRun            bool
	// Skipped is true when another GC run holds the cross-instance lease.
	Skipped bool
}

// GCOptions controls garbage collection.
type GCOptions struct {
	DryRun bool
	// Retention protects freshly written blobs from being collected while an
	// upload is still being registered.
	Retention time.Duration
	// TrashRetention overrides the recycle-bin lifetime (0 uses the service
	// default).
	TrashRetention time.Duration
	// AuditRetention overrides the audit log lifetime (0 disables pruning).
	AuditRetention time.Duration
	// Limit bounds the number of rows handled per category in one run.
	Limit int
}

// GC removes expired recycle-bin entries, unreferenced blob metadata rows and
// payload files that have no metadata row (for example after a crash), and
// prunes old audit events. It is safe to run concurrently with normal traffic
// as long as Retention is larger than the maximum upload duration.
func (s *Service) GC(ctx context.Context, opts GCOptions) (GCReport, error) {
	report := GCReport{DryRun: opts.DryRun}
	if opts.Retention <= 0 {
		opts.Retention = time.Hour
	}
	if opts.TrashRetention <= 0 {
		opts.TrashRetention = s.trashTTL
	}
	if opts.AuditRetention <= 0 {
		opts.AuditRetention = s.auditTTL
	}
	if opts.Limit <= 0 {
		opts.Limit = 1000
	}
	release, ok, err := s.repo.TryGCLease(ctx)
	if err != nil {
		return report, err
	}
	if !ok {
		report.Skipped = true
		s.logger.InfoContext(ctx, "garbage collection skipped: another run holds the lease")
		return report, nil
	}
	defer release()
	now := s.now()
	cutoff := now.Add(-opts.Retention)

	// 1. Purge expired recycle-bin entries (physical blobs first-class).
	expired, err := s.repo.ListExpiredDeleted(ctx, now.Add(-opts.TrashRetention), opts.Limit)
	if err != nil {
		return report, err
	}
	for i := range expired {
		if opts.DryRun {
			report.TrashPurged++
			continue
		}
		file, orphaned, err := s.repo.PurgeFile(ctx, expired[i].ID, uuid.Nil, true)
		if err != nil {
			if errors.Is(err, domain.ErrNotFound) {
				continue
			}
			return report, err
		}
		report.TrashPurged++
		if orphaned {
			if err := s.blobs.Delete(ctx, file.Hash); err != nil {
				return report, err
			}
			report.BlobFilesDeleted++
			s.observe(s.gcBlobs)
		}
		s.audit(ctx, auth.Principal{}, domain.ActionFilePurge, "expired", &file)
	}

	// 2. Delete unreferenced metadata rows and their payloads.
	hashes, err := s.repo.ListUnreferencedBlobs(ctx, cutoff, opts.Limit)
	if err != nil {
		return report, err
	}
	for _, h := range hashes {
		if opts.DryRun {
			report.BlobRowsDeleted++
			continue
		}
		deleted, err := s.repo.DeleteBlobRow(ctx, h)
		if err != nil {
			return report, err
		}
		if deleted {
			report.BlobRowsDeleted++
		}
		if err := s.blobs.Delete(ctx, h); err != nil {
			return report, err
		}
		report.BlobFilesDeleted++
		s.observe(s.gcBlobs)
	}

	// 3. Delete payload files without any metadata row.
	err = s.blobs.Walk(ctx, func(desc blob.Descriptor) error {
		if err := ctx.Err(); err != nil {
			return err
		}
		exists, err := s.repo.BlobExists(ctx, desc.Hash)
		if err != nil {
			return err
		}
		if exists || desc.ModTime.After(cutoff) {
			return nil
		}
		report.OrphanFilesFound++
		if opts.DryRun {
			return nil
		}
		if err := s.blobs.Delete(ctx, desc.Hash); err != nil {
			return err
		}
		report.OrphanFilesDelete++
		s.observe(s.gcBlobs)
		return nil
	})
	if err != nil {
		return report, fmt.Errorf("walk blob store: %w", err)
	}

	// 4. Remove expired multipart upload sessions and their staged parts.
	if s.parts != nil {
		uploads, err := s.repo.ListExpiredUploadSessions(ctx, now, opts.Limit)
		if err != nil {
			return report, err
		}
		for i := range uploads {
			if opts.DryRun {
				report.UploadsDeleted++
				continue
			}
			if err := s.parts.RemoveUpload(context.WithoutCancel(ctx), uploads[i].ID); err != nil {
				s.logger.WarnContext(ctx, "remove expired upload parts failed", "upload_id", uploads[i].ID, "error", err)
				continue
			}
			if err := s.repo.DeleteUploadSession(ctx, uploads[i].ID); err != nil {
				return report, err
			}
			report.UploadsDeleted++
		}
	}

	// 5. Prune old audit events.
	if opts.AuditRetention > 0 && !opts.DryRun {
		pruned, err := s.repo.PruneAudit(ctx, now.Add(-opts.AuditRetention))
		if err != nil {
			return report, err
		}
		report.AuditPruned = pruned
	}

	if report.BlobRowsDeleted > 0 || report.OrphanFilesFound > 0 || report.TrashPurged > 0 || report.UploadsDeleted > 0 || report.AuditPruned > 0 {
		s.logger.InfoContext(ctx, "garbage collection finished",
			"dry_run", opts.DryRun, "trash_purged", report.TrashPurged,
			"blob_rows_deleted", report.BlobRowsDeleted, "blob_files_deleted", report.BlobFilesDeleted,
			"orphan_files", report.OrphanFilesFound, "uploads_deleted", report.UploadsDeleted,
			"audit_pruned", report.AuditPruned,
		)
	}
	return report, nil
}

// VerifyReport summarises a blob verification run.
type VerifyReport struct {
	Checked  int
	Failed   int
	LastHash *[32]byte
}

// VerifyBlobs checks blob payloads against their content hashes, resuming
// lexicographically after the given hash. At most limit blobs are checked.
// LastHash is nil when the scan reached the end (the next run should restart
// from the beginning).
func (s *Service) VerifyBlobs(ctx context.Context, limit int, after *[32]byte) (VerifyReport, error) {
	if limit <= 0 {
		limit = 100
	}
	if limit > MaxVerifyLimit {
		limit = MaxVerifyLimit
	}
	var report VerifyReport
	var afterHex string
	if after != nil {
		afterHex = blob.HashHex(*after)
	}
	stopped := false
	err := s.blobs.Scan(ctx, func(hash [32]byte, desc blob.Descriptor, scanErr error) error {
		hexHash := blob.HashHex(hash)
		if afterHex != "" && hexHash <= afterHex {
			return nil
		}
		h := hash
		report.LastHash = &h
		if scanErr != nil {
			report.Failed++
			report.Checked++
			s.logger.ErrorContext(ctx, "blob unreadable during verification", "hash", hexHash, "error", scanErr)
		} else {
			report.Checked++
			if err := blob.Verify(ctx, s.blobs, desc.Hash); err != nil {
				report.Failed++
				s.logger.ErrorContext(ctx, "blob verification failed", "hash", hexHash, "error", err)
			}
		}
		if report.Checked >= limit {
			stopped = true
			return errStop
		}
		return nil
	})
	if err != nil && !errors.Is(err, errStop) {
		return report, err
	}
	if !stopped {
		report.LastHash = nil
	}
	if s.verifyChecked != nil {
		s.verifyChecked.Add(uint64(report.Checked)) //nolint:gosec // non-negative
	}
	if report.Failed > 0 && s.verifyFailed != nil {
		s.verifyFailed.Add(uint64(report.Failed))
	}
	return report, nil
}

func (s *Service) observe(c *metrics.Counter) {
	if c != nil {
		c.Inc()
	}
}

// audit records a best-effort audit event. Audit failures are logged but never
// fail the primary operation.
func (s *Service) audit(ctx context.Context, p auth.Principal, action, outcome string, f *domain.File) {
	meta := reqmeta.From(ctx)
	ev := domain.AuditEvent{
		ActorKeyID:  p.KeyID,
		ActorUserID: p.UserID,
		Action:      action,
		Outcome:     outcome,
		RequestID:   meta.RequestID,
		RemoteAddr:  meta.RemoteAddr,
	}
	if f != nil {
		ev.FileID = f.ID
		if f.Hash != ([32]byte{}) {
			hash := f.Hash
			ev.Hash = &hash
			ev.Size = f.Size
		}
	}
	if err := s.repo.RecordAudit(ctx, ev); err != nil {
		s.logger.WarnContext(ctx, "record audit event failed", "action", action, "error", err)
		if s.alerts != nil {
			s.alerts.NotifyFailure(alert.FromAudit(ev))
		}
		return
	}
	if s.alerts != nil {
		s.alerts.Notify(alert.FromAudit(ev))
	}
}

func checkAccess(p auth.Principal, f domain.File) error {
	if p.Has(auth.ScopeAdmin) || f.OwnerID == p.UserID {
		return nil
	}
	return domain.ErrForbidden
}

var (
	errLimitExceeded = errors.New("size limit exceeded")
	errStop          = errors.New("stop iteration")
)

// copyWithLimit copies at most limit bytes and fails with errLimitExceeded when
// the source is larger. It is context aware.
func (s *Service) copyWithLimit(ctx context.Context, dst io.Writer, src io.Reader, limit int64) (int64, error) {
	bp, _ := s.bufPool.Get().(*[]byte)
	if bp == nil {
		b := make([]byte, 64<<10)
		bp = &b
	}
	defer s.bufPool.Put(bp)
	buf := *bp
	var total int64
	for {
		if err := ctx.Err(); err != nil {
			return total, err
		}
		n, rerr := src.Read(buf)
		if n > 0 {
			if total+int64(n) > limit {
				return total, errLimitExceeded
			}
			w, werr := dst.Write(buf[:n])
			total += int64(w)
			if werr != nil {
				return total, werr
			}
			if w != n {
				return total, io.ErrShortWrite
			}
		}
		if errors.Is(rerr, io.EOF) {
			return total, nil
		}
		if rerr != nil {
			return total, rerr
		}
	}
}

// ValidateFileName sanitises and validates an untrusted file name. Path
// separators, control characters and reserved names are rejected.
func ValidateFileName(name string) (string, error) {
	name = strings.TrimSpace(name)
	if name == "" {
		return "", fmt.Errorf("%w: file name is required", domain.ErrInvalid)
	}
	if !utf8.ValidString(name) {
		return "", fmt.Errorf("%w: file name is not valid UTF-8", domain.ErrInvalid)
	}
	if len(name) > 255 {
		return "", fmt.Errorf("%w: file name exceeds 255 bytes", domain.ErrInvalid)
	}
	if name == "." || name == ".." {
		return "", fmt.Errorf("%w: file name is reserved", domain.ErrInvalid)
	}
	for _, r := range name {
		if r == '/' || r == '\\' || r == 0 || unicode.IsControl(r) {
			return "", fmt.Errorf("%w: file name contains illegal characters", domain.ErrInvalid)
		}
	}
	return name, nil
}

// normalizeContentType validates a media type, falling back to
// application/octet-stream for missing or malformed values.
func normalizeContentType(ct string) string {
	ct = strings.TrimSpace(ct)
	if ct == "" {
		return "application/octet-stream"
	}
	mediaType, _, err := mime.ParseMediaType(ct)
	if err != nil || mediaType == "" || len(mediaType) > 255 || !strings.Contains(mediaType, "/") {
		return "application/octet-stream"
	}
	return strings.ToLower(mediaType)
}

func (s *Service) normalizeAndAuthorizeContentType(ct string) (string, error) {
	mediaType := normalizeContentType(ct)
	if !contentTypeAllowed(mediaType, s.allowed) {
		return "", fmt.Errorf("%w: content type %q is not allowed", domain.ErrInvalid, mediaType)
	}
	return mediaType, nil
}

func contentTypeAllowed(mediaType string, allowed []string) bool {
	if len(allowed) == 0 {
		return true
	}
	major, _, ok := strings.Cut(mediaType, "/")
	for _, a := range allowed {
		if a == mediaType {
			return true
		}
		if ok && a == major+"/*" {
			return true
		}
	}
	return false
}

func validateContentTypePattern(v string) error {
	v = strings.ToLower(strings.TrimSpace(v))
	if v == "" {
		return fmt.Errorf("%w: empty content type allowlist entry", domain.ErrInvalid)
	}
	if strings.HasSuffix(v, "/*") {
		if strings.Count(v, "/") != 1 || len(v) <= 2 {
			return fmt.Errorf("%w: invalid wildcard %q", domain.ErrInvalid, v)
		}
		return nil
	}
	mediaType, _, err := mime.ParseMediaType(v)
	if err != nil || !strings.Contains(mediaType, "/") {
		return fmt.Errorf("%w: invalid media type %q", domain.ErrInvalid, v)
	}
	return nil
}
