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
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/google/uuid"

	"github.com/123panNextGen/123png-server/internal/auth"
	"github.com/123panNextGen/123png-server/internal/domain"
	"github.com/123panNextGen/123png-server/internal/metrics"
	"github.com/123panNextGen/123png-server/internal/reqmeta"
	"github.com/123panNextGen/123png-server/internal/storage/blob"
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
}

// Spooler creates temporary files on the blob store filesystem.
type Spooler interface {
	NewSpool(ctx context.Context) (*os.File, error)
}

// Options configures a Service.
type Options struct {
	Repository     Repository
	Blobs          blob.Store
	Spooler        Spooler
	MaxUploadBytes int64
	Logger         *slog.Logger
	Metrics        *metrics.Registry
	Now            func() time.Time
	NewID          func() uuid.UUID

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
}

// Service implements the file use cases.
type Service struct {
	repo      Repository
	blobs     blob.Store
	spool     Spooler
	maxUpload int64
	logger    *slog.Logger
	metrics   *metrics.Registry
	now       func() time.Time
	newID     func() uuid.UUID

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
	}
	if s.trashTTL <= 0 {
		s.trashTTL = 7 * 24 * time.Hour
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
	written, err := copyWithLimit(ctx, io.MultiWriter(spool, hasher), req.Body, s.maxUpload)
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
		if existing.OwnerID != p.UserID {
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
	desc, created, err := s.blobs.Put(ctx, hash, spool, size)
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
func (s *Service) DownloadShared(ctx context.Context, token string, consume bool) (sd SharedDownload, err error) {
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

	// 4. Prune old audit events.
	if opts.AuditRetention > 0 && !opts.DryRun {
		pruned, err := s.repo.PruneAudit(ctx, now.Add(-opts.AuditRetention))
		if err != nil {
			return report, err
		}
		report.AuditPruned = pruned
	}

	if report.BlobRowsDeleted > 0 || report.OrphanFilesFound > 0 || report.TrashPurged > 0 || report.AuditPruned > 0 {
		s.logger.InfoContext(ctx, "garbage collection finished",
			"dry_run", opts.DryRun, "trash_purged", report.TrashPurged,
			"blob_rows_deleted", report.BlobRowsDeleted, "blob_files_deleted", report.BlobFilesDeleted,
			"orphan_files", report.OrphanFilesFound, "audit_pruned", report.AuditPruned,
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
func copyWithLimit(ctx context.Context, dst io.Writer, src io.Reader, limit int64) (int64, error) {
	buf := make([]byte, 128*1024)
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
