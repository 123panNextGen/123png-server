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
	"github.com/123panNextGen/123png-server/internal/storage/blob"
)

// Repository is the metadata persistence interface required by the service.
// It is defined here (at the consumer) to keep the service testable.
type Repository interface {
	CreateFile(ctx context.Context, f domain.File, b domain.Blob) error
	GetFile(ctx context.Context, id uuid.UUID) (domain.File, error)
	ListFiles(ctx context.Context, owner uuid.UUID, all bool, limit int, cursor string) ([]domain.File, string, error)
	DeleteFile(ctx context.Context, id, owner uuid.UUID, admin bool) (domain.File, bool, error)
	BlobExists(ctx context.Context, hash [32]byte) (bool, error)
	GetBlob(ctx context.Context, hash [32]byte) (domain.Blob, error)
	DeleteBlobRow(ctx context.Context, hash [32]byte) (bool, error)
	ListUnreferencedBlobs(ctx context.Context, olderThan time.Time, limit int) ([][32]byte, error)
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

	uploadNew   *metrics.Counter
	uploadDedup *metrics.Counter
	uploadIdem  *metrics.Counter
	uploadedB   *metrics.Counter
	deleted     *metrics.Counter
	gcBlobs     *metrics.Counter
	downloadOK  *metrics.Counter
	downloadErr *metrics.Counter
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
		repo:      opts.Repository,
		blobs:     opts.Blobs,
		spool:     opts.Spooler,
		maxUpload: opts.MaxUploadBytes,
		logger:    opts.Logger,
		metrics:   opts.Metrics,
		now:       opts.Now,
		newID:     opts.NewID,
	}
	if opts.Metrics != nil {
		s.uploadNew = opts.Metrics.Counter("storage_uploads_total", "Completed file uploads.", map[string]string{"result": "new_blob"})
		s.uploadDedup = opts.Metrics.Counter("storage_uploads_total", "Completed file uploads.", map[string]string{"result": "deduplicated"})
		s.uploadIdem = opts.Metrics.Counter("storage_uploads_total", "Completed file uploads.", map[string]string{"result": "idempotent"})
		s.uploadedB = opts.Metrics.Counter("storage_bytes_uploaded_total", "Plaintext bytes uploaded.", nil)
		s.deleted = opts.Metrics.Counter("storage_files_deleted_total", "Files deleted.", nil)
		s.gcBlobs = opts.Metrics.Counter("storage_gc_blobs_deleted_total", "Blobs deleted by garbage collection.", nil)
		s.downloadOK = opts.Metrics.Counter("storage_downloads_total", "File download requests.", map[string]string{"result": "served"})
		s.downloadErr = opts.Metrics.Counter("storage_downloads_total", "File download requests.", map[string]string{"result": "failed"})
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
	contentType := normalizeContentType(req.ContentType)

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
		OwnerID:     req.Principal.KeyID,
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
	if err := s.repo.CreateFile(ctx, file, meta); err != nil {
		if errors.Is(err, domain.ErrDuplicate) {
			existing, getErr := s.repo.GetFile(ctx, fileID)
			if getErr != nil {
				return UploadResult{}, fmt.Errorf("resolve duplicate file: %w", getErr)
			}
			if existing.OwnerID != req.Principal.KeyID {
				return UploadResult{}, fmt.Errorf("%w: file id %s belongs to another owner", domain.ErrConflict, fileID)
			}
			if existing.Hash != hash {
				return UploadResult{}, fmt.Errorf("%w: file id %s already exists with different content", domain.ErrConflict, fileID)
			}
			s.observe(s.uploadIdem)
			return UploadResult{File: existing, FileCreated: false, BlobCreated: false}, nil
		}
		return UploadResult{}, fmt.Errorf("register file: %w", err)
	}

	if blobCreated {
		s.observe(s.uploadNew)
	} else {
		s.observe(s.uploadDedup)
	}
	if s.uploadedB != nil {
		s.uploadedB.Add(uint64(written)) //nolint:gosec // written is non-negative
	}
	s.logger.InfoContext(ctx, "file uploaded",
		"file_id", file.ID, "owner_id", file.OwnerID, "size", file.Size,
		"hash", blob.HashHex(hash), "codec", desc.Codec.String(), "blob_created", blobCreated,
	)
	return UploadResult{File: file, FileCreated: true, BlobCreated: blobCreated}, nil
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

// Download is an open file payload.
type Download struct {
	File domain.File
	Body io.ReadCloser
	// Codec is the on-disk payload codec (useful for metrics/logging).
	Codec blob.Codec
}

// Download returns a reader over the plaintext content of a file after
// authorisation.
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
	return file, nil
}

// List returns a page of files visible to the principal.
func (s *Service) List(ctx context.Context, p auth.Principal, limit int, cursor string) ([]domain.File, string, error) {
	if limit <= 0 {
		limit = 100
	}
	if limit > 1000 {
		limit = 1000
	}
	return s.repo.ListFiles(ctx, p.KeyID, p.Has(auth.ScopeAdmin), limit, cursor)
}

// Delete removes a file and, when it was the last reference, the blob payload.
func (s *Service) Delete(ctx context.Context, p auth.Principal, id uuid.UUID) error {
	file, orphaned, err := s.repo.DeleteFile(ctx, id, p.KeyID, p.Has(auth.ScopeAdmin))
	if err != nil {
		return err
	}
	if orphaned {
		if err := s.blobs.Delete(ctx, file.Hash); err != nil {
			// Metadata is already gone; leave the payload to the GC and log.
			s.logger.ErrorContext(ctx, "delete orphaned blob failed", "hash", blob.HashHex(file.Hash), "error", err)
		} else {
			s.observe(s.gcBlobs)
		}
	}
	s.observe(s.deleted)
	s.logger.InfoContext(ctx, "file deleted", "file_id", file.ID, "owner_id", file.OwnerID, "hash", blob.HashHex(file.Hash))
	return nil
}

// GCReport summarises a garbage collection run.
type GCReport struct {
	BlobRowsDeleted   int
	BlobFilesDeleted  int
	OrphanFilesFound  int
	OrphanFilesDelete int
	DryRun            bool
}

// GCOptions controls garbage collection.
type GCOptions struct {
	DryRun bool
	// Retention protects freshly written blobs from being collected while an
	// upload is still being registered.
	Retention time.Duration
	// Limit bounds the number of unreferenced metadata rows handled per run.
	Limit int
}

// GC removes unreferenced blob metadata rows and payload files that have no
// metadata row (for example after a crash). It is safe to run concurrently
// with normal traffic as long as Retention is larger than the maximum upload
// duration.
func (s *Service) GC(ctx context.Context, opts GCOptions) (GCReport, error) {
	report := GCReport{DryRun: opts.DryRun}
	if opts.Retention <= 0 {
		opts.Retention = time.Hour
	}
	if opts.Limit <= 0 {
		opts.Limit = 1000
	}
	cutoff := s.now().Add(-opts.Retention)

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
	if report.BlobRowsDeleted > 0 || report.OrphanFilesFound > 0 {
		s.logger.InfoContext(ctx, "garbage collection finished",
			"dry_run", opts.DryRun, "blob_rows_deleted", report.BlobRowsDeleted,
			"blob_files_deleted", report.BlobFilesDeleted, "orphan_files", report.OrphanFilesFound,
		)
	}
	return report, nil
}

func (s *Service) observe(c *metrics.Counter) {
	if c != nil {
		c.Inc()
	}
}

func checkAccess(p auth.Principal, f domain.File) error {
	if p.Has(auth.ScopeAdmin) || f.OwnerID == p.KeyID {
		return nil
	}
	return domain.ErrForbidden
}

var errLimitExceeded = errors.New("size limit exceeded")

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
	if err != nil || mediaType == "" || len(mediaType) > 255 {
		return "application/octet-stream"
	}
	return mediaType
}
