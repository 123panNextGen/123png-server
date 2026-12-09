package blob

import (
	"context"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"fmt"
	"hash"
	"io"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/klauspost/compress/zstd"
)

const (
	headerMagic  = "PNG1"
	headerSize   = 4 + 1 + 3 + 8 + sha256.Size // 48 bytes
	maxCodecID   = CodecZstd
	tmpDirName   = "tmp"
	copyChunk    = 256 << 10
	maxBlobBytes = 1 << 40 // 1 TiB sanity ceiling
)

// Options configures the filesystem store.
type Options struct {
	// Dir is the root directory for blobs. It is created if missing.
	Dir string
	// Fsync forces fsync of file contents and parent directories on write.
	Fsync bool
	// Compression selects "zstd" or "none".
	Compression string
	// ZstdLevel is the zstd compression level (1-22).
	ZstdLevel int
	// MinCompressSize is the minimum plaintext size eligible for compression.
	MinCompressSize int64
}

// FS is a filesystem backed blob store.
type FS struct {
	dir      string
	tmpDir   string
	fsync    bool
	compress bool
	level    zstd.EncoderLevel
	minSize  int64

	encPool sync.Pool
	decPool sync.Pool
	bufPool sync.Pool
}

// NewFS creates the store, ensuring the directory layout exists.
func NewFS(opts Options) (*FS, error) {
	if strings.TrimSpace(opts.Dir) == "" {
		return nil, fmt.Errorf("%w: storage directory is empty", ErrInvalid)
	}
	dir, err := filepath.Abs(opts.Dir)
	if err != nil {
		return nil, fmt.Errorf("resolve storage directory: %w", err)
	}
	s := &FS{
		dir:     dir,
		tmpDir:  filepath.Join(dir, tmpDirName),
		fsync:   opts.Fsync,
		level:   zstd.EncoderLevelFromZstd(opts.ZstdLevel),
		minSize: opts.MinCompressSize,
	}
	switch opts.Compression {
	case "", "none":
		s.compress = false
	case "zstd":
		s.compress = true
	default:
		return nil, fmt.Errorf("%w: unknown compression %q", ErrInvalid, opts.Compression)
	}
	if opts.ZstdLevel < 1 || opts.ZstdLevel > 22 {
		return nil, fmt.Errorf("%w: zstd level %d out of range 1-22", ErrInvalid, opts.ZstdLevel)
	}
	for _, d := range []string{dir, s.tmpDir} {
		if err := os.MkdirAll(d, 0o750); err != nil {
			return nil, fmt.Errorf("create storage directory %s: %w", d, err)
		}
	}
	s.encPool = sync.Pool{New: func() any {
		enc, err := zstd.NewWriter(io.Discard,
			zstd.WithEncoderLevel(s.level),
			zstd.WithEncoderConcurrency(1),
			zstd.WithLowerEncoderMem(true),
		)
		if err != nil {
			return nil
		}
		return enc
	}}
	s.decPool = sync.Pool{New: func() any {
		dec, err := zstd.NewReader(nil, zstd.WithDecoderConcurrency(1), zstd.WithDecoderLowmem(true))
		if err != nil {
			return nil
		}
		return dec
	}}
	s.bufPool = sync.Pool{New: func() any {
		b := make([]byte, copyChunk)
		return &b
	}}
	return s, nil
}

// Dir returns the absolute storage root.
func (s *FS) Dir() string { return s.dir }

// TmpDir returns the directory used for atomic staging of writes.
func (s *FS) TmpDir() string { return s.tmpDir }

// NewSpool creates a temporary file suitable for staging uploads on the same
// filesystem as the blob store. Callers must close and remove it.
func (s *FS) NewSpool(ctx context.Context) (*os.File, error) {
	select {
	case <-ctx.Done():
		return nil, ctx.Err()
	default:
	}
	f, err := os.CreateTemp(s.tmpDir, "spool-*")
	if err != nil {
		return nil, fmt.Errorf("create spool file: %w", err)
	}
	return f, nil
}

func (s *FS) pathFor(hash [32]byte) string {
	hexHash := HashHex(hash)
	return filepath.Join(s.dir, hexHash[:2], hexHash[2:4], hexHash)
}

// Put implements Store.
func (s *FS) Put(ctx context.Context, expected [32]byte, src io.ReadSeeker, size int64) (Descriptor, bool, error) {
	return s.put(ctx, expected, src, size, true)
}

// PutTrusted stores src without re-hashing the payload. The caller must have
// already hashed exactly these bytes (for example while streaming to a local
// spool). Size is still validated. Put should be used for untrusted sources.
func (s *FS) PutTrusted(ctx context.Context, expected [32]byte, src io.ReadSeeker, size int64) (Descriptor, bool, error) {
	return s.put(ctx, expected, src, size, false)
}

func (s *FS) put(ctx context.Context, expected [32]byte, src io.ReadSeeker, size int64, verify bool) (Descriptor, bool, error) {
	if size < 0 || size > maxBlobBytes {
		return Descriptor{}, false, fmt.Errorf("%w: invalid size %d", ErrInvalid, size)
	}
	start, err := src.Seek(0, io.SeekCurrent)
	if err != nil {
		return Descriptor{}, false, fmt.Errorf("%w: seek source: %w", ErrInvalid, err)
	}
	if desc, err := s.Stat(ctx, expected); err == nil {
		if desc.Size != size {
			return Descriptor{}, false, fmt.Errorf("%w: existing blob size %d != %d", ErrCorrupt, desc.Size, size)
		}
		return desc, false, nil
	} else if !IsNotFound(err) {
		return Descriptor{}, false, err
	}

	final := s.pathFor(expected)
	if err := os.MkdirAll(filepath.Dir(final), 0o750); err != nil {
		return Descriptor{}, false, fmt.Errorf("create blob shard directory: %w", err)
	}
	tmp, err := os.CreateTemp(s.tmpDir, "blob-*")
	if err != nil {
		return Descriptor{}, false, fmt.Errorf("create temp blob: %w", err)
	}
	tmpName := tmp.Name()
	committed := false
	defer func() {
		if !committed {
			_ = tmp.Close()
			_ = os.Remove(tmpName)
		}
	}()

	// Reserve the header; it is rewritten once the codec is known.
	if _, err := tmp.Write(make([]byte, headerSize)); err != nil {
		return Descriptor{}, false, fmt.Errorf("write blob header: %w", err)
	}

	codec := CodecRaw
	storedPayload := size
	compress := false
	if s.compress && size >= s.minSize {
		ok, err := s.shouldCompress(ctx, src, start, size)
		if err != nil {
			return Descriptor{}, false, err
		}
		if _, err := src.Seek(start, io.SeekStart); err != nil {
			return Descriptor{}, false, fmt.Errorf("%w: rewind source: %w", ErrInvalid, err)
		}
		compress = ok
	}
	if compress {
		payloadStart := int64(headerSize)
		var h hash.Hash
		if verify {
			h = sha256.New()
		}
		compressed, plain, err := s.compressInto(ctx, tmp, src, h)
		if err != nil {
			return Descriptor{}, false, err
		}
		if plain != size {
			return Descriptor{}, false, fmt.Errorf("%w: size mismatch: declared %d read %d", ErrCorrupt, size, plain)
		}
		if verify {
			var sum [32]byte
			copy(sum[:], h.Sum(nil))
			if sum != expected {
				return Descriptor{}, false, fmt.Errorf("%w: digest mismatch", ErrCorrupt)
			}
		}
		if compressed < size {
			codec = CodecZstd
			storedPayload = compressed
		} else {
			// Compression was not beneficial: rewrite the raw payload.
			if err := truncateAndSeek(tmp, payloadStart); err != nil {
				return Descriptor{}, false, err
			}
			if _, err := src.Seek(start, io.SeekStart); err != nil {
				return Descriptor{}, false, fmt.Errorf("%w: rewind source: %w", ErrInvalid, err)
			}
			n, err := s.copyRaw(ctx, tmp, src)
			if err != nil {
				return Descriptor{}, false, err
			}
			if n != size {
				return Descriptor{}, false, fmt.Errorf("%w: size mismatch: declared %d read %d", ErrCorrupt, size, n)
			}
			storedPayload = size
		}
	} else {
		var w io.Writer = tmp
		var h hash.Hash
		if verify {
			h = sha256.New()
			w = io.MultiWriter(tmp, h)
		}
		n, err := copyCtxPool(ctx, w, src, &s.bufPool)
		if err != nil {
			return Descriptor{}, false, err
		}
		if n != size {
			return Descriptor{}, false, fmt.Errorf("%w: size mismatch: declared %d read %d", ErrCorrupt, size, n)
		}
		if verify {
			var sum [32]byte
			copy(sum[:], h.Sum(nil))
			if sum != expected {
				return Descriptor{}, false, fmt.Errorf("%w: digest mismatch", ErrCorrupt)
			}
		}
	}

	desc := Descriptor{
		Hash:       expected,
		Size:       size,
		StoredSize: int64(headerSize) + storedPayload,
		Codec:      codec,
	}
	if err := writeHeader(tmp, desc); err != nil {
		return Descriptor{}, false, err
	}
	if s.fsync {
		if err := tmp.Sync(); err != nil {
			return Descriptor{}, false, fmt.Errorf("fsync blob: %w", err)
		}
	}
	if err := tmp.Close(); err != nil {
		return Descriptor{}, false, fmt.Errorf("close blob: %w", err)
	}
	if err := os.Rename(tmpName, final); err != nil {
		return Descriptor{}, false, fmt.Errorf("commit blob: %w", err)
	}
	committed = true
	if s.fsync {
		if err := syncDir(filepath.Dir(final)); err != nil {
			return Descriptor{}, false, err
		}
		if err := syncDir(filepath.Dir(filepath.Dir(final))); err != nil {
			return Descriptor{}, false, err
		}
	}
	if fi, err := os.Stat(final); err == nil {
		desc.ModTime = fi.ModTime()
		desc.StoredSize = fi.Size()
	}
	return desc, true, nil
}

// Compression pre-check tuning. Sampling avoids a full compression pass and
// a rewrite for already-compressed payloads (images/video/archives).
const (
	compressSampleBytes     = 64 << 10
	compressSampleThreshold = 256 << 10
	compressSampleRatio     = 0.95
)

// shouldCompress samples a few regions and compresses them to estimate whether
// the payload is worth compressing. The caller must rewind src afterwards.
func (s *FS) shouldCompress(ctx context.Context, src io.ReadSeeker, start, size int64) (bool, error) {
	if size < compressSampleThreshold {
		return true, nil
	}
	sample := int64(compressSampleBytes)
	if sample > size {
		sample = size
	}
	positions := []int64{start}
	for _, p := range []int64{start + (size-sample)/2, start + size - sample} {
		if p > positions[len(positions)-1] {
			positions = append(positions, p)
		}
	}
	enc, _ := s.encPool.Get().(*zstd.Encoder)
	if enc == nil {
		return true, nil
	}
	defer s.encPool.Put(enc)
	var compressed, total int64
	bp, _ := s.bufPool.Get().(*[]byte)
	if bp == nil {
		b := make([]byte, copyChunk)
		bp = &b
	}
	defer s.bufPool.Put(bp)
	buf := *bp
	if len(buf) > 32<<10 {
		buf = buf[:32<<10]
	}
	for _, pos := range positions {
		if err := ctx.Err(); err != nil {
			return false, err
		}
		if _, err := src.Seek(pos, io.SeekStart); err != nil {
			return false, fmt.Errorf("%w: seek sample: %w", ErrInvalid, err)
		}
		cw := &countingWriter{w: io.Discard}
		enc.Reset(cw)
		n, err := io.CopyBuffer(enc, io.LimitReader(src, sample), buf)
		closeErr := enc.Close()
		if err != nil {
			return false, fmt.Errorf("compress sample: %w", err)
		}
		if closeErr != nil {
			return false, fmt.Errorf("compress sample close: %w", closeErr)
		}
		if n == 0 {
			continue
		}
		compressed += cw.n
		total += n
	}
	if total == 0 {
		return true, nil
	}
	return float64(compressed)/float64(total) < compressSampleRatio, nil
}

func truncateAndSeek(f *os.File, off int64) error {
	if err := f.Truncate(off); err != nil {
		return fmt.Errorf("truncate blob: %w", err)
	}
	if _, err := f.Seek(off, io.SeekStart); err != nil {
		return fmt.Errorf("seek blob: %w", err)
	}
	return nil
}

func (s *FS) compressInto(ctx context.Context, dst io.Writer, src io.Reader, h hash.Hash) (compressed, plain int64, err error) {
	enc, _ := s.encPool.Get().(*zstd.Encoder)
	if enc == nil {
		return 0, 0, errors.New("zstd encoder pool exhausted")
	}
	defer s.encPool.Put(enc)
	cw := &countingWriter{w: dst}
	enc.Reset(cw)
	hw := io.Discard
	if h != nil {
		hw = h
	}
	pc := &countingWriter{w: hw}
	tee := io.TeeReader(src, pc)
	if _, err := copyCtxPool(ctx, enc, tee, &s.bufPool); err != nil {
		return 0, pc.n, err
	}
	if err := enc.Close(); err != nil {
		return 0, pc.n, fmt.Errorf("zstd close: %w", err)
	}
	return cw.n, pc.n, nil
}

func (s *FS) copyRaw(ctx context.Context, dst io.Writer, src io.Reader) (int64, error) {
	return copyCtxPool(ctx, dst, src, &s.bufPool)
}

// Open implements Store.
func (s *FS) Open(ctx context.Context, hash [32]byte) (io.ReadCloser, Descriptor, error) {
	f, err := os.Open(s.pathFor(hash))
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil, Descriptor{}, fmt.Errorf("%w: %s", ErrNotFound, HashHex(hash))
		}
		return nil, Descriptor{}, fmt.Errorf("open blob: %w", err)
	}
	desc, err := readHeader(f, hash)
	if err != nil {
		_ = f.Close()
		return nil, Descriptor{}, err
	}
	if err := checkContext(ctx); err != nil {
		_ = f.Close()
		return nil, Descriptor{}, err
	}
	switch desc.Codec {
	case CodecRaw:
		return &fileReader{f: f}, desc, nil
	case CodecZstd:
		dec, _ := s.decPool.Get().(*zstd.Decoder)
		if dec == nil {
			_ = f.Close()
			return nil, Descriptor{}, errors.New("zstd decoder pool exhausted")
		}
		if err := dec.Reset(f); err != nil {
			s.decPool.Put(dec)
			_ = f.Close()
			return nil, Descriptor{}, fmt.Errorf("%w: reset zstd decoder: %w", ErrCorrupt, err)
		}
		return &zstdReader{dec: dec, f: f, pool: &s.decPool, remaining: desc.Size}, desc, nil
	default:
		_ = f.Close()
		return nil, Descriptor{}, fmt.Errorf("%w: unsupported codec %d", ErrCorrupt, desc.Codec)
	}
}

// Stat implements Store.
func (s *FS) Stat(ctx context.Context, hash [32]byte) (Descriptor, error) {
	if err := checkContext(ctx); err != nil {
		return Descriptor{}, err
	}
	f, err := os.Open(s.pathFor(hash))
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return Descriptor{}, fmt.Errorf("%w: %s", ErrNotFound, HashHex(hash))
		}
		return Descriptor{}, fmt.Errorf("open blob: %w", err)
	}
	defer func() { _ = f.Close() }()
	fi, err := f.Stat()
	if err != nil {
		return Descriptor{}, fmt.Errorf("stat blob: %w", err)
	}
	desc, err := readHeader(f, hash)
	if err != nil {
		return Descriptor{}, err
	}
	if fi.Size() != desc.StoredSize {
		return Descriptor{}, fmt.Errorf("%w: stored size mismatch for %s: header=%d file=%d", ErrCorrupt, HashHex(hash), desc.StoredSize, fi.Size())
	}
	return desc, nil
}

// Delete implements Store.
func (s *FS) Delete(ctx context.Context, hash [32]byte) error {
	if err := checkContext(ctx); err != nil {
		return err
	}
	err := os.Remove(s.pathFor(hash))
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("delete blob: %w", err)
	}
	return nil
}

// Walk implements Store.
func (s *FS) Walk(ctx context.Context, fn func(Descriptor) error) error {
	return s.Scan(ctx, func(_ [32]byte, desc Descriptor, err error) error {
		if err != nil {
			// Corrupt files are reported by Scan/verify, not by Walk.
			return nil
		}
		return fn(desc)
	})
}

// Scan implements Store.
func (s *FS) Scan(ctx context.Context, fn func(hash [32]byte, desc Descriptor, err error) error) error {
	return filepath.WalkDir(s.dir, func(path string, d os.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if err := checkContext(ctx); err != nil {
			return err
		}
		if d.IsDir() {
			if d.Name() == tmpDirName {
				return filepath.SkipDir
			}
			return nil
		}
		name := d.Name()
		if len(name) != 64 {
			return nil
		}
		hash, err := ParseHash(name)
		if err != nil {
			return nil
		}
		desc, statErr := s.Stat(ctx, hash)
		if statErr != nil {
			if ctxErr := checkContext(ctx); ctxErr != nil {
				return ctxErr
			}
			return fn(hash, Descriptor{}, statErr)
		}
		return fn(hash, desc, nil)
	})
}

// CleanTmp removes staging files older than maxAge (for example after a crash).
func (s *FS) CleanTmp(maxAge time.Duration) (int, error) {
	entries, err := os.ReadDir(s.tmpDir)
	if err != nil {
		return 0, fmt.Errorf("read temp dir: %w", err)
	}
	cutoff := time.Now().Add(-maxAge)
	removed := 0
	for _, e := range entries {
		if e.IsDir() {
			continue
		}
		info, err := e.Info()
		if err != nil || info.ModTime().After(cutoff) {
			continue
		}
		if err := os.Remove(filepath.Join(s.tmpDir, e.Name())); err == nil {
			removed++
		}
	}
	return removed, nil
}

func writeHeader(f *os.File, desc Descriptor) error {
	var hdr [headerSize]byte
	copy(hdr[0:4], headerMagic)
	hdr[4] = byte(desc.Codec)
	binary.BigEndian.PutUint64(hdr[8:16], uint64(desc.Size)) //nolint:gosec // size is validated to be non-negative
	copy(hdr[16:48], desc.Hash[:])
	if _, err := f.WriteAt(hdr[:], 0); err != nil {
		return fmt.Errorf("write blob header: %w", err)
	}
	return nil
}

func readHeader(f *os.File, expected [32]byte) (Descriptor, error) {
	var hdr [headerSize]byte
	if _, err := io.ReadFull(f, hdr[:]); err != nil {
		return Descriptor{}, fmt.Errorf("%w: read header: %w", ErrCorrupt, err)
	}
	if string(hdr[0:4]) != headerMagic {
		return Descriptor{}, fmt.Errorf("%w: bad magic", ErrCorrupt)
	}
	codec := Codec(hdr[4])
	if !codec.Valid() || codec > maxCodecID {
		return Descriptor{}, fmt.Errorf("%w: unknown codec %d", ErrCorrupt, codec)
	}
	size := binary.BigEndian.Uint64(hdr[8:16])
	if size > maxBlobBytes {
		return Descriptor{}, fmt.Errorf("%w: implausible size %d", ErrCorrupt, size)
	}
	var hash [32]byte
	copy(hash[:], hdr[16:48])
	if hash != expected {
		return Descriptor{}, fmt.Errorf("%w: header hash %s does not match path %s", ErrCorrupt, HashHex(hash), HashHex(expected))
	}
	fi, err := f.Stat()
	if err != nil {
		return Descriptor{}, fmt.Errorf("%w: stat: %w", ErrCorrupt, err)
	}
	if codec == CodecRaw && fi.Size() != int64(headerSize)+int64(size) {
		return Descriptor{}, fmt.Errorf("%w: raw payload size %d does not match declared %d", ErrCorrupt, fi.Size(), size)
	}
	return Descriptor{
		Hash:       hash,
		Size:       int64(size),
		StoredSize: fi.Size(),
		Codec:      codec,
		ModTime:    fi.ModTime(),
	}, nil
}

type fileReader struct{ f *os.File }

func (r *fileReader) Read(p []byte) (int, error) { return r.f.Read(p) }
func (r *fileReader) Close() error               { return r.f.Close() }

type zstdReader struct {
	dec       *zstd.Decoder
	f         *os.File
	pool      *sync.Pool
	remaining int64
	closed    bool
}

func (r *zstdReader) Read(p []byte) (int, error) {
	if r.remaining <= 0 {
		return 0, io.EOF
	}
	if int64(len(p)) > r.remaining {
		p = p[:r.remaining]
	}
	n, err := r.dec.Read(p)
	r.remaining -= int64(n)
	if errors.Is(err, io.EOF) && r.remaining > 0 {
		return n, fmt.Errorf("%w: truncated payload: %d bytes missing", ErrCorrupt, r.remaining)
	}
	return n, err
}

func (r *zstdReader) Close() error {
	if r.closed {
		return nil
	}
	r.closed = true
	if r.dec != nil {
		_ = r.dec.Reset(nil)
		if r.pool != nil {
			r.pool.Put(r.dec)
		} else {
			r.dec.Close()
		}
		r.dec = nil
	}
	return r.f.Close()
}

type countingWriter struct {
	w io.Writer
	n int64
}

func (c *countingWriter) Write(p []byte) (int, error) {
	n, err := c.w.Write(p)
	c.n += int64(n)
	return n, err
}

func checkContext(ctx context.Context) error {
	if ctx == nil {
		return nil
	}
	return ctx.Err()
}

func copyCtx(ctx context.Context, dst io.Writer, src io.Reader) (int64, error) {
	var buf [32 * 1024]byte
	return copyCtxBuf(ctx, dst, src, buf[:])
}

func copyCtxPool(ctx context.Context, dst io.Writer, src io.Reader, pool *sync.Pool) (int64, error) {
	bp, _ := pool.Get().(*[]byte)
	if bp == nil {
		b := make([]byte, copyChunk)
		bp = &b
	}
	defer pool.Put(bp)
	return copyCtxBuf(ctx, dst, src, *bp)
}

func copyCtxBuf(ctx context.Context, dst io.Writer, src io.Reader, buf []byte) (int64, error) {
	var total int64
	for {
		if err := checkContext(ctx); err != nil {
			return total, err
		}
		n, rerr := src.Read(buf)
		if n > 0 {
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

func syncDir(dir string) error {
	d, err := os.Open(dir)
	if err != nil {
		return fmt.Errorf("open directory for fsync: %w", err)
	}
	defer func() { _ = d.Close() }()
	if err := d.Sync(); err != nil {
		return fmt.Errorf("fsync directory: %w", err)
	}
	return nil
}
