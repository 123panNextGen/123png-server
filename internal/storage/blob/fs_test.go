package blob

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"errors"
	"io"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func newTestStore(t *testing.T, opts Options) *FS {
	t.Helper()
	if opts.Dir == "" {
		opts.Dir = t.TempDir()
	}
	if opts.Compression == "" {
		opts.Compression = "zstd"
	}
	if opts.ZstdLevel == 0 {
		opts.ZstdLevel = 3
	}
	if opts.MinCompressSize == 0 {
		opts.MinCompressSize = 128
	}
	s, err := NewFS(opts)
	if err != nil {
		t.Fatalf("NewFS: %v", err)
	}
	return s
}

func contentHash(b []byte) [32]byte { return sha256.Sum256(b) }

func putBytes(t *testing.T, s *FS, content []byte) (Descriptor, bool) {
	t.Helper()
	desc, created, err := s.Put(context.Background(), contentHash(content), bytes.NewReader(content), int64(len(content)))
	if err != nil {
		t.Fatalf("Put: %v", err)
	}
	return desc, created
}

func readAll(t *testing.T, s *FS, hash [32]byte) ([]byte, Descriptor) {
	t.Helper()
	rc, desc, err := s.Open(context.Background(), hash)
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	defer rc.Close()
	got, err := io.ReadAll(rc)
	if err != nil {
		t.Fatalf("ReadAll: %v", err)
	}
	return got, desc
}

func TestPutOpenRoundTrip(t *testing.T) {
	t.Parallel()
	s := newTestStore(t, Options{})

	compressible := bytes.Repeat([]byte("123png"), 100_000)
	incompressible := make([]byte, 70_000)
	if _, err := rand.Read(incompressible); err != nil {
		t.Fatal(err)
	}
	cases := []struct {
		name       string
		data       []byte
		wantCodec  Codec
		compressed bool
	}{
		{name: "empty", data: nil, wantCodec: CodecRaw},
		{name: "small", data: []byte("hello world"), wantCodec: CodecRaw},
		{name: "compressible", data: compressible, wantCodec: CodecZstd, compressed: true},
		{name: "incompressible", data: incompressible, wantCodec: CodecRaw},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			desc, created := putBytes(t, s, tc.data)
			if !created {
				t.Fatal("expected blob to be created")
			}
			if desc.Codec != tc.wantCodec {
				t.Fatalf("codec = %v, want %v", desc.Codec, tc.wantCodec)
			}
			if tc.compressed && desc.StoredSize >= desc.Size {
				t.Fatalf("expected compression, stored=%d size=%d", desc.StoredSize, desc.Size)
			}
			got, gotDesc := readAll(t, s, desc.Hash)
			if !bytes.Equal(got, tc.data) {
				t.Fatalf("round trip mismatch: got %d bytes want %d", len(got), len(tc.data))
			}
			if gotDesc.Size != int64(len(tc.data)) {
				t.Fatalf("size = %d, want %d", gotDesc.Size, len(tc.data))
			}
			if err := Verify(context.Background(), s, desc.Hash); err != nil {
				t.Fatalf("Verify: %v", err)
			}
		})
	}
}

func TestPutIsDeduplicatedAndSharded(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	s := newTestStore(t, Options{Dir: dir})
	data := []byte("the same bytes")
	desc, created := putBytes(t, s, data)
	if !created {
		t.Fatal("first put should create")
	}
	again, created := putBytes(t, s, data)
	if created {
		t.Fatal("second put must not create")
	}
	if again != desc {
		t.Fatalf("descriptor mismatch: %+v != %+v", again, desc)
	}
	hexHash := HashHex(desc.Hash)
	path := filepath.Join(dir, hexHash[:2], hexHash[2:4], hexHash)
	if _, err := os.Stat(path); err != nil {
		t.Fatalf("expected sharded path %s: %v", path, err)
	}
}

func TestPutDetectsDigestAndSizeMismatch(t *testing.T) {
	t.Parallel()
	s := newTestStore(t, Options{})
	data := []byte("payload")
	wrong := sha256.Sum256([]byte("other"))

	if _, _, err := s.Put(context.Background(), wrong, bytes.NewReader(data), int64(len(data))); !errors.Is(err, ErrCorrupt) {
		t.Fatalf("expected ErrCorrupt for wrong hash, got %v", err)
	}
	if _, _, err := s.Put(context.Background(), contentHash(data), bytes.NewReader(data), 3); !errors.Is(err, ErrCorrupt) {
		t.Fatalf("expected ErrCorrupt for wrong size, got %v", err)
	}
}

func TestOpenCorruptBlob(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	s := newTestStore(t, Options{Dir: dir, MinCompressSize: 1 << 20})
	data := []byte("integrity matters")
	desc, _ := putBytes(t, s, data)
	hexHash := HashHex(desc.Hash)
	path := filepath.Join(dir, hexHash[:2], hexHash[2:4], hexHash)

	// Flip a payload byte; Open still succeeds but Verify must fail.
	f, err := os.OpenFile(path, os.O_RDWR, 0)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := f.WriteAt([]byte("X"), headerSize); err != nil {
		t.Fatal(err)
	}
	_ = f.Close()
	if err := Verify(context.Background(), s, desc.Hash); err == nil {
		t.Fatal("expected verify failure after payload tampering")
	}

	// Corrupt the header magic.
	if err := os.WriteFile(path, []byte("XXXX"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, _, err := s.Open(context.Background(), desc.Hash); !errors.Is(err, ErrCorrupt) {
		t.Fatalf("expected ErrCorrupt, got %v", err)
	}
}

func TestStatDeleteAndWalk(t *testing.T) {
	t.Parallel()
	s := newTestStore(t, Options{})
	var hashes [][32]byte
	for i := 0; i < 3; i++ {
		desc, _ := putBytes(t, s, []byte{byte(i), 'a', 'b'})
		hashes = append(hashes, desc.Hash)
	}
	desc, err := s.Stat(context.Background(), hashes[0])
	if err != nil {
		t.Fatalf("Stat: %v", err)
	}
	if desc.Size != 3 {
		t.Fatalf("stat size = %d", desc.Size)
	}

	seen := 0
	if err := s.Walk(context.Background(), func(d Descriptor) error {
		if d.ModTime.IsZero() {
			t.Error("ModTime should be set")
		}
		seen++
		return nil
	}); err != nil {
		t.Fatalf("Walk: %v", err)
	}
	if seen != len(hashes) {
		t.Fatalf("walk saw %d blobs, want %d", seen, len(hashes))
	}

	if err := s.Delete(context.Background(), hashes[0]); err != nil {
		t.Fatalf("Delete: %v", err)
	}
	if err := s.Delete(context.Background(), hashes[0]); err != nil {
		t.Fatalf("second Delete must be a no-op: %v", err)
	}
	if _, err := s.Stat(context.Background(), hashes[0]); !IsNotFound(err) {
		t.Fatalf("expected not found, got %v", err)
	}
}

func TestScanReportsCorruptFiles(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	s := newTestStore(t, Options{Dir: dir, MinCompressSize: 1 << 20})
	desc, _ := putBytes(t, s, []byte("good blob"))

	// Create a file with a valid-looking name but a corrupt header.
	bad := contentHash([]byte("bad blob"))
	hexHash := HashHex(bad)
	badPath := filepath.Join(dir, hexHash[:2], hexHash[2:4], hexHash)
	if err := os.MkdirAll(filepath.Dir(badPath), 0o750); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(badPath, []byte("garbage"), 0o600); err != nil {
		t.Fatal(err)
	}

	seen := 0
	corrupt := 0
	if err := s.Scan(context.Background(), func(hash [32]byte, d Descriptor, err error) error {
		seen++
		switch {
		case err != nil:
			corrupt++
			if !errors.Is(err, ErrCorrupt) {
				t.Errorf("expected ErrCorrupt, got %v", err)
			}
		case d.Hash != desc.Hash && d.Hash != bad:
			t.Errorf("unexpected descriptor: %+v", d)
		}
		return nil
	}); err != nil {
		t.Fatalf("Scan: %v", err)
	}
	if seen != 2 || corrupt != 1 {
		t.Fatalf("seen=%d corrupt=%d", seen, corrupt)
	}

	// Walk must skip the corrupt file instead of failing.
	walked := 0
	if err := s.Walk(context.Background(), func(Descriptor) error { walked++; return nil }); err != nil {
		t.Fatalf("Walk: %v", err)
	}
	if walked != 1 {
		t.Fatalf("walked = %d, want 1", walked)
	}
}

func TestCleanTmp(t *testing.T) {
	t.Parallel()
	s := newTestStore(t, Options{})
	spool, err := s.NewSpool(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	name := spool.Name()
	_ = spool.Close()
	old := time.Now().Add(-2 * time.Hour)
	if err := os.Chtimes(name, old, old); err != nil {
		t.Fatal(err)
	}
	fresh, err := s.NewSpool(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	freshName := fresh.Name()
	_ = fresh.Close()

	removed, err := s.CleanTmp(time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	if removed != 1 {
		t.Fatalf("removed = %d, want 1", removed)
	}
	if _, err := os.Stat(freshName); err != nil {
		t.Fatalf("fresh temp file should survive: %v", err)
	}
}

func TestPutContextCancelled(t *testing.T) {
	t.Parallel()
	s := newTestStore(t, Options{})
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	data := []byte("data")
	if _, _, err := s.Put(ctx, contentHash(data), bytes.NewReader(data), int64(len(data))); err == nil {
		t.Fatal("expected error for cancelled context")
	}
}

func TestParseHash(t *testing.T) {
	t.Parallel()
	data := []byte("x")
	h := contentHash(data)
	got, err := ParseHash(HashHex(h))
	if err != nil {
		t.Fatalf("ParseHash: %v", err)
	}
	if got != h {
		t.Fatal("hash round trip mismatch")
	}
	if _, err := ParseHash("zz"); !errors.Is(err, ErrInvalid) {
		t.Fatalf("expected ErrInvalid, got %v", err)
	}
}

func BenchmarkPutOpen(b *testing.B) {
	s, err := NewFS(Options{Dir: b.TempDir(), Compression: "zstd", ZstdLevel: 3, MinCompressSize: 128})
	if err != nil {
		b.Fatal(err)
	}
	data := bytes.Repeat([]byte("benchmark-data-"), 10_000)
	h := contentHash(data)
	b.SetBytes(int64(len(data)))
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if _, _, err := s.Put(context.Background(), h, bytes.NewReader(data), int64(len(data))); err != nil {
			b.Fatal(err)
		}
		rc, _, err := s.Open(context.Background(), h)
		if err != nil {
			b.Fatal(err)
		}
		if _, err := io.Copy(io.Discard, rc); err != nil {
			b.Fatal(err)
		}
		_ = rc.Close()
	}
}

func TestCompressionSkipsIncompressible(t *testing.T) {
	t.Parallel()
	s, err := NewFS(Options{Dir: t.TempDir(), Compression: "zstd", ZstdLevel: 3, MinCompressSize: 128})
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	random := make([]byte, 1<<20)
	var x uint64 = 0x9e3779b97f4a7c15
	for i := range random {
		x ^= x << 13
		x ^= x >> 7
		x ^= x << 17
		random[i] = byte(x)
	}
	h := contentHash(random)
	desc, created, err := s.Put(ctx, h, bytes.NewReader(random), int64(len(random)))
	if err != nil || !created || desc.Codec != CodecRaw {
		t.Fatalf("incompressible = %+v, %v, %v", desc, created, err)
	}

	text := bytes.Repeat([]byte("compressible text "), 1<<16)
	th := contentHash(text)
	desc, _, err = s.Put(ctx, th, bytes.NewReader(text), int64(len(text)))
	if err != nil || desc.Codec != CodecZstd || desc.StoredSize >= desc.Size {
		t.Fatalf("compressible = %+v, %v", desc, err)
	}
}

func TestPutTrusted(t *testing.T) {
	t.Parallel()
	s, err := NewFS(Options{Dir: t.TempDir(), Compression: "none", ZstdLevel: 3})
	if err != nil {
		t.Fatal(err)
	}
	data := bytes.Repeat([]byte("trusted"), 1000)
	h := contentHash(data)
	ctx := context.Background()
	desc, created, err := s.PutTrusted(ctx, h, bytes.NewReader(data), int64(len(data)))
	if err != nil || !created || desc.Size != int64(len(data)) {
		t.Fatalf("PutTrusted = %+v, %v, %v", desc, created, err)
	}
	rc, _, err := s.Open(ctx, h)
	if err != nil {
		t.Fatal(err)
	}
	got, _ := io.ReadAll(rc)
	_ = rc.Close()
	if !bytes.Equal(got, data) {
		t.Fatal("trusted content mismatch")
	}
	// Size is still validated even when hashing is skipped.
	if _, _, err := s.PutTrusted(ctx, contentHash([]byte("other")), bytes.NewReader(data), int64(len(data))+1); err == nil {
		t.Fatal("expected size mismatch")
	}
}
