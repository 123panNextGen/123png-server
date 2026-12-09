package blob

import (
	"bytes"
	"context"
	"encoding/binary"
	"fmt"
	"io"
	"testing"
)

func benchPayload(size int, compressible bool) []byte {
	if compressible {
		pattern := []byte("the quick brown fox jumps over the lazy dog\n")
		out := make([]byte, size)
		for i := range out {
			out[i] = pattern[i%len(pattern)]
		}
		return out
	}
	out := make([]byte, size)
	var x uint64 = 0x9e3779b97f4a7c15
	for i := 0; i < size; i += 8 {
		x ^= x << 13
		x ^= x >> 7
		x ^= x << 17
		binary.LittleEndian.PutUint64(out[i:], x)
	}
	return out
}

func benchJSONPayload(size int) []byte {
	var buf bytes.Buffer
	buf.Grow(size + 256)
	var x uint64 = 0x2545f4914f6cdd1d
	next := func() uint64 {
		x ^= x << 13
		x ^= x >> 7
		x ^= x << 17
		return x
	}
	for buf.Len() < size {
		_, _ = fmt.Fprintf(&buf, `{"ts":"2026-12-09T12:%02d:%02dZ","level":"info","service":"api","msg":"request completed","method":"GET","path":"/api/v1/files/%016x","status":%d,"bytes":%d,"duration_ms":%d,"request_id":"%016x"}\n`,
			int(next()%60), int(next()%60), next(), 200+int(next()%4)*100, next()%1_000_000, next()%5000, next())
	}
	return buf.Bytes()[:size]
}

func benchmarkPut(b *testing.B, size int, compressible bool, compression string) {
	b.Helper()
	store, err := NewFS(Options{Dir: b.TempDir(), Compression: compression, ZstdLevel: 3, MinCompressSize: 128})
	if err != nil {
		b.Fatal(err)
	}
	data := benchPayload(size, compressible)
	ctx := context.Background()
	b.SetBytes(int64(size))
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		// Make the content unique so Put takes the write path, not dedup.
		binary.LittleEndian.PutUint64(data[:8], uint64(i))
		h := contentHash(data)
		if _, _, err := store.Put(ctx, h, bytes.NewReader(data), int64(size)); err != nil {
			b.Fatal(err)
		}
	}
}

func BenchmarkPutCompressible4MiB(b *testing.B) {
	benchmarkPut(b, 4<<20, true, "zstd")
}

func BenchmarkPutIncompressible4MiB(b *testing.B) {
	benchmarkPut(b, 4<<20, false, "zstd")
}

func BenchmarkPutRaw4MiB(b *testing.B) {
	benchmarkPut(b, 4<<20, false, "none")
}

func BenchmarkPutCompressible32MiB(b *testing.B) {
	benchmarkPut(b, 32<<20, true, "zstd")
}

func BenchmarkOpenRead4MiB(b *testing.B) {
	store, err := NewFS(Options{Dir: b.TempDir(), Compression: "zstd", ZstdLevel: 3, MinCompressSize: 128})
	if err != nil {
		b.Fatal(err)
	}
	data := benchPayload(4<<20, true)
	h := contentHash(data)
	ctx := context.Background()
	if _, _, err := store.Put(ctx, h, bytes.NewReader(data), int64(len(data))); err != nil {
		b.Fatal(err)
	}
	b.SetBytes(int64(len(data)))
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		rc, _, err := store.Open(ctx, h)
		if err != nil {
			b.Fatal(err)
		}
		if _, err := io.Copy(io.Discard, rc); err != nil {
			b.Fatal(err)
		}
		_ = rc.Close()
	}
}

func BenchmarkCompressionLevels(b *testing.B) {
	for _, level := range []int{1, 3, 6, 9} {
		b.Run("level"+string(rune('0'+level)), func(b *testing.B) {
			store, err := NewFS(Options{Dir: b.TempDir(), Compression: "zstd", ZstdLevel: level, MinCompressSize: 128})
			if err != nil {
				b.Fatal(err)
			}
			data := benchJSONPayload(4 << 20)
			ctx := context.Background()
			b.SetBytes(int64(len(data)))
			b.ReportAllocs()
			b.ResetTimer()
			var desc Descriptor
			for i := 0; i < b.N; i++ {
				binary.LittleEndian.PutUint64(data[:8], uint64(i))
				h := contentHash(data)
				desc, _, err = store.Put(ctx, h, bytes.NewReader(data), int64(len(data)))
				if err != nil {
					b.Fatal(err)
				}
			}
			b.StopTimer()
			b.ReportMetric(float64(desc.StoredSize)/float64(len(data)), "ratio")
		})
	}
}

func benchTextPayload(size int) []byte {
	words := []string{"storage", "network", "request", "response", "database", "cache", "upload", "download", "compression", "checksum", "session", "account", "security", "performance", "latency", "throughput", "replication", "backup", "recovery", "operation"}
	var buf bytes.Buffer
	buf.Grow(size + 64)
	var x uint64 = 0x123456789abcdef
	for buf.Len() < size {
		x ^= x << 13
		x ^= x >> 7
		x ^= x << 17
		_, _ = fmt.Fprintf(&buf, "%s ", words[x%uint64(len(words))])
		if x%13 == 0 {
			_, _ = fmt.Fprintf(&buf, "\n%d ", x%10000)
		}
	}
	return buf.Bytes()[:size]
}

func BenchmarkCompressionLevelsText(b *testing.B) {
	for _, level := range []int{1, 3, 6, 9} {
		b.Run("level"+string(rune('0'+level)), func(b *testing.B) {
			store, err := NewFS(Options{Dir: b.TempDir(), Compression: "zstd", ZstdLevel: level, MinCompressSize: 128})
			if err != nil {
				b.Fatal(err)
			}
			data := benchTextPayload(4 << 20)
			ctx := context.Background()
			b.SetBytes(int64(len(data)))
			b.ReportAllocs()
			b.ResetTimer()
			var desc Descriptor
			for i := 0; i < b.N; i++ {
				binary.LittleEndian.PutUint64(data[:8], uint64(i))
				h := contentHash(data)
				desc, _, err = store.Put(ctx, h, bytes.NewReader(data), int64(len(data)))
				if err != nil {
					b.Fatal(err)
				}
			}
			b.StopTimer()
			b.ReportMetric(float64(desc.StoredSize)/float64(len(data)), "ratio")
		})
	}
}
