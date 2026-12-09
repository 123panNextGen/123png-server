package service

import (
	"bytes"
	"context"
	"encoding/binary"
	"testing"
)

func BenchmarkServiceUpload4MiB(b *testing.B) {
	e := newTestEnvWith(b, Options{MaxUploadBytes: 16 << 20, PartSize: 1 << 20})
	p := e.principal()
	data := make([]byte, 4<<20)
	for i := 0; i < len(data); i += 8 {
		binary.LittleEndian.PutUint64(data[i:], uint64(i/8)*0x9e3779b97f4a7c15)
	}
	b.SetBytes(int64(len(data)))
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		binary.LittleEndian.PutUint64(data[:8], uint64(i))
		_, err := e.svc.Upload(context.Background(), UploadRequest{
			Principal: p, Name: "bench.bin", ContentType: "application/octet-stream",
			Size: int64(len(data)), Body: bytes.NewReader(data),
		})
		if err != nil {
			b.Fatal(err)
		}
	}
}
