package service

import (
	"bytes"
	"context"
	"crypto/sha256"
	"errors"
	"io"
	"os"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/123panNextGen/123png-server/internal/auth"
	"github.com/123panNextGen/123png-server/internal/domain"
)

func multipartEnv(t *testing.T) *testEnv {
	t.Helper()
	return newTestEnvWith(t, Options{MaxUploadBytes: 8 << 20, PartSize: 1 << 20})
}

func putPart(t *testing.T, e *testEnv, p auth.Principal, id string, number int, body []byte) domain.UploadPart {
	t.Helper()
	uploadID, err := parseUUID(id)
	if err != nil {
		t.Fatal(err)
	}
	part, err := e.svc.UploadMultipartPart(context.Background(), UploadPartRequest{
		Principal: p, UploadID: uploadID, PartNumber: number, Body: bytes.NewReader(body),
	})
	if err != nil {
		t.Fatalf("upload part %d: %v", number, err)
	}
	return part
}

func TestMultipartUploadLifecycle(t *testing.T) {
	e := multipartEnv(t)
	p := e.principal()
	content := bytes.Repeat([]byte("0123456789abcdef"), (2<<20+512<<10)/16)
	hash := sha256.Sum256(content)
	session, err := e.svc.CreateMultipart(context.Background(), CreateMultipartRequest{
		Principal: p, Name: "big.bin", ContentType: "application/octet-stream",
		Size: int64(len(content)), Hash: &hash,
	})
	if err != nil {
		t.Fatalf("CreateMultipart: %v", err)
	}
	if session.PartCount() != 3 || session.PartSize != 1<<20 || session.Status != domain.UploadActive {
		t.Fatalf("session = %+v", session)
	}

	// Parts may arrive out of order; uploading part 1 again replaces it.
	part2 := putPart(t, e, p, session.ID.String(), 2, content[1<<20:2<<20])
	_ = putPart(t, e, p, session.ID.String(), 1, content[:1<<20])
	_ = putPart(t, e, p, session.ID.String(), 1, content[:1<<20])
	_ = putPart(t, e, p, session.ID.String(), 3, content[2<<20:])
	if part2.Size != 1<<20 {
		t.Fatalf("part2 size = %d", part2.Size)
	}

	view, err := e.svc.GetMultipart(context.Background(), p, session.ID)
	if err != nil {
		t.Fatalf("GetMultipart: %v", err)
	}
	if len(view.Parts) != 3 || view.UploadedBytes != int64(len(content)) {
		t.Fatalf("view = %+v", view)
	}

	res, err := e.svc.CompleteMultipart(context.Background(), CompleteMultipartRequest{Principal: p, UploadID: session.ID})
	if err != nil {
		t.Fatalf("CompleteMultipart: %v", err)
	}
	if !res.FileCreated || res.File.Size != int64(len(content)) || res.File.Hash != hash {
		t.Fatalf("result = %+v", res)
	}

	// Completion is idempotent.
	again, err := e.svc.CompleteMultipart(context.Background(), CompleteMultipartRequest{Principal: p, UploadID: session.ID})
	if err != nil || again.FileCreated || again.File.ID != res.File.ID {
		t.Fatalf("idempotent complete = %+v, %v", again, err)
	}

	dl, err := e.svc.Download(context.Background(), p, res.File.ID)
	if err != nil {
		t.Fatalf("Download: %v", err)
	}
	got, err := io.ReadAll(dl.Body)
	_ = dl.Body.Close()
	if err != nil || !bytes.Equal(got, content) {
		t.Fatalf("download mismatch: %d bytes, %v", len(got), err)
	}
}

func TestMultipartActiveSessionLimit(t *testing.T) {
	e := newTestEnvWith(t, Options{MaxUploadBytes: 8 << 20, PartSize: 1 << 20, MaxActiveUploads: 1})
	p := e.principal()
	if _, err := e.svc.CreateMultipart(context.Background(), CreateMultipartRequest{Principal: p, Name: "one.bin", Size: 1 << 20}); err != nil {
		t.Fatalf("first create: %v", err)
	}
	if _, err := e.svc.CreateMultipart(context.Background(), CreateMultipartRequest{Principal: p, Name: "two.bin", Size: 1 << 20}); !errors.Is(err, domain.ErrQuota) {
		t.Fatalf("second create = %v", err)
	}
}

func TestMultipartRejectsBadParts(t *testing.T) {
	e := multipartEnv(t)
	p := e.principal()
	session, err := e.svc.CreateMultipart(context.Background(), CreateMultipartRequest{
		Principal: p, Name: "two.bin", Size: 2 << 20,
	})
	if err != nil {
		t.Fatal(err)
	}
	// Non-final parts must be exactly part_size.
	if _, err := e.svc.UploadMultipartPart(context.Background(), UploadPartRequest{
		Principal: p, UploadID: session.ID, PartNumber: 1, Body: bytes.NewReader(make([]byte, 512<<10)),
	}); !errors.Is(err, domain.ErrInvalid) {
		t.Fatalf("short non-final part = %v", err)
	}
	// Part numbers beyond the declared size are rejected.
	if _, err := e.svc.UploadMultipartPart(context.Background(), UploadPartRequest{
		Principal: p, UploadID: session.ID, PartNumber: 3, Body: bytes.NewReader(make([]byte, 1)),
	}); !errors.Is(err, domain.ErrInvalid) {
		t.Fatalf("out of range part = %v", err)
	}
	// Incomplete uploads cannot be completed.
	if _, err := e.svc.CompleteMultipart(context.Background(), CompleteMultipartRequest{Principal: p, UploadID: session.ID}); !errors.Is(err, domain.ErrInvalid) {
		t.Fatalf("incomplete complete = %v", err)
	}
	// A failed completion releases the session for a retry.
	view, err := e.svc.GetMultipart(context.Background(), p, session.ID)
	if err != nil || view.Session.Status != domain.UploadActive {
		t.Fatalf("session after failed complete = %+v, %v", view.Session, err)
	}
}

func TestMultipartHashMismatchCanRetry(t *testing.T) {
	e := multipartEnv(t)
	p := e.principal()
	body := bytes.Repeat([]byte("x"), 1<<20)
	session, err := e.svc.CreateMultipart(context.Background(), CreateMultipartRequest{Principal: p, Name: "hash.bin", Size: int64(len(body))})
	if err != nil {
		t.Fatal(err)
	}
	_ = putPart(t, e, p, session.ID.String(), 1, body)
	wrong := sha256.Sum256([]byte("different"))
	if _, err := e.svc.CompleteMultipart(context.Background(), CompleteMultipartRequest{Principal: p, UploadID: session.ID, Hash: &wrong}); !errors.Is(err, domain.ErrInvalid) {
		t.Fatalf("wrong hash complete = %v", err)
	}
	right := sha256.Sum256(body)
	res, err := e.svc.CompleteMultipart(context.Background(), CompleteMultipartRequest{Principal: p, UploadID: session.ID, Hash: &right})
	if err != nil || !res.FileCreated || res.File.Hash != right {
		t.Fatalf("retry complete = %+v, %v", res, err)
	}
}

func TestMultipartAbortAndAccess(t *testing.T) {
	e := multipartEnv(t)
	owner := e.principal()
	other := e.principal()
	session, err := e.svc.CreateMultipart(context.Background(), CreateMultipartRequest{
		Principal: owner, Name: "abort.bin", Size: 1 << 20,
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := e.svc.GetMultipart(context.Background(), other, session.ID); !errors.Is(err, domain.ErrNotFound) {
		t.Fatalf("foreign get = %v", err)
	}
	_ = putPart(t, e, owner, session.ID.String(), 1, make([]byte, 1<<20))
	if err := e.svc.AbortMultipart(context.Background(), owner, session.ID); err != nil {
		t.Fatalf("abort: %v", err)
	}
	if err := e.svc.AbortMultipart(context.Background(), owner, session.ID); err != nil {
		t.Fatalf("idempotent abort: %v", err)
	}
	if _, err := e.svc.CompleteMultipart(context.Background(), CompleteMultipartRequest{Principal: owner, UploadID: session.ID}); !errors.Is(err, domain.ErrGone) {
		t.Fatalf("complete aborted = %v", err)
	}
}

func TestMultipartExpiryAndGC(t *testing.T) {
	e := multipartEnv(t)
	p := e.principal()
	session, err := e.svc.CreateMultipart(context.Background(), CreateMultipartRequest{
		Principal: p, Name: "expire.bin", Size: 1 << 20,
	})
	if err != nil {
		t.Fatal(err)
	}
	_ = putPart(t, e, p, session.ID.String(), 1, make([]byte, 1<<20))
	e.now = e.now.Add(25 * time.Hour)
	if _, err := e.svc.UploadMultipartPart(context.Background(), UploadPartRequest{
		Principal: p, UploadID: session.ID, PartNumber: 1, Body: bytes.NewReader(make([]byte, 1<<20)),
	}); !errors.Is(err, domain.ErrGone) {
		t.Fatalf("expired part = %v", err)
	}
	if _, err := e.svc.CompleteMultipart(context.Background(), CompleteMultipartRequest{Principal: p, UploadID: session.ID}); !errors.Is(err, domain.ErrGone) {
		t.Fatalf("expired complete = %v", err)
	}
	report, err := e.svc.GC(context.Background(), GCOptions{})
	if err != nil {
		t.Fatalf("GC: %v", err)
	}
	if report.UploadsDeleted != 1 {
		t.Fatalf("uploads deleted = %d", report.UploadsDeleted)
	}
	if _, err := e.repo.GetUploadSession(context.Background(), session.ID); !errors.Is(err, domain.ErrNotFound) {
		t.Fatalf("session after GC = %v", err)
	}
	if _, err := e.svc.parts.OpenPart(context.Background(), session.ID, 1); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("staged part after GC = %v", err)
	}
}

func parseUUID(s string) (uuid.UUID, error) {
	return uuid.Parse(s)
}
