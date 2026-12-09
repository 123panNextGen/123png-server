package p2p

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/ecdh"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"testing"
	"time"

	"github.com/google/uuid"
	"golang.org/x/crypto/hkdf"
)

func TestTicketRoundTripAndKeyWrapping(t *testing.T) {
	seed := make([]byte, 32)
	if _, err := rand.Read(seed); err != nil {
		t.Fatal(err)
	}
	signer, err := NewSigner(seed)
	if err != nil {
		t.Fatal(err)
	}
	peerKey, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	var peerPub [32]byte
	copy(peerPub[:], peerKey.PublicKey().Bytes())
	var fileHash [32]byte
	copy(fileHash[:], sha256.New().Sum(nil))
	peerID := uuid.New()
	now := time.Unix(1_700_000_000, 0)
	ticket, key, exp, err := signer.IssueTicket(peerID, peerPub, fileHash, 4<<20, 8, now, time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	if len(key) != 32 || !exp.Equal(now.Add(time.Minute)) {
		t.Fatalf("unexpected key/expiry: %d %v", len(key), exp)
	}
	info, err := signer.VerifyTicket(ticket, now)
	if err != nil {
		t.Fatal(err)
	}
	if info.PeerID != peerID || info.FileHash != fileHash || info.ChunkSize != 4<<20 || info.ChunkCount != 8 {
		t.Fatalf("ticket info mismatch: %+v", info)
	}
	if _, err := signer.VerifyTicket(ticket, exp); err == nil {
		t.Fatal("expired ticket accepted")
	}

	// Simulate a Python/Go peer: parse the fixed layout, derive the wrapping
	// key and decrypt the content key.
	raw, err := base64.RawURLEncoding.DecodeString(ticket)
	if err != nil || len(raw) != ticketLen {
		t.Fatalf("decode ticket: %v len=%d", err, len(raw))
	}
	eph, err := ecdh.X25519().NewPublicKey(raw[65:97])
	if err != nil {
		t.Fatal(err)
	}
	shared, err := peerKey.ECDH(eph)
	if err != nil {
		t.Fatal(err)
	}
	wrap := make([]byte, 32)
	if _, err := hkdf.New(sha256.New, shared, nil, []byte(ticketKDFInfo)).Read(wrap); err != nil {
		t.Fatal(err)
	}
	block, err := aes.NewCipher(wrap)
	if err != nil {
		t.Fatal(err)
	}
	aead, err := cipher.NewGCM(block)
	if err != nil {
		t.Fatal(err)
	}
	got, err := aead.Open(nil, raw[97:109], raw[109:157], nil)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got, key) {
		t.Fatal("unwrapped key mismatch")
	}
}

func TestTicketRejectsTamper(t *testing.T) {
	seed := bytes.Repeat([]byte{7}, 32)
	signer, _ := NewSigner(seed)
	peerKey, _ := ecdh.X25519().GenerateKey(rand.Reader)
	var pub [32]byte
	copy(pub[:], peerKey.PublicKey().Bytes())
	now := time.Now()
	ticket, _, _, err := signer.IssueTicket(uuid.New(), pub, [32]byte{}, 1<<20, 1, now, time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	raw, _ := base64.RawURLEncoding.DecodeString(ticket)
	raw[20] ^= 1
	if _, err := signer.VerifyTicket(base64.RawURLEncoding.EncodeToString(raw), now); err == nil {
		t.Fatal("tampered ticket accepted")
	}
}
