// Package p2p implements server-side peer discovery, content manifests and
// short-lived signed transfer tickets. It never carries file bytes itself: the
// data plane runs directly between clients.
package p2p

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/ecdh"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"time"

	"github.com/google/uuid"
	"golang.org/x/crypto/hkdf"
)

const (
	// TicketVersion is the on-wire ticket format version.
	TicketVersion byte = 1

	ticketPayloadLen = 1 + 16 + 32 + 4 + 4 + 8 + 32 + 12 + 48
	ticketSigLen     = ed25519.SignatureSize
	ticketLen        = ticketPayloadLen + ticketSigLen
	contentKeyLen    = 32
	ticketKDFInfo    = "123png-p2p-ticket-v1"
)

// ErrInvalidTicket indicates a malformed, forged or expired ticket.
var ErrInvalidTicket = errors.New("invalid p2p ticket")

// Signer signs transfer tickets. Peers only need the public key; the private
// key never leaves the server.
type Signer struct {
	priv ed25519.PrivateKey
	pub  ed25519.PublicKey
	id   string
}

// NewSigner builds a signer from a 32-byte Ed25519 seed.
func NewSigner(seed []byte) (*Signer, error) {
	if len(seed) != ed25519.SeedSize {
		return nil, fmt.Errorf("p2p: signing key must be %d bytes", ed25519.SeedSize)
	}
	priv := ed25519.NewKeyFromSeed(seed)
	pub := priv.Public().(ed25519.PublicKey)
	sum := sha256.Sum256(pub)
	return &Signer{priv: priv, pub: pub, id: hex.EncodeToString(sum[:8])}, nil
}

// PublicKey returns the raw Ed25519 public key.
func (s *Signer) PublicKey() []byte { return append([]byte(nil), s.pub...) }

// PublicKeyBase64 returns the base64url public key used by peers.
func (s *Signer) PublicKeyBase64() string {
	return base64.RawURLEncoding.EncodeToString(s.pub)
}

// KeyID is a short fingerprint used to detect server key rotation.
func (s *Signer) KeyID() string { return s.id }

// TicketInfo is the verified, non-secret part of a ticket.
type TicketInfo struct {
	PeerID     uuid.UUID
	FileHash   [32]byte
	ChunkSize  int64
	ChunkCount int
	ExpiresAt  time.Time
}

// IssueTicket creates a ticket for one peer and returns the content key that
// the peer will use to encrypt chunks. The key is wrapped to the peer's X25519
// public key, so only that peer can serve this ticket. The requesting client
// receives the raw key separately over the authenticated server connection.
func (s *Signer) IssueTicket(peerID uuid.UUID, peerPublic [32]byte, fileHash [32]byte,
	chunkSize int64, chunkCount int, now time.Time, ttl time.Duration) (ticket string, key []byte, expires time.Time, err error) {
	if s == nil {
		return "", nil, time.Time{}, errors.New("p2p: signer is not configured")
	}
	if chunkSize <= 0 || chunkCount <= 0 || chunkCount > 1_000_000 {
		return "", nil, time.Time{}, fmt.Errorf("%w: invalid manifest bounds", ErrInvalidTicket)
	}
	if ttl <= 0 {
		return "", nil, time.Time{}, fmt.Errorf("%w: invalid ticket ttl", ErrInvalidTicket)
	}
	peerPub, err := ecdh.X25519().NewPublicKey(peerPublic[:])
	if err != nil {
		return "", nil, time.Time{}, fmt.Errorf("p2p: peer public key: %w", err)
	}
	eph, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		return "", nil, time.Time{}, fmt.Errorf("p2p: generate ephemeral key: %w", err)
	}
	shared, err := eph.ECDH(peerPub)
	if err != nil {
		return "", nil, time.Time{}, fmt.Errorf("p2p: derive wrapping key: %w", err)
	}
	wrapping, err := deriveKey(shared)
	if err != nil {
		return "", nil, time.Time{}, err
	}
	contentKey := make([]byte, contentKeyLen)
	if _, err := rand.Read(contentKey); err != nil {
		return "", nil, time.Time{}, fmt.Errorf("p2p: generate content key: %w", err)
	}
	block, err := aes.NewCipher(wrapping)
	if err != nil {
		return "", nil, time.Time{}, fmt.Errorf("p2p: wrapping cipher: %w", err)
	}
	aead, err := cipher.NewGCM(block)
	if err != nil {
		return "", nil, time.Time{}, fmt.Errorf("p2p: wrapping gcm: %w", err)
	}
	nonce := make([]byte, aead.NonceSize())
	if _, err := rand.Read(nonce); err != nil {
		return "", nil, time.Time{}, fmt.Errorf("p2p: generate nonce: %w", err)
	}
	wrapped := aead.Seal(nil, nonce, contentKey, nil)

	expires = now.UTC().Add(ttl).Truncate(time.Second)
	raw := make([]byte, ticketLen)
	raw[0] = TicketVersion
	copy(raw[1:17], peerID[:])
	copy(raw[17:49], fileHash[:])
	binary.BigEndian.PutUint32(raw[49:53], uint32(chunkSize)) //nolint:gosec // bounds checked above
	binary.BigEndian.PutUint32(raw[53:57], uint32(chunkCount))
	binary.BigEndian.PutUint64(raw[57:65], uint64(expires.Unix())) //nolint:gosec // expires is in the future
	copy(raw[65:97], eph.PublicKey().Bytes())
	copy(raw[97:109], nonce)
	copy(raw[109:157], wrapped)
	sig := ed25519.Sign(s.priv, raw[:ticketPayloadLen])
	copy(raw[ticketPayloadLen:], sig)
	return base64.RawURLEncoding.EncodeToString(raw), contentKey, expires, nil
}

// VerifyTicket validates a ticket signature and expiry. It is used by tests and
// by Go-based peers; Python peers implement the same binary format.
func (s *Signer) VerifyTicket(ticket string, now time.Time) (TicketInfo, error) {
	raw, err := base64.RawURLEncoding.DecodeString(ticket)
	if err != nil || len(raw) != ticketLen {
		return TicketInfo{}, fmt.Errorf("%w: malformed", ErrInvalidTicket)
	}
	if raw[0] != TicketVersion {
		return TicketInfo{}, fmt.Errorf("%w: unsupported version", ErrInvalidTicket)
	}
	if !ed25519.Verify(s.pub, raw[:ticketPayloadLen], raw[ticketPayloadLen:]) {
		return TicketInfo{}, fmt.Errorf("%w: bad signature", ErrInvalidTicket)
	}
	info := TicketInfo{
		FileHash:   [32]byte{},
		ChunkSize:  int64(binary.BigEndian.Uint32(raw[49:53])),
		ChunkCount: int(binary.BigEndian.Uint32(raw[53:57])),
		ExpiresAt:  time.Unix(int64(binary.BigEndian.Uint64(raw[57:65])), 0).UTC(), //nolint:gosec // signed timestamp range
	}
	copy(info.PeerID[:], raw[1:17])
	copy(info.FileHash[:], raw[17:49])
	if info.ChunkSize <= 0 || info.ChunkCount <= 0 {
		return TicketInfo{}, fmt.Errorf("%w: invalid bounds", ErrInvalidTicket)
	}
	if !now.UTC().Before(info.ExpiresAt) {
		return TicketInfo{}, fmt.Errorf("%w: expired", ErrInvalidTicket)
	}
	return info, nil
}

func deriveKey(shared []byte) ([]byte, error) {
	h := hkdf.New(sha256.New, shared, nil, []byte(ticketKDFInfo))
	key := make([]byte, 32)
	if _, err := h.Read(key); err != nil {
		return nil, fmt.Errorf("p2p: derive ticket key: %w", err)
	}
	return key, nil
}
