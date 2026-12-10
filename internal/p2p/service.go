package p2p

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/url"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/google/uuid"
	"golang.org/x/crypto/bcrypt"

	"github.com/123panNextGen/123png-server/internal/auth"
	"github.com/123panNextGen/123png-server/internal/domain"
	"github.com/123panNextGen/123png-server/internal/metrics"
	"github.com/123panNextGen/123png-server/internal/reqmeta"
	"github.com/123panNextGen/123png-server/internal/storage/blob"
)

// Errors returned by the P2P service.
var (
	ErrDisabled = errors.New("p2p is disabled")
	ErrCorrupt  = errors.New("p2p content is corrupt")
)

// Repository is the persistence surface used by the P2P service.
type Repository interface {
	GetFile(ctx context.Context, id uuid.UUID) (domain.File, error)
	FindFileByHash(ctx context.Context, owner uuid.UUID, hash [32]byte) (domain.File, error)
	GetShareByTokenHash(ctx context.Context, hash [32]byte) (domain.Share, domain.File, error)
	ConsumeShareDownload(ctx context.Context, id uuid.UUID, now time.Time) (bool, error)
	CreateP2PPeer(ctx context.Context, peer domain.P2PPeer, blobs []domain.P2PPeerBlob) error
	GetP2PPeer(ctx context.Context, id uuid.UUID) (domain.P2PPeer, error)
	ListP2PPeers(ctx context.Context, owner uuid.UUID, all bool, limit int) ([]domain.P2PPeer, error)
	UpdateP2PPeer(ctx context.Context, peer domain.P2PPeer, blobs []domain.P2PPeerBlob) (domain.P2PPeer, error)
	DeleteP2PPeer(ctx context.Context, id, owner uuid.UUID, all bool) (bool, error)
	DeleteExpiredP2PPeers(ctx context.Context, olderThan time.Time, limit int) (int64, error)
	ListP2PPeersForHash(ctx context.Context, owner uuid.UUID, hash [32]byte, now time.Time, limit int) ([]domain.P2PPeer, error)
	GetP2PManifest(ctx context.Context, hash [32]byte) (domain.P2PManifest, error)
	PutP2PManifest(ctx context.Context, manifest domain.P2PManifest) error
	RecordAudit(ctx context.Context, ev domain.AuditEvent) error
}

// Options configures the P2P service.
type Options struct {
	Repository      Repository
	Blobs           blob.Store
	Enabled         bool
	ShareEnabled    bool
	ChunkSize       int64
	TicketTTL       time.Duration
	PeerTTL         time.Duration
	MaxPeers        int
	MaxChunks       int
	MaxCachedHashes int
	// SigningSeed is a 32-byte Ed25519 seed. Required when Enabled is true.
	SigningSeed []byte
	Logger      *slog.Logger
	Metrics     *metrics.Registry
	Now         func() time.Time
	NewID       func() uuid.UUID
}

// PeerCleanupGrace is how long expired peer rows are kept so a briefly
// offline device can refresh its advertisement.
const PeerCleanupGrace = 24 * time.Hour

// PeerRoute is a peer candidate plus its short-lived ticket and content key.
type PeerRoute struct {
	PeerID   uuid.UUID
	Name     string
	Endpoint string
	Ticket   string
	// Key is the 32-byte AES-GCM key used by the peer for chunk responses.
	Key       []byte
	ExpiresAt time.Time
}

// Manifest is the server-authoritative chunk map and peer routing table.
type Manifest struct {
	FileID       uuid.UUID
	Hash         [32]byte
	Size         int64
	ChunkSize    int64
	ChunkCount   int
	ChunkHashes  [][32]byte
	ManifestETag string
	Peers        []PeerRoute
	ExpiresAt    time.Time
}

// PeerRegistration is returned when a peer registers or refreshes.
type PeerRegistration struct {
	Peer            domain.P2PPeer
	ServerPublicKey string
	ServerKeyID     string
}

// RegisterPeerRequest is the client-supplied peer advertisement.
type RegisterPeerRequest struct {
	Name         string
	Endpoint     string
	PublicKey    string
	CachedHashes []string
}

// Service coordinates peer registration, manifests and tickets.
type Service struct {
	repo     Repository
	blobs    blob.Store
	enabled  bool
	share    bool
	chunk    int64
	ttl      time.Duration
	peerTTL  time.Duration
	maxPeer  int
	maxChunk int
	maxHash  int
	signer   *Signer
	logger   *slog.Logger
	now      func() time.Time
	newID    func() uuid.UUID

	peerOps   *metrics.Counter
	manifests *metrics.Counter
	tickets   *metrics.Counter
}

// New validates options and builds the service. A disabled service is valid
// but all operations return ErrDisabled.
func New(opts Options) (*Service, error) {
	if opts.Repository == nil {
		return nil, errors.New("p2p: repository is required")
	}
	if opts.Blobs == nil {
		return nil, errors.New("p2p: blob store is required")
	}
	if opts.ChunkSize <= 0 {
		opts.ChunkSize = 4 << 20
	}
	if opts.TicketTTL <= 0 {
		opts.TicketTTL = 10 * time.Minute
	}
	if opts.PeerTTL <= 0 {
		opts.PeerTTL = 5 * time.Minute
	}
	if opts.MaxPeers <= 0 {
		opts.MaxPeers = 8
	}
	if opts.MaxChunks <= 0 {
		opts.MaxChunks = 100000
	}
	if opts.MaxCachedHashes <= 0 {
		opts.MaxCachedHashes = 256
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
	var signer *Signer
	if len(opts.SigningSeed) > 0 {
		var err error
		signer, err = NewSigner(opts.SigningSeed)
		if err != nil {
			return nil, err
		}
	}
	if opts.Enabled && signer == nil {
		return nil, errors.New("p2p: signing key is required when enabled")
	}
	s := &Service{
		repo: opts.Repository, blobs: opts.Blobs, enabled: opts.Enabled,
		share: opts.ShareEnabled,
		chunk: opts.ChunkSize, ttl: opts.TicketTTL, peerTTL: opts.PeerTTL,
		maxPeer: opts.MaxPeers, maxChunk: opts.MaxChunks, maxHash: opts.MaxCachedHashes,
		signer: signer, logger: opts.Logger, now: opts.Now, newID: opts.NewID,
	}
	if opts.Metrics != nil {
		s.peerOps = opts.Metrics.Counter("p2p_peer_operations_total", "P2P peer advertisement operations.", map[string]string{"op": "register"})
		s.manifests = opts.Metrics.Counter("p2p_manifests_total", "P2P manifests served.", nil)
		s.tickets = opts.Metrics.Counter("p2p_tickets_total", "P2P transfer tickets issued.", nil)
	}
	return s, nil
}

// Enabled reports whether P2P coordination is active.
func (s *Service) Enabled() bool { return s != nil && s.enabled }

// ServerPublicKey returns the Ed25519 public key peers must trust.
func (s *Service) ServerPublicKey() string {
	if s == nil || s.signer == nil {
		return ""
	}
	return s.signer.PublicKeyBase64()
}

// ServerKeyID returns the key fingerprint.
func (s *Service) ServerKeyID() string {
	if s == nil || s.signer == nil {
		return ""
	}
	return s.signer.KeyID()
}

// RegisterPeer creates a peer advertisement for the authenticated user.
func (s *Service) RegisterPeer(ctx context.Context, p auth.Principal, req RegisterPeerRequest) (PeerRegistration, error) {
	if !s.Enabled() {
		return PeerRegistration{}, ErrDisabled
	}
	name, endpoint, pub, hashes, err := s.normalizePeer(ctx, req, p.UserID)
	if err != nil {
		return PeerRegistration{}, err
	}
	now := s.now().UTC()
	peer := domain.P2PPeer{
		ID: s.newID(), OwnerID: p.UserID, Name: name, Endpoint: endpoint,
		PublicKey: pub, CreatedAt: now, UpdatedAt: now, LastSeenAt: now,
		ExpiresAt: now.Add(s.peerTTL),
	}
	if err := s.repo.CreateP2PPeer(ctx, peer, hashes); err != nil {
		return PeerRegistration{}, err
	}
	s.observe(s.peerOps)
	s.audit(ctx, p, domain.ActionP2PPeerCreate, 0, nil)
	peer.CachedCount = len(hashes)
	return PeerRegistration{Peer: peer, ServerPublicKey: s.ServerPublicKey(), ServerKeyID: s.ServerKeyID()}, nil
}

// UpdatePeer refreshes an existing peer advertisement (heartbeat).
func (s *Service) UpdatePeer(ctx context.Context, p auth.Principal, id uuid.UUID, req RegisterPeerRequest) (PeerRegistration, error) {
	if !s.Enabled() {
		return PeerRegistration{}, ErrDisabled
	}
	existing, err := s.repo.GetP2PPeer(ctx, id)
	if err != nil {
		return PeerRegistration{}, err
	}
	if !p.Has(auth.ScopeAdmin) && existing.OwnerID != p.UserID {
		return PeerRegistration{}, domain.ErrNotFound
	}
	name, endpoint, pub, hashes, err := s.normalizePeer(ctx, req, existing.OwnerID)
	if err != nil {
		return PeerRegistration{}, err
	}
	now := s.now().UTC()
	peer := existing
	peer.Name, peer.Endpoint, peer.PublicKey = name, endpoint, pub
	peer.UpdatedAt, peer.LastSeenAt, peer.ExpiresAt = now, now, now.Add(s.peerTTL)
	peer, err = s.repo.UpdateP2PPeer(ctx, peer, hashes)
	if err != nil {
		return PeerRegistration{}, err
	}
	s.audit(ctx, p, domain.ActionP2PPeerUpdate, 0, nil)
	return PeerRegistration{Peer: peer, ServerPublicKey: s.ServerPublicKey(), ServerKeyID: s.ServerKeyID()}, nil
}

// DeletePeer removes a peer advertisement.
func (s *Service) DeletePeer(ctx context.Context, p auth.Principal, id uuid.UUID) error {
	if !s.Enabled() {
		return ErrDisabled
	}
	ok, err := s.repo.DeleteP2PPeer(ctx, id, p.UserID, p.Has(auth.ScopeAdmin))
	if err != nil {
		return err
	}
	if !ok {
		return domain.ErrNotFound
	}
	s.audit(ctx, p, domain.ActionP2PPeerDelete, 0, nil)
	return nil
}

// CleanupExpiredPeers removes stale peer rows. It is safe to call from a
// periodic GC job; active peers are never removed.
func (s *Service) CleanupExpiredPeers(ctx context.Context, olderThan time.Time, limit int) (int64, error) {
	if !s.Enabled() {
		return 0, nil
	}
	if olderThan.IsZero() {
		olderThan = s.now().UTC().Add(-PeerCleanupGrace)
	}
	return s.repo.DeleteExpiredP2PPeers(ctx, olderThan, limit)
}

// ListPeers lists the caller's peer advertisements.
func (s *Service) ListPeers(ctx context.Context, p auth.Principal, limit int) ([]domain.P2PPeer, error) {
	if !s.Enabled() {
		return nil, ErrDisabled
	}
	if limit <= 0 || limit > 1000 {
		limit = 100
	}
	return s.repo.ListP2PPeers(ctx, p.UserID, p.Has(auth.ScopeAdmin), limit)
}

// ManifestForFile returns a chunk manifest and peer routes for an owned or
// administrator-accessible file.
func (s *Service) ManifestForFile(ctx context.Context, p auth.Principal, fileID uuid.UUID) (Manifest, error) {
	if !s.Enabled() {
		return Manifest{}, ErrDisabled
	}
	file, err := s.repo.GetFile(ctx, fileID)
	if err != nil {
		return Manifest{}, err
	}
	if !p.Has(auth.ScopeAdmin) && file.OwnerID != p.UserID {
		return Manifest{}, domain.ErrNotFound
	}
	if file.DeletedAt != nil && !p.Has(auth.ScopeAdmin) {
		return Manifest{}, domain.ErrNotFound
	}
	view, err := s.manifestForFile(ctx, file)
	if err != nil {
		return Manifest{}, err
	}
	s.audit(ctx, p, domain.ActionP2PManifest, file.Size, &file.ID)
	return view, nil
}

// ManifestForShare returns a manifest for a public share. When at least one
// peer ticket can be issued, consume=true atomically consumes one download;
// the caller should fall back to the normal share endpoint if P2P fails.
func (s *Service) ManifestForShare(ctx context.Context, token, password string, consume bool) (Manifest, error) {
	if !s.Enabled() || !s.share {
		return Manifest{}, ErrDisabled
	}
	if !auth.ValidTokenShapeWithPrefix(token, auth.ShareTokenPrefix) {
		return Manifest{}, domain.ErrNotFound
	}
	share, file, err := s.repo.GetShareByTokenHash(ctx, auth.HashToken(token))
	if err != nil {
		return Manifest{}, err
	}
	if !share.Active(s.now()) {
		return Manifest{}, fmt.Errorf("%w: share link is no longer valid", domain.ErrGone)
	}
	if err := verifySharePassword(share, password); err != nil {
		return Manifest{}, err
	}
	view, err := s.manifestForFile(ctx, file)
	if err != nil {
		return Manifest{}, err
	}
	if consume && len(view.Peers) > 0 {
		ok, err := s.repo.ConsumeShareDownload(ctx, share.ID, s.now())
		if err != nil {
			return Manifest{}, err
		}
		if !ok {
			return Manifest{}, fmt.Errorf("%w: share link is no longer valid", domain.ErrGone)
		}
	}
	s.audit(ctx, auth.Principal{UserID: file.OwnerID, Username: "share"},
		domain.ActionP2PManifest, file.Size, &file.ID)
	return view, nil
}

func (s *Service) manifestForFile(ctx context.Context, file domain.File) (Manifest, error) {
	m, err := s.loadManifest(ctx, file)
	if err != nil {
		return Manifest{}, err
	}
	peers, err := s.repo.ListP2PPeersForHash(ctx, file.OwnerID, file.Hash, s.now(), s.maxPeer)
	if err != nil {
		return Manifest{}, err
	}
	now := s.now().UTC()
	routes := make([]PeerRoute, 0, len(peers))
	var expires time.Time
	for _, peer := range peers {
		ticket, key, exp, err := s.signer.IssueTicket(peer.ID, peer.PublicKey, file.Hash, m.ChunkSize, m.ChunkCount, now, s.ttl)
		if err != nil {
			s.logger.WarnContext(ctx, "issue p2p ticket failed", "peer_id", peer.ID, "error", err)
			continue
		}
		if expires.IsZero() || exp.Before(expires) {
			expires = exp
		}
		routes = append(routes, PeerRoute{
			PeerID: peer.ID, Name: peer.Name, Endpoint: peer.Endpoint,
			Ticket: ticket, Key: key, ExpiresAt: exp,
		})
		s.observe(s.tickets)
	}
	hashes := make([][32]byte, m.ChunkCount)
	for i := range hashes {
		h, ok := m.ChunkHash(i)
		if !ok {
			return Manifest{}, fmt.Errorf("%w: manifest chunk %d missing", ErrCorrupt, i)
		}
		hashes[i] = h
	}
	etagHash := sha256.New()
	_, _ = etagHash.Write(m.Hashes)
	etagHash.Write([]byte{0})
	var sizeBuf [8]byte
	binary.BigEndian.PutUint64(sizeBuf[:], uint64(m.ChunkSize)) //nolint:gosec // chunk size is positive
	etagHash.Write(sizeBuf[:])
	view := Manifest{
		FileID: file.ID, Hash: file.Hash, Size: file.Size,
		ChunkSize: m.ChunkSize, ChunkCount: m.ChunkCount,
		ChunkHashes: hashes, ManifestETag: hex.EncodeToString(etagHash.Sum(nil)),
		Peers: routes, ExpiresAt: expires,
	}
	s.observe(s.manifests)
	return view, nil
}

func (s *Service) loadManifest(ctx context.Context, file domain.File) (domain.P2PManifest, error) {
	m, err := s.repo.GetP2PManifest(ctx, file.Hash)
	if err == nil {
		if m.ChunkCount != chunkCount(file.Size, m.ChunkSize) {
			return domain.P2PManifest{}, fmt.Errorf("%w: cached manifest count does not match file size", ErrCorrupt)
		}
		return m, nil
	}
	if !errors.Is(err, domain.ErrNotFound) {
		return domain.P2PManifest{}, err
	}
	computed, err := s.computeManifest(ctx, file)
	if err != nil {
		return domain.P2PManifest{}, err
	}
	if err := s.repo.PutP2PManifest(ctx, computed); err != nil {
		return domain.P2PManifest{}, err
	}
	stored, err := s.repo.GetP2PManifest(ctx, file.Hash)
	if err != nil {
		return domain.P2PManifest{}, err
	}
	if stored.ChunkCount != chunkCount(file.Size, stored.ChunkSize) {
		return domain.P2PManifest{}, fmt.Errorf("%w: stored manifest count does not match file size", ErrCorrupt)
	}
	return stored, nil
}

func (s *Service) computeManifest(ctx context.Context, file domain.File) (domain.P2PManifest, error) {
	if file.Size <= 0 {
		return domain.P2PManifest{}, fmt.Errorf("%w: empty files have no p2p manifest", ErrDisabled)
	}
	if file.Size > int64(s.maxChunk)*s.chunk {
		return domain.P2PManifest{}, fmt.Errorf("%w: file has too many chunks", ErrDisabled)
	}
	r, desc, err := s.blobs.Open(ctx, file.Hash)
	if err != nil {
		return domain.P2PManifest{}, fmt.Errorf("open blob for manifest: %w", err)
	}
	defer func() { _ = r.Close() }()
	if desc.Size != file.Size {
		return domain.P2PManifest{}, fmt.Errorf("%w: blob size does not match file metadata", ErrCorrupt)
	}
	count := chunkCount(file.Size, s.chunk)
	hashes := make([]byte, 0, count*32)
	buf := make([]byte, s.chunk)
	total := sha256.New()
	var read int64
	for i := 0; i < count; i++ {
		want := s.chunk
		if remaining := file.Size - read; remaining < want {
			want = remaining
		}
		n, err := io.ReadFull(r, buf[:want])
		if err != nil && !errors.Is(err, io.ErrUnexpectedEOF) && !errors.Is(err, io.EOF) {
			return domain.P2PManifest{}, fmt.Errorf("read blob for manifest: %w", err)
		}
		if int64(n) != want {
			return domain.P2PManifest{}, fmt.Errorf("%w: short blob read at chunk %d", ErrCorrupt, i)
		}
		chunkHash := sha256.Sum256(buf[:n])
		hashes = append(hashes, chunkHash[:]...)
		_, _ = total.Write(buf[:n])
		read += int64(n)
		if err := ctx.Err(); err != nil {
			return domain.P2PManifest{}, err
		}
	}
	var got [32]byte
	copy(got[:], total.Sum(nil))
	if got != file.Hash || read != file.Size {
		return domain.P2PManifest{}, fmt.Errorf("%w: blob digest mismatch while building manifest", ErrCorrupt)
	}
	return domain.P2PManifest{
		Hash: file.Hash, ChunkSize: s.chunk, ChunkCount: count,
		Hashes: hashes, CreatedAt: s.now().UTC(),
	}, nil
}

func verifySharePassword(share domain.Share, password string) error {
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

func (s *Service) normalizePeer(ctx context.Context, req RegisterPeerRequest, owner uuid.UUID) (string, string, [32]byte, []domain.P2PPeerBlob, error) {
	var zero [32]byte
	name := strings.TrimSpace(req.Name)
	if name == "" || !utf8.ValidString(name) || utf8.RuneCountInString(name) > 128 {
		return "", "", zero, nil, fmt.Errorf("%w: peer name must be 1-128 characters", domain.ErrInvalid)
	}
	for _, r := range name {
		if unicode.IsControl(r) {
			return "", "", zero, nil, fmt.Errorf("%w: peer name contains control characters", domain.ErrInvalid)
		}
	}
	endpoint, err := normalizeEndpoint(req.Endpoint)
	if err != nil {
		return "", "", zero, nil, err
	}
	pub, err := decodePublicKey(req.PublicKey)
	if err != nil {
		return "", "", zero, nil, err
	}
	if len(req.CachedHashes) > s.maxHash {
		return "", "", zero, nil, fmt.Errorf("%w: at most %d cached hashes", domain.ErrInvalid, s.maxHash)
	}
	now := s.now().UTC()
	seen := make(map[[32]byte]bool, len(req.CachedHashes))
	blobs := make([]domain.P2PPeerBlob, 0, len(req.CachedHashes))
	for _, raw := range req.CachedHashes {
		hash, err := blob.ParseHash(strings.ToLower(strings.TrimSpace(raw)))
		if err != nil {
			return "", "", zero, nil, fmt.Errorf("%w: invalid cached hash", domain.ErrInvalid)
		}
		if seen[hash] {
			continue
		}
		seen[hash] = true
		file, err := s.repo.FindFileByHash(ctx, owner, hash)
		if err != nil {
			if errors.Is(err, domain.ErrNotFound) {
				continue
			}
			return "", "", zero, nil, err
		}
		blobs = append(blobs, domain.P2PPeerBlob{Hash: hash, Size: file.Size, LastSeenAt: now})
	}
	return name, endpoint, pub, blobs, nil
}

func normalizeEndpoint(raw string) (string, error) {
	raw = strings.TrimSpace(raw)
	if raw == "" || len(raw) > 512 {
		return "", fmt.Errorf("%w: peer endpoint must be 1-512 characters", domain.ErrInvalid)
	}
	u, err := url.Parse(raw)
	if err != nil || u.Host == "" || (u.Scheme != "http" && u.Scheme != "https") {
		return "", fmt.Errorf("%w: peer endpoint must be an absolute http(s) URL", domain.ErrInvalid)
	}
	if u.User != nil || u.RawQuery != "" || u.Fragment != "" || u.Opaque != "" {
		return "", fmt.Errorf("%w: peer endpoint must not contain credentials, query or fragment", domain.ErrInvalid)
	}
	if strings.Contains(u.Path, "..") {
		return "", fmt.Errorf("%w: peer endpoint path must not contain '..'", domain.ErrInvalid)
	}
	u.Path = strings.TrimRight(u.Path, "/")
	if u.Path == "" {
		u.Path = "/"
	}
	return u.String(), nil
}

func decodePublicKey(raw string) ([32]byte, error) {
	var out [32]byte
	raw = strings.TrimSpace(raw)
	for _, enc := range []*base64.Encoding{base64.RawURLEncoding, base64.URLEncoding, base64.RawStdEncoding, base64.StdEncoding} {
		b, err := enc.DecodeString(raw)
		if err == nil {
			if len(b) != 32 {
				return out, fmt.Errorf("%w: peer public key must be 32 bytes", domain.ErrInvalid)
			}
			copy(out[:], b)
			return out, nil
		}
	}
	return out, fmt.Errorf("%w: peer public key must be base64", domain.ErrInvalid)
}

func (s *Service) audit(ctx context.Context, p auth.Principal, action string, size int64, fileID *uuid.UUID) {
	meta := reqmeta.From(ctx)
	ev := domain.AuditEvent{
		ActorKeyID: p.KeyID, ActorUserID: p.UserID, Action: action,
		Outcome: "success", Size: size, CreatedAt: s.now().UTC(),
		RequestID: meta.RequestID, RemoteAddr: meta.RemoteAddr,
	}
	if fileID != nil {
		ev.FileID = *fileID
	}
	if err := s.repo.RecordAudit(ctx, ev); err != nil {
		s.logger.WarnContext(ctx, "record p2p audit event failed", "action", action, "error", err)
	}
}

func (s *Service) observe(c *metrics.Counter) {
	if c != nil {
		c.Inc()
	}
}

func chunkCount(size, chunk int64) int {
	if size <= 0 || chunk <= 0 {
		return 0
	}
	return int((size + chunk - 1) / chunk)
}
