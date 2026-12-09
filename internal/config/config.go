// Package config loads and validates runtime configuration from the environment.
//
// All settings have safe defaults except DATABASE_URL and STORAGE_DIR, which
// must be provided explicitly (or via an env file loaded by the operator).
package config

import (
	"encoding/base64"
	"errors"
	"fmt"
	"log/slog"
	"mime"
	"net"
	"net/url"
	"os"
	"strconv"
	"strings"
	"time"

	"github.com/123panNextGen/123png-server/internal/logging"
)

// Config is the fully resolved application configuration.
type Config struct {
	HTTP    HTTP
	DB      DB
	Storage Storage
	Upload  Upload
	Quota   Quota
	Auth    Auth
	Alert   Alert
	P2P     P2P
	Log     Log
}

// HTTP holds the HTTP server and request limits configuration.
type HTTP struct {
	Addr              string
	ReadHeaderTimeout time.Duration
	IdleTimeout       time.Duration
	ShutdownTimeout   time.Duration
	MaxHeaderBytes    int
	MaxUploadBytes    int64
	MetricsEnabled    bool
	// TLSCert/TLSKey enable direct HTTPS when both are set.
	TLSCert string
	TLSKey  string
}

// DB holds PostgreSQL configuration.
type DB struct {
	URL             string
	MaxConns        int32
	MinConns        int32
	ConnectTimeout  time.Duration
	MaxConnLifetime time.Duration
	MaxConnIdleTime time.Duration
	StatementTime   time.Duration
}

// Storage holds blob storage configuration.
type Storage struct {
	Dir             string
	Fsync           bool
	Compression     Compression
	ZstdLevel       int
	MinCompressSize int64
	GCInterval      time.Duration
	GCRetention     time.Duration
	// TrashRetention is how long soft-deleted files stay in the recycle bin
	// before GC purges them. Zero purges on the next GC run.
	TrashRetention time.Duration
	// VerifyInterval enables background blob integrity verification.
	VerifyInterval time.Duration
	// VerifyLimit bounds how many blobs a single verification run checks.
	VerifyLimit int
	// AuditRetention is how long audit events are kept (0 disables pruning).
	AuditRetention time.Duration
}

// Upload holds upload content restrictions and multipart settings.
type Upload struct {
	// AllowedContentTypes is an optional allowlist. Entries are either exact
	// media types (text/plain) or wildcards (image/*). Empty allows all.
	AllowedContentTypes []string
	// PartSize is the default multipart chunk size in bytes.
	PartSize int64
	// SessionTTL is how long an inactive multipart session can be resumed.
	SessionTTL time.Duration
	// MaxActive bounds concurrent active multipart sessions per user.
	MaxActive int
}

// Multipart upload bounds.
const (
	MinUploadPartSize = 1 << 20  // 1 MiB
	MaxUploadPartSize = 64 << 20 // 64 MiB
	MaxUploadParts    = 10000
)

// Quota holds optional storage quotas. Zero means unlimited.
type Quota struct {
	MaxBytesPerKey  int64
	MaxFilesPerKey  int64
	MaxStorageBytes int64
}

// Compression selects the blob payload codec.
type Compression string

// Supported blob payload compression codecs.
const (
	CompressionZstd Compression = "zstd"
	CompressionNone Compression = "none"
)

// Auth holds authentication and rate limiting configuration.
type Auth struct {
	CacheTTL            time.Duration
	NegativeTTL         time.Duration
	RateLimitRPS        float64
	RateLimitBurst      int
	SessionTTL          time.Duration
	RegistrationEnabled bool
	BcryptCost          int
}

// Alert holds the optional audit alert webhook configuration.
type Alert struct {
	WebhookURL string
	Secret     string
	Events     []string
	Timeout    time.Duration
	QueueSize  int
}

// P2P holds peer-to-peer download coordination settings.
type P2P struct {
	Enabled         bool
	ShareEnabled    bool
	ChunkSize       int64
	TicketTTL       time.Duration
	PeerTTL         time.Duration
	MaxPeers        int
	MaxChunks       int
	MaxCachedHashes int
	// SigningKey is a base64url-encoded 32-byte Ed25519 seed used to sign
	// peer transfer tickets. It is required when Enabled is true.
	SigningKey string
}

// Log holds logging configuration.
type Log struct {
	Level  slog.Level
	Format logging.Format
}

// Load reads configuration from the process environment.
func Load() (Config, error) {
	return LoadFrom(os.Getenv)
}

// LoadFrom reads configuration using the provided lookup function. It is used
// by tests to avoid mutating the process environment. Malformed values are
// reported as errors rather than silently replaced by defaults.
func LoadFrom(lookup func(string) string) (Config, error) {
	l := &loader{lookup: lookup}
	var cfg Config

	level := l.logLevel("LOG_LEVEL", slog.LevelInfo)
	format := logging.Format(strings.ToLower(l.str("LOG_FORMAT", string(logging.FormatJSON))))
	cfg.Log = Log{Level: level, Format: format}

	cfg.HTTP = HTTP{
		Addr:              l.str("HTTP_ADDR", ":8080"),
		ReadHeaderTimeout: l.duration("HTTP_READ_HEADER_TIMEOUT", 10*time.Second),
		IdleTimeout:       l.duration("HTTP_IDLE_TIMEOUT", 120*time.Second),
		ShutdownTimeout:   l.duration("HTTP_SHUTDOWN_TIMEOUT", 25*time.Second),
		MaxHeaderBytes:    l.integer("HTTP_MAX_HEADER_BYTES", 1<<20),
		MaxUploadBytes:    l.integer64("MAX_UPLOAD_BYTES", 512<<20),
		MetricsEnabled:    l.boolean("METRICS_ENABLED", true),
		TLSCert:           l.str("HTTP_TLS_CERT", ""),
		TLSKey:            l.str("HTTP_TLS_KEY", ""),
	}

	cfg.DB = DB{
		URL:             l.str("DATABASE_URL", ""),
		MaxConns:        int32(l.integer("DB_MAX_CONNS", 20)), //nolint:gosec // range validated below
		MinConns:        int32(l.integer("DB_MIN_CONNS", 2)),  //nolint:gosec // range validated below
		ConnectTimeout:  l.duration("DB_CONNECT_TIMEOUT", 10*time.Second),
		MaxConnLifetime: l.duration("DB_MAX_CONN_LIFETIME", time.Hour),
		MaxConnIdleTime: l.duration("DB_MAX_CONN_IDLE_TIME", 15*time.Minute),
		StatementTime:   l.duration("DB_STATEMENT_TIMEOUT", 30*time.Second),
	}

	cfg.Storage = Storage{
		Dir:             l.str("STORAGE_DIR", ""),
		Fsync:           l.boolean("STORAGE_FSYNC", true),
		Compression:     Compression(strings.ToLower(l.str("STORAGE_COMPRESSION", string(CompressionZstd)))),
		ZstdLevel:       l.integer("STORAGE_ZSTD_LEVEL", 3),
		MinCompressSize: l.integer64("STORAGE_MIN_COMPRESS_BYTES", 512),
		GCInterval:      l.duration("STORAGE_GC_INTERVAL", 0),
		GCRetention:     l.duration("STORAGE_GC_RETENTION", time.Hour),
		TrashRetention:  l.duration("STORAGE_TRASH_RETENTION", 7*24*time.Hour),
		VerifyInterval:  l.duration("STORAGE_VERIFY_INTERVAL", 0),
		VerifyLimit:     l.integer("STORAGE_VERIFY_LIMIT", 100),
		AuditRetention:  l.duration("AUDIT_RETENTION", 90*24*time.Hour),
	}

	cfg.Upload = Upload{
		AllowedContentTypes: l.list("UPLOAD_CONTENT_TYPE_ALLOWLIST"),
		PartSize:            l.integer64("UPLOAD_PART_SIZE", 8<<20),
		SessionTTL:          l.duration("UPLOAD_SESSION_TTL", 24*time.Hour),
		MaxActive:           l.integer("UPLOAD_MAX_ACTIVE_SESSIONS", 20),
	}
	cfg.Quota = Quota{
		MaxBytesPerKey:  l.integer64("QUOTA_MAX_BYTES_PER_KEY", 0),
		MaxFilesPerKey:  l.integer64("QUOTA_MAX_FILES_PER_KEY", 0),
		MaxStorageBytes: l.integer64("QUOTA_MAX_STORAGE_BYTES", 0),
	}

	cfg.Alert = Alert{
		WebhookURL: l.str("ALERT_WEBHOOK_URL", ""),
		Secret:     l.str("ALERT_WEBHOOK_SECRET", ""),
		Events:     l.list("ALERT_EVENTS"),
		Timeout:    l.duration("ALERT_TIMEOUT", 5*time.Second),
		QueueSize:  l.integer("ALERT_QUEUE_SIZE", 256),
	}
	if len(cfg.Alert.Events) == 0 {
		cfg.Alert.Events = []string{"file.purge", "audit.failure"}
	}

	cfg.P2P = P2P{
		Enabled:         l.boolean("P2P_ENABLED", false),
		ShareEnabled:    l.boolean("P2P_SHARE_ENABLED", false),
		ChunkSize:       l.integer64("P2P_CHUNK_SIZE", 4<<20),
		TicketTTL:       l.duration("P2P_TICKET_TTL", 10*time.Minute),
		PeerTTL:         l.duration("P2P_PEER_TTL", 5*time.Minute),
		MaxPeers:        l.integer("P2P_MAX_PEERS", 8),
		MaxChunks:       l.integer("P2P_MAX_CHUNKS", 100000),
		MaxCachedHashes: l.integer("P2P_MAX_CACHED_HASHES", 256),
		SigningKey:      l.str("P2P_SIGNING_KEY", ""),
	}

	cfg.Auth = Auth{
		CacheTTL:            l.duration("AUTH_CACHE_TTL", 30*time.Second),
		NegativeTTL:         l.duration("AUTH_CACHE_NEGATIVE_TTL", 5*time.Second),
		RateLimitRPS:        l.number("AUTH_RATE_LIMIT_RPS", 50),
		RateLimitBurst:      l.integer("AUTH_RATE_LIMIT_BURST", 100),
		SessionTTL:          l.duration("AUTH_SESSION_TTL", 30*24*time.Hour),
		RegistrationEnabled: l.boolean("AUTH_REGISTRATION_ENABLED", true),
		BcryptCost:          l.integer("AUTH_BCRYPT_COST", 12),
	}

	if err := errors.Join(l.errs...); err != nil {
		return Config{}, fmt.Errorf("invalid configuration: %w", err)
	}
	if err := cfg.Validate(); err != nil {
		return Config{}, err
	}
	return cfg, nil
}

// Validate checks invariants that would otherwise fail at runtime.
func (c Config) Validate() error {
	var errs []error
	if strings.TrimSpace(c.HTTP.Addr) == "" {
		errs = append(errs, errors.New("HTTP_ADDR must not be empty"))
	} else if _, _, err := net.SplitHostPort(c.HTTP.Addr); err != nil {
		errs = append(errs, fmt.Errorf("HTTP_ADDR %q is not a valid host:port: %w", c.HTTP.Addr, err))
	}
	if c.HTTP.MaxUploadBytes <= 0 {
		errs = append(errs, errors.New("MAX_UPLOAD_BYTES must be positive"))
	}
	if c.HTTP.MaxUploadBytes > 100<<30 {
		errs = append(errs, errors.New("MAX_UPLOAD_BYTES must not exceed 100 GiB"))
	}
	if c.HTTP.ReadHeaderTimeout <= 0 {
		errs = append(errs, errors.New("HTTP_READ_HEADER_TIMEOUT must be positive"))
	}
	if c.HTTP.MaxHeaderBytes <= 0 {
		errs = append(errs, errors.New("HTTP_MAX_HEADER_BYTES must be positive"))
	}
	if c.HTTP.ShutdownTimeout <= 0 {
		errs = append(errs, errors.New("HTTP_SHUTDOWN_TIMEOUT must be positive"))
	}
	if c.DB.URL == "" {
		errs = append(errs, errors.New("DATABASE_URL is required"))
	}
	if c.DB.MaxConns <= 0 || c.DB.MaxConns > 10000 {
		errs = append(errs, errors.New("DB_MAX_CONNS must be between 1 and 10000"))
	}
	if c.DB.MinConns < 0 || c.DB.MinConns > c.DB.MaxConns {
		errs = append(errs, errors.New("DB_MIN_CONNS must be between 0 and DB_MAX_CONNS"))
	}
	if c.Storage.Dir == "" {
		errs = append(errs, errors.New("STORAGE_DIR is required"))
	}
	switch c.Storage.Compression {
	case CompressionZstd, CompressionNone:
	default:
		errs = append(errs, fmt.Errorf("STORAGE_COMPRESSION must be %q or %q, got %q", CompressionZstd, CompressionNone, c.Storage.Compression))
	}
	if c.Storage.ZstdLevel < 1 || c.Storage.ZstdLevel > 22 {
		errs = append(errs, errors.New("STORAGE_ZSTD_LEVEL must be between 1 and 22"))
	}
	if c.Storage.MinCompressSize < 0 {
		errs = append(errs, errors.New("STORAGE_MIN_COMPRESS_BYTES must not be negative"))
	}
	if c.Storage.GCInterval < 0 || c.Storage.GCRetention < 0 || c.Storage.TrashRetention < 0 {
		errs = append(errs, errors.New("storage GC/trash durations must not be negative"))
	}
	if c.Storage.VerifyInterval < 0 {
		errs = append(errs, errors.New("STORAGE_VERIFY_INTERVAL must not be negative"))
	}
	if c.Storage.VerifyLimit <= 0 {
		errs = append(errs, errors.New("STORAGE_VERIFY_LIMIT must be positive"))
	}
	if c.Storage.AuditRetention < 0 {
		errs = append(errs, errors.New("AUDIT_RETENTION must not be negative"))
	}
	if c.Quota.MaxBytesPerKey < 0 || c.Quota.MaxFilesPerKey < 0 || c.Quota.MaxStorageBytes < 0 {
		errs = append(errs, errors.New("QUOTA_* values must not be negative"))
	}
	if (c.HTTP.TLSCert == "") != (c.HTTP.TLSKey == "") {
		errs = append(errs, errors.New("HTTP_TLS_CERT and HTTP_TLS_KEY must be set together"))
	}
	for _, ct := range c.Upload.AllowedContentTypes {
		if err := validMediaTypePattern(ct); err != nil {
			errs = append(errs, err)
		}
	}
	if c.Upload.PartSize < MinUploadPartSize || c.Upload.PartSize > MaxUploadPartSize {
		errs = append(errs, fmt.Errorf("UPLOAD_PART_SIZE must be between %d and %d bytes", MinUploadPartSize, MaxUploadPartSize))
	}
	if c.Upload.SessionTTL <= 0 {
		errs = append(errs, errors.New("UPLOAD_SESSION_TTL must be positive"))
	}
	if c.Upload.MaxActive < 1 || c.Upload.MaxActive > 10000 {
		errs = append(errs, errors.New("UPLOAD_MAX_ACTIVE_SESSIONS must be between 1 and 10000"))
	}
	if c.HTTP.MaxUploadBytes > c.Upload.PartSize*MaxUploadParts {
		errs = append(errs, fmt.Errorf("MAX_UPLOAD_BYTES exceeds multipart capacity (%d parts × %d bytes)", MaxUploadParts, c.Upload.PartSize))
	}
	if c.Auth.RateLimitRPS < 0 || c.Auth.RateLimitBurst < 0 {
		errs = append(errs, errors.New("AUTH_RATE_LIMIT_* must not be negative"))
	}
	if c.Auth.CacheTTL < 0 || c.Auth.NegativeTTL < 0 {
		errs = append(errs, errors.New("AUTH_CACHE_* TTLs must not be negative"))
	}
	if c.Auth.SessionTTL <= 0 {
		errs = append(errs, errors.New("AUTH_SESSION_TTL must be positive"))
	}
	if c.Alert.WebhookURL != "" {
		u, err := url.Parse(c.Alert.WebhookURL)
		if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
			errs = append(errs, errors.New("ALERT_WEBHOOK_URL must be an absolute http(s) URL"))
		}
		if c.Alert.Timeout <= 0 {
			errs = append(errs, errors.New("ALERT_TIMEOUT must be positive"))
		}
		if c.Alert.QueueSize < 1 || c.Alert.QueueSize > 10000 {
			errs = append(errs, errors.New("ALERT_QUEUE_SIZE must be between 1 and 10000"))
		}
		if c.Alert.Secret != "" && len(c.Alert.Secret) < 16 {
			errs = append(errs, errors.New("ALERT_WEBHOOK_SECRET must be at least 16 bytes"))
		}
		if len(c.Alert.Events) == 0 {
			errs = append(errs, errors.New("ALERT_EVENTS must not be empty"))
		}
	}
	if c.P2P.ChunkSize < 1<<20 || c.P2P.ChunkSize > 64<<20 {
		errs = append(errs, errors.New("P2P_CHUNK_SIZE must be between 1 and 64 MiB"))
	}
	if c.P2P.TicketTTL <= 0 || c.P2P.TicketTTL > time.Hour {
		errs = append(errs, errors.New("P2P_TICKET_TTL must be between 1ns and 1h"))
	}
	if c.P2P.PeerTTL <= 0 || c.P2P.PeerTTL > time.Hour {
		errs = append(errs, errors.New("P2P_PEER_TTL must be between 1ns and 1h"))
	}
	if c.P2P.MaxPeers < 1 || c.P2P.MaxPeers > 64 {
		errs = append(errs, errors.New("P2P_MAX_PEERS must be between 1 and 64"))
	}
	if c.P2P.MaxChunks < 1 || c.P2P.MaxChunks > 1_000_000 {
		errs = append(errs, errors.New("P2P_MAX_CHUNKS must be between 1 and 1000000"))
	}
	if c.P2P.MaxCachedHashes < 1 || c.P2P.MaxCachedHashes > 4096 {
		errs = append(errs, errors.New("P2P_MAX_CACHED_HASHES must be between 1 and 4096"))
	}
	if c.P2P.SigningKey != "" {
		raw, err := base64.RawURLEncoding.DecodeString(c.P2P.SigningKey)
		if err != nil || len(raw) != 32 {
			errs = append(errs, errors.New("P2P_SIGNING_KEY must be a base64url-encoded 32-byte seed"))
		}
	} else if c.P2P.Enabled {
		errs = append(errs, errors.New("P2P_SIGNING_KEY is required when P2P_ENABLED=true"))
	}
	if c.Auth.BcryptCost < 4 || c.Auth.BcryptCost > 16 {
		errs = append(errs, errors.New("AUTH_BCRYPT_COST must be between 4 and 16"))
	}
	if c.DB.StatementTime < 0 {
		errs = append(errs, errors.New("DB_STATEMENT_TIMEOUT must not be negative"))
	}
	switch c.Log.Format {
	case "", logging.FormatJSON, logging.FormatText:
	default:
		errs = append(errs, fmt.Errorf("LOG_FORMAT must be %q or %q, got %q", logging.FormatJSON, logging.FormatText, c.Log.Format))
	}
	if c.Auth.RateLimitRPS > 0 && c.Auth.RateLimitBurst == 0 {
		errs = append(errs, errors.New("AUTH_RATE_LIMIT_BURST must be positive when rate limiting is enabled"))
	}
	return errors.Join(errs...)
}

// Redacted returns a copy of the config with secrets removed, safe for logging.
func (c Config) Redacted() Config {
	if c.DB.URL != "" {
		c.DB.URL = "***"
	}
	if c.Alert.WebhookURL != "" {
		c.Alert.WebhookURL = "***"
	}
	if c.Alert.Secret != "" {
		c.Alert.Secret = "***"
	}
	if c.P2P.SigningKey != "" {
		c.P2P.SigningKey = "***"
	}
	return c
}

// loader reads typed values from the environment and accumulates parse errors.
type loader struct {
	lookup func(string) string
	errs   []error
}

func (l *loader) str(name, def string) string {
	if v := strings.TrimSpace(l.lookup(name)); v != "" {
		return v
	}
	return def
}

func (l *loader) duration(name string, def time.Duration) time.Duration {
	raw := strings.TrimSpace(l.lookup(name))
	if raw == "" {
		return def
	}
	d, err := time.ParseDuration(raw)
	if err != nil {
		l.errs = append(l.errs, fmt.Errorf("%s=%q must be a duration (e.g. 30s, 5m): %w", name, raw, err))
		return def
	}
	return d
}

func (l *loader) integer(name string, def int) int {
	raw := strings.TrimSpace(l.lookup(name))
	if raw == "" {
		return def
	}
	n, err := strconv.Atoi(raw)
	if err != nil {
		l.errs = append(l.errs, fmt.Errorf("%s=%q must be an integer: %w", name, raw, err))
		return def
	}
	return n
}

func (l *loader) integer64(name string, def int64) int64 {
	raw := strings.TrimSpace(l.lookup(name))
	if raw == "" {
		return def
	}
	n, err := strconv.ParseInt(raw, 10, 64)
	if err != nil {
		l.errs = append(l.errs, fmt.Errorf("%s=%q must be an integer: %w", name, raw, err))
		return def
	}
	return n
}

func (l *loader) number(name string, def float64) float64 {
	raw := strings.TrimSpace(l.lookup(name))
	if raw == "" {
		return def
	}
	f, err := strconv.ParseFloat(raw, 64)
	if err != nil {
		l.errs = append(l.errs, fmt.Errorf("%s=%q must be a number: %w", name, raw, err))
		return def
	}
	return f
}

func (l *loader) boolean(name string, def bool) bool {
	raw := strings.TrimSpace(l.lookup(name))
	if raw == "" {
		return def
	}
	b, err := strconv.ParseBool(raw)
	if err != nil {
		l.errs = append(l.errs, fmt.Errorf("%s=%q must be a boolean (true/false): %w", name, raw, err))
		return def
	}
	return b
}

func (l *loader) list(name string) []string {
	raw := strings.TrimSpace(l.lookup(name))
	if raw == "" {
		return nil
	}
	seen := make(map[string]bool)
	out := make([]string, 0, 4)
	for _, part := range strings.Split(raw, ",") {
		v := strings.ToLower(strings.TrimSpace(part))
		if v == "" || seen[v] {
			continue
		}
		seen[v] = true
		out = append(out, v)
	}
	return out
}

func validMediaTypePattern(v string) error {
	if strings.HasSuffix(v, "/*") {
		if len(v) <= 2 || strings.Count(v, "/") != 1 {
			return fmt.Errorf("UPLOAD_CONTENT_TYPE_ALLOWLIST entry %q is not a valid wildcard", v)
		}
		return nil
	}
	mediaType, _, err := mime.ParseMediaType(v)
	if err != nil || !strings.Contains(mediaType, "/") {
		return fmt.Errorf("UPLOAD_CONTENT_TYPE_ALLOWLIST entry %q is not a valid media type", v)
	}
	return nil
}

func (l *loader) logLevel(name string, def slog.Level) slog.Level {
	raw := strings.TrimSpace(l.lookup(name))
	if raw == "" {
		return def
	}
	level, err := logging.ParseLevel(raw)
	if err != nil {
		l.errs = append(l.errs, fmt.Errorf("%s=%q: %w", name, raw, err))
		return def
	}
	return level
}
