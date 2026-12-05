// Package config loads and validates runtime configuration from the environment.
//
// All settings have safe defaults except DATABASE_URL and STORAGE_DIR, which
// must be provided explicitly (or via an env file loaded by the operator).
package config

import (
	"errors"
	"fmt"
	"log/slog"
	"net"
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
	Auth    Auth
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
	Enabled        bool
	CacheTTL       time.Duration
	NegativeTTL    time.Duration
	RateLimitRPS   float64
	RateLimitBurst int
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
	}

	cfg.Auth = Auth{
		CacheTTL:       l.duration("AUTH_CACHE_TTL", 30*time.Second),
		NegativeTTL:    l.duration("AUTH_CACHE_NEGATIVE_TTL", 5*time.Second),
		RateLimitRPS:   l.number("AUTH_RATE_LIMIT_RPS", 50),
		RateLimitBurst: l.integer("AUTH_RATE_LIMIT_BURST", 100),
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
	if c.Storage.GCInterval < 0 || c.Storage.GCRetention < 0 {
		errs = append(errs, errors.New("storage GC durations must not be negative"))
	}
	if c.Auth.RateLimitRPS < 0 || c.Auth.RateLimitBurst < 0 {
		errs = append(errs, errors.New("AUTH_RATE_LIMIT_* must not be negative"))
	}
	if c.Auth.CacheTTL < 0 || c.Auth.NegativeTTL < 0 {
		errs = append(errs, errors.New("AUTH_CACHE_* TTLs must not be negative"))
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
