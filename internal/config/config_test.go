package config

import (
	"log/slog"
	"testing"
	"time"
)

func lookupFrom(m map[string]string) func(string) string {
	return func(k string) string { return m[k] }
}

func TestLoadDefaults(t *testing.T) {
	t.Parallel()
	cfg, err := LoadFrom(lookupFrom(map[string]string{
		"DATABASE_URL": "postgres://localhost/db",
		"STORAGE_DIR":  "/tmp/blobs",
	}))
	if err != nil {
		t.Fatalf("LoadFrom: %v", err)
	}
	if cfg.HTTP.Addr != ":8080" {
		t.Errorf("addr = %q", cfg.HTTP.Addr)
	}
	if cfg.HTTP.MaxUploadBytes != 512<<20 {
		t.Errorf("max upload = %d", cfg.HTTP.MaxUploadBytes)
	}
	if cfg.Storage.Compression != CompressionZstd || cfg.Storage.ZstdLevel != 3 {
		t.Errorf("storage = %+v", cfg.Storage)
	}
	if cfg.Storage.Fsync != true {
		t.Error("fsync should default to true")
	}
	if cfg.Auth.CacheTTL != 30*time.Second || cfg.Auth.RateLimitRPS != 50 {
		t.Errorf("auth = %+v", cfg.Auth)
	}
	if cfg.Auth.SessionTTL != 30*24*time.Hour || !cfg.Auth.RegistrationEnabled || cfg.Auth.BcryptCost != 12 {
		t.Errorf("account auth = %+v", cfg.Auth)
	}
	if cfg.Upload.PartSize != 8<<20 || cfg.Upload.SessionTTL != 24*time.Hour || cfg.Upload.MaxActive != 20 {
		t.Errorf("multipart upload defaults = %+v", cfg.Upload)
	}
	if cfg.Log.Level != slog.LevelInfo || cfg.Log.Format != "json" {
		t.Errorf("log = %+v", cfg.Log)
	}
	if len(cfg.Alert.Events) != 2 || cfg.Alert.Events[0] != "file.purge" || cfg.Alert.QueueSize != 256 {
		t.Errorf("alert defaults = %+v", cfg.Alert)
	}
	if cfg.P2P.Enabled || cfg.P2P.ShareEnabled || cfg.P2P.ChunkSize != 4<<20 || cfg.P2P.MaxPeers != 8 {
		t.Errorf("p2p defaults = %+v", cfg.P2P)
	}
}

func TestLoadOverrides(t *testing.T) {
	t.Parallel()
	cfg, err := LoadFrom(lookupFrom(map[string]string{
		"DATABASE_URL":              "postgres://db/app",
		"STORAGE_DIR":               "/data/blobs",
		"HTTP_ADDR":                 "127.0.0.1:9090",
		"MAX_UPLOAD_BYTES":          "1024",
		"DB_MAX_CONNS":              "5",
		"DB_MIN_CONNS":              "1",
		"STORAGE_COMPRESSION":       "none",
		"STORAGE_FSYNC":             "false",
		"STORAGE_GC_INTERVAL":       "10m",
		"LOG_LEVEL":                 "debug",
		"LOG_FORMAT":                "text",
		"AUTH_CACHE_TTL":            "0s",
		"AUTH_RATE_LIMIT_RPS":       "0",
		"AUTH_RATE_LIMIT_BURST":     "0",
		"METRICS_ENABLED":           "false",
		"AUTH_SESSION_TTL":          "2h",
		"AUTH_REGISTRATION_ENABLED": "false",
		"AUTH_BCRYPT_COST":          "4",
	}))
	if err != nil {
		t.Fatalf("LoadFrom: %v", err)
	}
	if cfg.HTTP.Addr != "127.0.0.1:9090" || cfg.HTTP.MaxUploadBytes != 1024 || cfg.HTTP.MetricsEnabled {
		t.Errorf("http = %+v", cfg.HTTP)
	}
	if cfg.DB.MaxConns != 5 || cfg.DB.MinConns != 1 {
		t.Errorf("db = %+v", cfg.DB)
	}
	if cfg.Storage.Compression != CompressionNone || cfg.Storage.Fsync || cfg.Storage.GCInterval != 10*time.Minute {
		t.Errorf("storage = %+v", cfg.Storage)
	}
	if cfg.Log.Level != slog.LevelDebug || cfg.Log.Format != "text" {
		t.Errorf("log = %+v", cfg.Log)
	}
	if cfg.Auth.SessionTTL != 2*time.Hour || cfg.Auth.RegistrationEnabled || cfg.Auth.BcryptCost != 4 {
		t.Errorf("account auth = %+v", cfg.Auth)
	}
}

func TestValidateRejectsInvalid(t *testing.T) {
	t.Parallel()
	valid := func() Config {
		c, err := LoadFrom(lookupFrom(map[string]string{
			"DATABASE_URL": "postgres://db/app",
			"STORAGE_DIR":  "/data",
		}))
		if err != nil {
			t.Fatalf("base config invalid: %v", err)
		}
		return c
	}
	tests := []struct {
		name   string
		mutate func(*Config)
	}{
		{"no database", func(c *Config) { c.DB.URL = "" }},
		{"no storage dir", func(c *Config) { c.Storage.Dir = "" }},
		{"bad addr", func(c *Config) { c.HTTP.Addr = "not-an-address" }},
		{"zero upload", func(c *Config) { c.HTTP.MaxUploadBytes = 0 }},
		{"huge upload", func(c *Config) { c.HTTP.MaxUploadBytes = 200 << 30 }},
		{"bad compression", func(c *Config) { c.Storage.Compression = "lz4" }},
		{"bad zstd level", func(c *Config) { c.Storage.ZstdLevel = 23 }},
		{"min conns > max", func(c *Config) { c.DB.MinConns = c.DB.MaxConns + 1 }},
		{"negative rate", func(c *Config) { c.Auth.RateLimitRPS = -1 }},
		{"burst without rate", func(c *Config) { c.Auth.RateLimitBurst = 0 }},
		{"zero session ttl", func(c *Config) { c.Auth.SessionTTL = 0 }},
		{"bad bcrypt cost", func(c *Config) { c.Auth.BcryptCost = 3 }},
		{"negative gc", func(c *Config) { c.Storage.GCInterval = -time.Second }},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			cfg := valid()
			tc.mutate(&cfg)
			if err := cfg.Validate(); err == nil {
				t.Fatal("expected validation error")
			}
		})
	}
}

func TestLoadRejectsMalformedValues(t *testing.T) {
	t.Parallel()
	base := map[string]string{
		"DATABASE_URL": "postgres://db/app",
		"STORAGE_DIR":  "/data",
	}
	tests := map[string]string{
		"MAX_UPLOAD_BYTES":         "many",
		"HTTP_READ_HEADER_TIMEOUT": "soon",
		"DB_MAX_CONNS":             "lots",
		"AUTH_RATE_LIMIT_RPS":      "fast",
		"STORAGE_FSYNC":            "sometimes",
		"LOG_LEVEL":                "verbose",
		"STORAGE_ZSTD_LEVEL":       "3.5",
	}
	for key, value := range tests {
		t.Run(key, func(t *testing.T) {
			env := make(map[string]string, len(base)+1)
			for k, v := range base {
				env[k] = v
			}
			env[key] = value
			if _, err := LoadFrom(lookupFrom(env)); err == nil {
				t.Fatalf("%s=%q should be rejected", key, value)
			}
		})
	}
}

func TestLoadRejectsUnknownLogFormat(t *testing.T) {
	t.Parallel()
	if _, err := LoadFrom(lookupFrom(map[string]string{
		"DATABASE_URL": "postgres://db/app",
		"STORAGE_DIR":  "/data",
		"LOG_FORMAT":   "xml",
	})); err == nil {
		t.Fatal("unknown LOG_FORMAT should be rejected")
	}
}

func TestRedacted(t *testing.T) {
	t.Parallel()
	cfg := Config{DB: DB{URL: "postgres://user:pass@host/db"}, Alert: Alert{WebhookURL: "https://hooks.example.com/x?token=secret", Secret: "super-secret-value"}, P2P: P2P{SigningKey: "seed"}}
	redacted := cfg.Redacted()
	if redacted.DB.URL != "***" || redacted.Alert.Secret != "***" || redacted.Alert.WebhookURL != "***" || redacted.P2P.SigningKey != "***" {
		t.Fatalf("redacted = %+v", redacted)
	}
	if cfg.DB.URL == "***" || cfg.Alert.Secret == "***" || cfg.Alert.WebhookURL == "***" || cfg.P2P.SigningKey == "***" {
		t.Fatal("Redacted must not mutate the original")
	}
}

func TestTLSAndAllowlistValidation(t *testing.T) {
	t.Parallel()
	base := map[string]string{"DATABASE_URL": "postgres://db/app", "STORAGE_DIR": "/data"}

	cases := []struct {
		name string
		env  map[string]string
		ok   bool
	}{
		{"tls pair", map[string]string{"HTTP_TLS_CERT": "/c.pem", "HTTP_TLS_KEY": "/k.pem"}, true},
		{"tls cert only", map[string]string{"HTTP_TLS_CERT": "/c.pem"}, false},
		{"allowlist exact", map[string]string{"UPLOAD_CONTENT_TYPE_ALLOWLIST": "text/plain,application/pdf"}, true},
		{"allowlist wildcard", map[string]string{"UPLOAD_CONTENT_TYPE_ALLOWLIST": "image/*,video/*"}, true},
		{"allowlist invalid", map[string]string{"UPLOAD_CONTENT_TYPE_ALLOWLIST": "not-a-type"}, false},
		{"negative quota", map[string]string{"QUOTA_MAX_STORAGE_BYTES": "-1"}, false},
		{"zero verify limit", map[string]string{"STORAGE_VERIFY_LIMIT": "0"}, false},
		{"part too small", map[string]string{"UPLOAD_PART_SIZE": "1024"}, false},
		{"part too large", map[string]string{"UPLOAD_PART_SIZE": "134217728"}, false},
		{"zero upload ttl", map[string]string{"UPLOAD_SESSION_TTL": "0s"}, false},
		{"zero active uploads", map[string]string{"UPLOAD_MAX_ACTIVE_SESSIONS": "0"}, false},
		{"upload exceeds multipart capacity", map[string]string{"UPLOAD_PART_SIZE": "1048576", "MAX_UPLOAD_BYTES": "11258999068426"}, false},
		{"alert webhook", map[string]string{"ALERT_WEBHOOK_URL": "https://hooks.example.com/audit", "ALERT_WEBHOOK_SECRET": "0123456789abcdef"}, true},
		{"alert bad url", map[string]string{"ALERT_WEBHOOK_URL": "hooks"}, false},
		{"alert short secret", map[string]string{"ALERT_WEBHOOK_URL": "https://hooks.example.com/audit", "ALERT_WEBHOOK_SECRET": "short"}, false},
		{"alert bad queue", map[string]string{"ALERT_WEBHOOK_URL": "https://hooks.example.com/audit", "ALERT_QUEUE_SIZE": "0"}, false},
		{"p2p disabled without key", map[string]string{"P2P_ENABLED": "false"}, true},
		{"p2p enabled without key", map[string]string{"P2P_ENABLED": "true"}, false},
		{"p2p enabled with bad key", map[string]string{"P2P_ENABLED": "true", "P2P_SIGNING_KEY": "bad"}, false},
		{"p2p enabled with key", map[string]string{"P2P_ENABLED": "true", "P2P_SIGNING_KEY": "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"}, true},
		{"p2p share without enabled", map[string]string{"P2P_SHARE_ENABLED": "true"}, true},
		{"p2p chunk too small", map[string]string{"P2P_CHUNK_SIZE": "1024"}, false},
		{"p2p ttl too long", map[string]string{"P2P_TICKET_TTL": "2h"}, false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			env := make(map[string]string)
			for k, v := range base {
				env[k] = v
			}
			for k, v := range tc.env {
				env[k] = v
			}
			cfg, err := LoadFrom(lookupFrom(env))
			if tc.ok && err != nil {
				t.Fatalf("expected valid config, got %v", err)
			}
			if !tc.ok {
				if err == nil {
					t.Fatal("expected validation error")
				}
				return
			}
			if env["UPLOAD_CONTENT_TYPE_ALLOWLIST"] != "" && len(cfg.Upload.AllowedContentTypes) == 0 {
				t.Fatal("allowlist was not parsed")
			}
		})
	}
}
