// Command 123png-server runs the HTTP API server.
package main

import (
	"context"
	"crypto/tls"
	"encoding/base64"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/123panNextGen/123png-server/internal/account"
	"github.com/123panNextGen/123png-server/internal/alert"
	"github.com/123panNextGen/123png-server/internal/api"
	"github.com/123panNextGen/123png-server/internal/auth"
	"github.com/123panNextGen/123png-server/internal/config"
	"github.com/123panNextGen/123png-server/internal/db"
	"github.com/123panNextGen/123png-server/internal/logging"
	"github.com/123panNextGen/123png-server/internal/metrics"
	"github.com/123panNextGen/123png-server/internal/p2p"
	"github.com/123panNextGen/123png-server/internal/ratelimit"
	"github.com/123panNextGen/123png-server/internal/service"
	"github.com/123panNextGen/123png-server/internal/storage/blob"
	partstore "github.com/123panNextGen/123png-server/internal/storage/upload"
	"github.com/123panNextGen/123png-server/internal/store/postgres"
	"github.com/123panNextGen/123png-server/internal/version"
)

func main() {
	if err := run(); err != nil {
		fmt.Fprintf(os.Stderr, "fatal: %v\n", err)
		os.Exit(1)
	}
}

func run() error {
	cfg, err := config.Load()
	if err != nil {
		return fmt.Errorf("load config: %w", err)
	}
	logger, err := logging.New(os.Stdout, cfg.Log.Level, cfg.Log.Format)
	if err != nil {
		return fmt.Errorf("init logger: %w", err)
	}
	slog.SetDefault(logger)
	build := version.Get()
	logger.Info("starting 123png-server", "version", build.Version, "commit", build.Commit, "go", build.GoVersion)
	logger.Debug("configuration loaded", "config", cfg.Redacted())

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	pool, err := db.Connect(ctx, cfg.DB)
	if err != nil {
		return err
	}
	defer pool.Close()

	applied, err := db.Migrate(ctx, pool)
	if err != nil {
		return fmt.Errorf("migrate database: %w", err)
	}
	if len(applied) > 0 {
		logger.Info("database migrated", "migrations", applied)
	}

	store, err := blob.NewFS(blob.Options{
		Dir:             cfg.Storage.Dir,
		Fsync:           cfg.Storage.Fsync,
		Compression:     string(cfg.Storage.Compression),
		ZstdLevel:       cfg.Storage.ZstdLevel,
		MinCompressSize: cfg.Storage.MinCompressSize,
	})
	if err != nil {
		return fmt.Errorf("init blob store: %w", err)
	}
	uploadStore, err := partstore.New(cfg.Storage.Dir, cfg.Storage.Fsync)
	if err != nil {
		return fmt.Errorf("init upload store: %w", err)
	}
	if removed, err := store.CleanTmp(24 * time.Hour); err != nil {
		logger.Warn("clean stale temp files failed", "error", err)
	} else if removed > 0 {
		logger.Info("removed stale temp files", "count", removed)
	}

	repo := postgres.New(pool)
	registry := metrics.NewRegistry()
	alerts, err := alert.New(alert.Config{
		URL: cfg.Alert.WebhookURL, Secret: cfg.Alert.Secret, Events: cfg.Alert.Events,
		Timeout: cfg.Alert.Timeout, QueueSize: cfg.Alert.QueueSize,
	}, logger, registry)
	if err != nil {
		return fmt.Errorf("init audit alerts: %w", err)
	}
	if alerts != nil {
		defer func() {
			ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer cancel()
			if err := alerts.Close(ctx); err != nil {
				logger.Warn("close audit alerts failed", "error", err)
			}
		}()
	}
	svc, err := service.New(service.Options{
		Repository:          repo,
		Blobs:               store,
		Spooler:             store,
		Parts:               uploadStore,
		PartSize:            cfg.Upload.PartSize,
		UploadTTL:           cfg.Upload.SessionTTL,
		MaxActiveUploads:    cfg.Upload.MaxActive,
		MaxUploadBytes:      cfg.HTTP.MaxUploadBytes,
		Logger:              logger,
		Metrics:             registry,
		QuotaBytesPerKey:    cfg.Quota.MaxBytesPerKey,
		QuotaFilesPerKey:    cfg.Quota.MaxFilesPerKey,
		QuotaStorageBytes:   cfg.Quota.MaxStorageBytes,
		AllowedContentTypes: cfg.Upload.AllowedContentTypes,
		TrashRetention:      cfg.Storage.TrashRetention,
		AuditRetention:      cfg.Storage.AuditRetention,
		Alerts:              alerts,
		SharePasswordCost:   cfg.Auth.BcryptCost,
	})
	if err != nil {
		return fmt.Errorf("init service: %w", err)
	}

	keys := auth.NewCachedStore(repo, cfg.Auth.CacheTTL, cfg.Auth.NegativeTTL)
	authenticator := &auth.Resolver{Keys: keys, Sessions: repo}
	accounts, err := account.New(account.Options{
		Repository:          repo,
		Logger:              logger,
		Metrics:             registry,
		SessionTTL:          cfg.Auth.SessionTTL,
		BcryptCost:          cfg.Auth.BcryptCost,
		RegistrationEnabled: cfg.Auth.RegistrationEnabled,
		InvalidateKey:       keys.Invalidate,
		InvalidateAllKeys:   keys.InvalidateAll,
		Alerts:              alerts,
	})
	if err != nil {
		return fmt.Errorf("init account service: %w", err)
	}
	limiter := ratelimit.New(cfg.Auth.RateLimitRPS, cfg.Auth.RateLimitBurst)
	go func() {
		defer func() {
			if rv := recover(); rv != nil {
				logger.Error("rate limiter goroutine panic", "panic", rv)
			}
		}()
		limiter.Run(ctx)
	}()

	var p2pSeed []byte
	if cfg.P2P.SigningKey != "" {
		p2pSeed, err = base64.RawURLEncoding.DecodeString(cfg.P2P.SigningKey)
		if err != nil {
			return fmt.Errorf("decode P2P_SIGNING_KEY: %w", err)
		}
	}
	p2pSvc, err := p2p.New(p2p.Options{
		Repository:      repo,
		Blobs:           store,
		Enabled:         cfg.P2P.Enabled,
		ShareEnabled:    cfg.P2P.ShareEnabled,
		ChunkSize:       cfg.P2P.ChunkSize,
		TicketTTL:       cfg.P2P.TicketTTL,
		PeerTTL:         cfg.P2P.PeerTTL,
		MaxPeers:        cfg.P2P.MaxPeers,
		MaxChunks:       cfg.P2P.MaxChunks,
		MaxCachedHashes: cfg.P2P.MaxCachedHashes,
		SigningSeed:     p2pSeed,
		Logger:          logger,
		Metrics:         registry,
	})
	if err != nil {
		return fmt.Errorf("init p2p service: %w", err)
	}
	if cfg.P2P.Enabled {
		if removed, err := p2pSvc.CleanupExpiredPeers(ctx, time.Now().UTC().Add(-p2p.PeerCleanupGrace), 1000); err != nil {
			logger.Warn("initial p2p peer cleanup failed", "error", err)
		} else if removed > 0 {
			logger.Info("initial p2p peer cleanup", "peers_deleted", removed)
		}
	}
	apiServer, err := api.New(api.Options{
		Service:        svc,
		P2P:            p2pSvc,
		Accounts:       accounts,
		Auth:           authenticator,
		Logger:         logger,
		Metrics:        registry,
		RateLimiter:    limiter,
		MaxUploadBytes: cfg.HTTP.MaxUploadBytes,
		MetricsEnabled: cfg.HTTP.MetricsEnabled,
		Version:        build,
		Ready: func(ctx context.Context) error {
			return db.Ping(ctx, pool)
		},
	})
	if err != nil {
		return fmt.Errorf("init api: %w", err)
	}

	runCtx, cancel := context.WithCancel(ctx)
	defer cancel()
	go runGC(runCtx, svc, p2pSvc, cfg, logger)
	go runVerify(runCtx, svc, cfg, logger)

	httpServer := &http.Server{
		Addr:              cfg.HTTP.Addr,
		Handler:           apiServer.Handler(),
		ReadHeaderTimeout: cfg.HTTP.ReadHeaderTimeout,
		IdleTimeout:       cfg.HTTP.IdleTimeout,
		MaxHeaderBytes:    cfg.HTTP.MaxHeaderBytes,
		ErrorLog:          slog.NewLogLogger(logger.Handler(), slog.LevelWarn),
	}
	tlsEnabled := cfg.HTTP.TLSCert != ""
	if tlsEnabled {
		httpServer.TLSConfig = &tls.Config{MinVersion: tls.VersionTLS12}
	}

	serveErr := make(chan error, 1)
	go func() {
		defer func() {
			if rv := recover(); rv != nil {
				serveErr <- fmt.Errorf("http server panic: %v", rv)
			}
		}()
		logger.Info("http server listening", "addr", cfg.HTTP.Addr, "tls", tlsEnabled)
		var err error
		if tlsEnabled {
			err = httpServer.ListenAndServeTLS(cfg.HTTP.TLSCert, cfg.HTTP.TLSKey)
		} else {
			err = httpServer.ListenAndServe()
		}
		if err != nil && !errors.Is(err, http.ErrServerClosed) {
			serveErr <- err
		}
	}()

	select {
	case err := <-serveErr:
		cancel()
		return fmt.Errorf("http server: %w", err)
	case <-ctx.Done():
		logger.Info("shutdown signal received")
	}

	cancel()
	shutdownCtx, shutdownCancel := context.WithTimeout(context.Background(), cfg.HTTP.ShutdownTimeout)
	defer shutdownCancel()
	if err := httpServer.Shutdown(shutdownCtx); err != nil {
		_ = httpServer.Close()
		return fmt.Errorf("graceful shutdown: %w", err)
	}
	logger.Info("server stopped")
	return nil
}

// runGC periodically reclaims unreferenced blobs. It is disabled when
// STORAGE_GC_INTERVAL is zero.
// runVerify periodically checks a slice of blobs for corruption. It resumes
// lexicographically across runs and wraps around.
func runVerify(ctx context.Context, svc *service.Service, cfg config.Config, logger *slog.Logger) {
	if cfg.Storage.VerifyInterval <= 0 {
		return
	}
	defer func() {
		if rv := recover(); rv != nil {
			logger.Error("verify goroutine panic", "panic", rv)
		}
	}()
	logger.Info("background blob verification enabled",
		"interval", cfg.Storage.VerifyInterval, "batch", cfg.Storage.VerifyLimit)
	ticker := time.NewTicker(cfg.Storage.VerifyInterval)
	defer ticker.Stop()
	var cursor *[32]byte
	for {
		if ctx.Err() != nil {
			return
		}
		report, err := svc.VerifyBlobs(ctx, cfg.Storage.VerifyLimit, cursor)
		if err != nil {
			if ctx.Err() == nil {
				logger.Warn("blob verification run failed", "error", err)
			}
		} else {
			cursor = report.LastHash
			if report.Failed > 0 {
				logger.Error("blob verification failures detected", "checked", report.Checked, "failed", report.Failed)
			} else if report.Checked > 0 {
				logger.Debug("blob verification run", "checked", report.Checked)
			}
		}
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
		}
	}
}

func runGC(ctx context.Context, svc *service.Service, p2pSvc *p2p.Service, cfg config.Config, logger *slog.Logger) {
	if cfg.Storage.GCInterval <= 0 {
		return
	}
	defer func() {
		if rv := recover(); rv != nil {
			logger.Error("gc goroutine panic", "panic", rv)
		}
	}()
	ticker := time.NewTicker(cfg.Storage.GCInterval)
	defer ticker.Stop()
	for {
		if ctx.Err() != nil {
			return
		}
		report, err := svc.GC(ctx, service.GCOptions{
			Retention:      cfg.Storage.GCRetention,
			TrashRetention: cfg.Storage.TrashRetention,
			AuditRetention: cfg.Storage.AuditRetention,
			Limit:          1000,
		})
		switch {
		case err != nil:
			if ctx.Err() == nil {
				logger.Warn("garbage collection failed", "error", err)
			}
		case report.Skipped:
			logger.Debug("garbage collection skipped: lease held elsewhere")
		case report.BlobRowsDeleted > 0 || report.OrphanFilesFound > 0 || report.TrashPurged > 0 || report.AuditPruned > 0:
			logger.Info("garbage collection run",
				"trash_purged", report.TrashPurged,
				"blob_rows_deleted", report.BlobRowsDeleted,
				"blob_files_deleted", report.BlobFilesDeleted,
				"orphan_files", report.OrphanFilesFound,
				"audit_pruned", report.AuditPruned)
		}
		if p2pSvc != nil && cfg.P2P.Enabled {
			if removed, err := p2pSvc.CleanupExpiredPeers(ctx, time.Now().UTC().Add(-p2p.PeerCleanupGrace), 1000); err != nil {
				if ctx.Err() == nil {
					logger.Warn("p2p peer cleanup failed", "error", err)
				}
			} else if removed > 0 {
				logger.Info("p2p peer cleanup", "peers_deleted", removed)
			}
		}
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
		}
	}
}
