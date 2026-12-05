// Command 123png-server runs the HTTP API server.
package main

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/123panNextGen/123png-server/internal/api"
	"github.com/123panNextGen/123png-server/internal/auth"
	"github.com/123panNextGen/123png-server/internal/config"
	"github.com/123panNextGen/123png-server/internal/db"
	"github.com/123panNextGen/123png-server/internal/logging"
	"github.com/123panNextGen/123png-server/internal/metrics"
	"github.com/123panNextGen/123png-server/internal/ratelimit"
	"github.com/123panNextGen/123png-server/internal/service"
	"github.com/123panNextGen/123png-server/internal/storage/blob"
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
	if removed, err := store.CleanTmp(24 * time.Hour); err != nil {
		logger.Warn("clean stale temp files failed", "error", err)
	} else if removed > 0 {
		logger.Info("removed stale temp files", "count", removed)
	}

	repo := postgres.New(pool)
	registry := metrics.NewRegistry()
	svc, err := service.New(service.Options{
		Repository:     repo,
		Blobs:          store,
		Spooler:        store,
		MaxUploadBytes: cfg.HTTP.MaxUploadBytes,
		Logger:         logger,
		Metrics:        registry,
	})
	if err != nil {
		return fmt.Errorf("init service: %w", err)
	}

	keys := auth.NewCachedStore(repo, cfg.Auth.CacheTTL, cfg.Auth.NegativeTTL)
	limiter := ratelimit.New(cfg.Auth.RateLimitRPS, cfg.Auth.RateLimitBurst)
	go func() {
		defer func() {
			if rv := recover(); rv != nil {
				logger.Error("rate limiter goroutine panic", "panic", rv)
			}
		}()
		limiter.Run(ctx)
	}()

	apiServer, err := api.New(api.Options{
		Service:        svc,
		Keys:           keys,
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
	go runGC(runCtx, svc, cfg, logger)

	httpServer := &http.Server{
		Addr:              cfg.HTTP.Addr,
		Handler:           apiServer.Handler(),
		ReadHeaderTimeout: cfg.HTTP.ReadHeaderTimeout,
		IdleTimeout:       cfg.HTTP.IdleTimeout,
		MaxHeaderBytes:    cfg.HTTP.MaxHeaderBytes,
		ErrorLog:          slog.NewLogLogger(logger.Handler(), slog.LevelWarn),
	}

	serveErr := make(chan error, 1)
	go func() {
		defer func() {
			if rv := recover(); rv != nil {
				serveErr <- fmt.Errorf("http server panic: %v", rv)
			}
		}()
		logger.Info("http server listening", "addr", cfg.HTTP.Addr)
		if err := httpServer.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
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
func runGC(ctx context.Context, svc *service.Service, cfg config.Config, logger *slog.Logger) {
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
		report, err := svc.GC(ctx, service.GCOptions{Retention: cfg.Storage.GCRetention, Limit: 1000})
		if err != nil {
			if ctx.Err() == nil {
				logger.Warn("garbage collection failed", "error", err)
			}
		} else if report.BlobRowsDeleted > 0 || report.OrphanFilesFound > 0 {
			logger.Info("garbage collection run",
				"blob_rows_deleted", report.BlobRowsDeleted,
				"blob_files_deleted", report.BlobFilesDeleted,
				"orphan_files", report.OrphanFilesFound)
		}
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
		}
	}
}
