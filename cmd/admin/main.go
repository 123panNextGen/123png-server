// Command admin provides operational tasks: API key management, migrations,
// garbage collection and blob integrity verification.
package main

import (
	"context"
	"encoding/csv"
	"errors"
	"flag"
	"fmt"
	"log/slog"
	"os"
	"strconv"
	"text/tabwriter"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/123panNextGen/123png-server/internal/auth"
	"github.com/123panNextGen/123png-server/internal/config"
	"github.com/123panNextGen/123png-server/internal/db"
	"github.com/123panNextGen/123png-server/internal/domain"
	"github.com/123panNextGen/123png-server/internal/logging"
	"github.com/123panNextGen/123png-server/internal/service"
	"github.com/123panNextGen/123png-server/internal/storage/blob"
	"github.com/123panNextGen/123png-server/internal/store/postgres"
	"github.com/123panNextGen/123png-server/internal/version"
)

func main() {
	if len(os.Args) < 2 {
		usage()
		os.Exit(2)
	}
	cmd := os.Args[1]
	args := os.Args[2:]
	var err error
	switch cmd {
	case "migrate":
		err = cmdMigrate(args)
	case "create-key":
		err = cmdCreateKey(args)
	case "list-keys":
		err = cmdListKeys(args)
	case "revoke-key":
		err = cmdRevokeKey(args)
	case "gc":
		err = cmdGC(args)
	case "stats":
		err = cmdStats(args)
	case "audit":
		err = cmdAudit(args)
	case "verify":
		err = cmdVerify(args)
	case "clean-tmp":
		err = cmdCleanTmp(args)
	case "version":
		fmt.Printf("%+v\n", version.Get())
	case "-h", "--help", "help":
		usage()
	default:
		usage()
		os.Exit(2)
	}
	if err != nil {
		fmt.Fprintf(os.Stderr, "error: %v\n", err)
		os.Exit(1)
	}
}

func usage() {
	fmt.Fprintf(os.Stderr, `Usage: admin <command> [flags]

Commands:
  migrate                Apply pending database migrations
  create-key             Create an API key (token is printed once)
  list-keys              List API keys
  revoke-key             Revoke an API key
  gc                     Garbage collect unreferenced blobs
  stats                  Show storage statistics
  audit                  Show recent audit events
  verify                 Verify blob integrity against its content hash
  clean-tmp              Remove stale temporary upload files
  version                Print build information

Configuration is read from the environment (DATABASE_URL, STORAGE_DIR, ...).
See README.md for the full list.
`)
}

type env struct {
	cfg   config.Config
	pool  *pgxpool.Pool
	store *blob.FS
	repo  *postgres.Store
	log   *slog.Logger
}

func open(ctx context.Context) (*env, func(), error) {
	cfg, err := config.Load()
	if err != nil {
		return nil, nil, fmt.Errorf("load config: %w", err)
	}
	logger, err := logging.New(os.Stderr, cfg.Log.Level, logging.FormatText)
	if err != nil {
		return nil, nil, err
	}
	pool, err := db.Connect(ctx, cfg.DB)
	if err != nil {
		return nil, nil, err
	}
	store, err := blob.NewFS(blob.Options{
		Dir:             cfg.Storage.Dir,
		Fsync:           cfg.Storage.Fsync,
		Compression:     string(cfg.Storage.Compression),
		ZstdLevel:       cfg.Storage.ZstdLevel,
		MinCompressSize: cfg.Storage.MinCompressSize,
	})
	if err != nil {
		pool.Close()
		return nil, nil, err
	}
	e := &env{cfg: cfg, pool: pool, store: store, repo: postgres.New(pool), log: logger}
	return e, pool.Close, nil
}

func flags(name string) *flag.FlagSet {
	fs := flag.NewFlagSet(name, flag.ExitOnError)
	return fs
}

func cmdMigrate(args []string) error {
	fs := flags("migrate")
	if err := fs.Parse(args); err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	e, closeFn, err := open(ctx)
	if err != nil {
		return err
	}
	defer closeFn()
	applied, err := db.Migrate(ctx, e.pool)
	if err != nil {
		return err
	}
	if len(applied) == 0 {
		fmt.Println("database is up to date")
		return nil
	}
	for _, m := range applied {
		fmt.Println("applied", m)
	}
	return nil
}

func cmdCreateKey(args []string) error {
	fs := flags("create-key")
	name := fs.String("name", "", "human readable key name (required)")
	scopesRaw := fs.String("scopes", "read,write", "comma separated scopes: read,write,admin")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *name == "" {
		return errors.New("-name is required")
	}
	if len(*name) > 128 {
		return errors.New("-name must be at most 128 characters")
	}
	scopes, err := auth.ParseScopes(*scopesRaw)
	if err != nil {
		return err
	}
	token, hash, prefix, err := auth.GenerateToken()
	if err != nil {
		return err
	}
	key := auth.Key{
		ID:        uuid.New(),
		Name:      *name,
		Hash:      hash,
		Prefix:    prefix,
		Scopes:    scopes,
		CreatedAt: time.Now().UTC(),
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	e, closeFn, err := open(ctx)
	if err != nil {
		return err
	}
	defer closeFn()
	if err := e.repo.CreateAPIKey(ctx, key); err != nil {
		return err
	}
	fmt.Printf("id:     %s\nname:   %s\nscopes: %s\nprefix: %s\ntoken:  %s\n\nStore the token now: it cannot be retrieved later.\n",
		key.ID, key.Name, *scopesRaw, key.Prefix, token)
	return nil
}

func cmdListKeys(args []string) error {
	fs := flags("list-keys")
	if err := fs.Parse(args); err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	e, closeFn, err := open(ctx)
	if err != nil {
		return err
	}
	defer closeFn()
	keys, err := e.repo.ListAPIKeys(ctx)
	if err != nil {
		return err
	}
	tw := tabwriter.NewWriter(os.Stdout, 2, 4, 2, ' ', 0)
	_, _ = fmt.Fprintln(tw, "ID\tNAME\tPREFIX\tSCOPES\tCREATED\tSTATUS")
	for _, k := range keys {
		status := "active"
		if k.RevokedAt != nil {
			status = "revoked"
		}
		_, _ = fmt.Fprintf(tw, "%s\t%s\t%s\t%v\t%s\t%s\n", k.ID, k.Name, k.Prefix, k.Scopes, k.CreatedAt.Format(time.RFC3339), status)
	}
	return tw.Flush()
}

func cmdRevokeKey(args []string) error {
	fs := flags("revoke-key")
	idRaw := fs.String("id", "", "api key id (required)")
	if err := fs.Parse(args); err != nil {
		return err
	}
	id, err := uuid.Parse(*idRaw)
	if err != nil {
		return fmt.Errorf("invalid -id: %w", err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	e, closeFn, err := open(ctx)
	if err != nil {
		return err
	}
	defer closeFn()
	ok, err := e.repo.RevokeAPIKey(ctx, id)
	if err != nil {
		return err
	}
	if !ok {
		return fmt.Errorf("key %s not found or already revoked", id)
	}
	fmt.Println("revoked", id)
	return nil
}

func cmdGC(args []string) error {
	fs := flags("gc")
	dryRun := fs.Bool("dry-run", false, "report only, do not delete")
	retention := fs.Duration("retention", time.Hour, "protect blobs younger than this")
	trashRetention := fs.Duration("trash-retention", 0, "purge recycle-bin entries older than this (0 uses config)")
	auditRetention := fs.Duration("audit-retention", 0, "prune audit events older than this (0 uses config)")
	limit := fs.Int("limit", 1000, "maximum rows handled per category per run")
	if err := fs.Parse(args); err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Minute)
	defer cancel()
	e, closeFn, err := open(ctx)
	if err != nil {
		return err
	}
	defer closeFn()
	svc, err := service.New(service.Options{
		Repository:          e.repo,
		Blobs:               e.store,
		Spooler:             e.store,
		MaxUploadBytes:      e.cfg.HTTP.MaxUploadBytes,
		Logger:              e.log,
		QuotaBytesPerKey:    e.cfg.Quota.MaxBytesPerKey,
		QuotaFilesPerKey:    e.cfg.Quota.MaxFilesPerKey,
		QuotaStorageBytes:   e.cfg.Quota.MaxStorageBytes,
		AllowedContentTypes: e.cfg.Upload.AllowedContentTypes,
		TrashRetention:      e.cfg.Storage.TrashRetention,
		AuditRetention:      e.cfg.Storage.AuditRetention,
	})
	if err != nil {
		return err
	}
	report, err := svc.GC(ctx, service.GCOptions{
		DryRun:         *dryRun,
		Retention:      *retention,
		TrashRetention: *trashRetention,
		AuditRetention: *auditRetention,
		Limit:          *limit,
	})
	if err != nil {
		return err
	}
	fmt.Printf("dry_run=%v skipped=%v trash_purged=%d blob_rows_deleted=%d blob_files_deleted=%d orphan_files=%d orphan_files_deleted=%d audit_pruned=%d\n",
		report.DryRun, report.Skipped, report.TrashPurged, report.BlobRowsDeleted, report.BlobFilesDeleted,
		report.OrphanFilesFound, report.OrphanFilesDelete, report.AuditPruned)
	return nil
}

func cmdStats(args []string) error {
	fs := flags("stats")
	if err := fs.Parse(args); err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	e, closeFn, err := open(ctx)
	if err != nil {
		return err
	}
	defer closeFn()
	st, err := e.repo.Stats(ctx)
	if err != nil {
		return err
	}
	fmt.Printf("active_files=%d deleted_files=%d blob_rows=%d plaintext_bytes=%d stored_bytes=%d\n",
		st.ActiveFiles, st.DeletedFiles, st.BlobRows, st.BlobBytes, st.StoredSize)
	return nil
}

func cmdAudit(args []string) error {
	fs := flags("audit")
	limit := fs.Int("limit", 100, "maximum events to show (1-1000)")
	action := fs.String("action", "", "filter by action (e.g. file.delete)")
	keyID := fs.String("key", "", "filter by actor key id")
	fileID := fs.String("file", "", "filter by file id")
	hashHex := fs.String("hash", "", "filter by content hash (64 hex chars)")
	since := fs.String("since", "", "lower time bound: RFC3339 or relative duration (e.g. 24h)")
	until := fs.String("until", "", "exclusive upper time bound: RFC3339 or relative duration")
	format := fs.String("format", "table", "output format: table or csv")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *format != "table" && *format != "csv" {
		return fmt.Errorf("invalid -format %q (want table or csv)", *format)
	}

	query := domain.AuditQuery{Limit: *limit, Action: *action}
	now := time.Now()
	if *since != "" {
		ts, err := parseAuditTime(*since, now)
		if err != nil {
			return fmt.Errorf("invalid -since: %w", err)
		}
		query.After = &ts
	}
	if *until != "" {
		ts, err := parseAuditTime(*until, now)
		if err != nil {
			return fmt.Errorf("invalid -until: %w", err)
		}
		query.Before = &ts
	}
	if *keyID != "" {
		id, err := uuid.Parse(*keyID)
		if err != nil {
			return fmt.Errorf("invalid -key: %w", err)
		}
		query.ActorKeyID = id
	}
	if *fileID != "" {
		id, err := uuid.Parse(*fileID)
		if err != nil {
			return fmt.Errorf("invalid -file: %w", err)
		}
		query.FileID = id
	}
	if *hashHex != "" {
		h, err := blob.ParseHash(*hashHex)
		if err != nil {
			return fmt.Errorf("invalid -hash: %w", err)
		}
		query.Hash = &h
	}

	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	e, closeFn, err := open(ctx)
	if err != nil {
		return err
	}
	defer closeFn()
	events, err := e.repo.ListAudit(ctx, query)
	if err != nil {
		return err
	}
	if *format == "csv" {
		return writeAuditCSV(events)
	}
	tw := tabwriter.NewWriter(os.Stdout, 2, 4, 2, ' ', 0)
	_, _ = fmt.Fprintln(tw, "TIME\tACTION\tOUTCOME\tACTOR\tFILE\tSIZE\tHASH\tREQUEST_ID\tREMOTE")
	for _, ev := range events {
		actor := ev.ActorKeyID.String()
		if ev.ActorKeyID == uuid.Nil {
			actor = "system"
		}
		fileID := ev.FileID.String()
		if ev.FileID == uuid.Nil {
			fileID = "-"
		}
		hash := "-"
		if ev.Hash != nil {
			hash = blob.HashHex(*ev.Hash)
		}
		_, _ = fmt.Fprintf(tw, "%s\t%s\t%s\t%s\t%s\t%d\t%s\t%s\t%s\n",
			ev.CreatedAt.UTC().Format(time.RFC3339), ev.Action, ev.Outcome, actor, fileID,
			ev.Size, hash, ev.RequestID, ev.RemoteAddr)
	}
	return tw.Flush()
}

func writeAuditCSV(events []domain.AuditEvent) error {
	w := csv.NewWriter(os.Stdout)
	header := []string{"time", "action", "outcome", "actor_key_id", "file_id", "size_bytes", "hash", "request_id", "remote_addr"}
	if err := w.Write(header); err != nil {
		return err
	}
	for _, ev := range events {
		hash := ""
		if ev.Hash != nil {
			hash = blob.HashHex(*ev.Hash)
		}
		row := []string{
			ev.CreatedAt.UTC().Format(time.RFC3339Nano), ev.Action, ev.Outcome,
			ev.ActorKeyID.String(), ev.FileID.String(), strconv.FormatInt(ev.Size, 10),
			hash, ev.RequestID, ev.RemoteAddr,
		}
		if err := w.Write(row); err != nil {
			return err
		}
	}
	w.Flush()
	return w.Error()
}

// parseAuditTime accepts RFC3339 timestamps or relative durations such as 24h.
func parseAuditTime(v string, now time.Time) (time.Time, error) {
	if d, err := time.ParseDuration(v); err == nil {
		return now.Add(-d).UTC(), nil
	}
	return time.Parse(time.RFC3339, v)
}

func cmdVerify(args []string) error {
	fs := flags("verify")
	limit := fs.Int("limit", 0, "stop after N blobs (0 = all)")
	if err := fs.Parse(args); err != nil {
		return err
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	e, closeFn, err := open(ctx)
	if err != nil {
		return err
	}
	defer closeFn()
	checked, failed := 0, 0
	err = e.store.Scan(ctx, func(hash [32]byte, desc blob.Descriptor, scanErr error) error {
		checked++
		if scanErr != nil {
			failed++
			_, _ = fmt.Fprintf(os.Stderr, "FAIL %s: %v\n", blob.HashHex(hash), scanErr)
		} else if err := blob.Verify(ctx, e.store, desc.Hash); err != nil {
			failed++
			_, _ = fmt.Fprintf(os.Stderr, "FAIL %s: %v\n", blob.HashHex(desc.Hash), err)
		}
		if *limit > 0 && checked >= *limit {
			return errStop
		}
		return nil
	})
	if err != nil && !errors.Is(err, errStop) {
		return err
	}
	fmt.Printf("verified=%d failed=%d\n", checked, failed)
	if failed > 0 {
		return fmt.Errorf("%d blob(s) failed verification", failed)
	}
	return nil
}

var errStop = errors.New("stop iteration")

func cmdCleanTmp(args []string) error {
	fs := flags("clean-tmp")
	age := fs.Duration("age", 24*time.Hour, "remove temp files older than this")
	if err := fs.Parse(args); err != nil {
		return err
	}
	e, closeFn, err := open(context.Background())
	if err != nil {
		return err
	}
	defer closeFn()
	removed, err := e.store.CleanTmp(*age)
	if err != nil {
		return err
	}
	fmt.Println("removed", removed, "temp files")
	return nil
}
