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
	"strings"
	"text/tabwriter"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/123panNextGen/123png-server/internal/account"
	"github.com/123panNextGen/123png-server/internal/auth"
	"github.com/123panNextGen/123png-server/internal/config"
	"github.com/123panNextGen/123png-server/internal/db"
	"github.com/123panNextGen/123png-server/internal/domain"
	"github.com/123panNextGen/123png-server/internal/logging"
	"github.com/123panNextGen/123png-server/internal/p2p"
	"github.com/123panNextGen/123png-server/internal/service"
	"github.com/123panNextGen/123png-server/internal/storage/blob"
	partstore "github.com/123panNextGen/123png-server/internal/storage/upload"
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
	case "create-user":
		err = cmdCreateUser(args)
	case "list-users":
		err = cmdListUsers(args)
	case "reset-password":
		err = cmdResetPassword(args)
	case "set-user-status":
		err = cmdSetUserStatus(args)
	case "set-admin":
		err = cmdSetAdmin(args)
	case "create-key":
		err = cmdCreateKey(args)
	case "list-keys":
		err = cmdListKeys(args)
	case "revoke-key":
		err = cmdRevokeKey(args)
	case "rotate-key":
		err = cmdRotateKey(args)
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
  create-user            Create a user (password optional for machine users)
  list-users             List users
  reset-password         Reset a user's password (revokes sessions)
  set-user-status        Enable/disable a user
  set-admin              Grant or revoke the administrator role
  create-key             Create an API key (token is printed once)
  list-keys              List API keys
  revoke-key             Revoke an API key
  rotate-key             Replace a key (old key is revoked)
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
	userRef := fs.String("user", "", "user id or username to attach the key to (default: create a machine user)")
	expiresIn := fs.Duration("expires-in", 0, "key lifetime (0 = never expires, max 10 years)")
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
	if *expiresIn < 0 || *expiresIn > account.MaxAPIKeyLifetime {
		return fmt.Errorf("-expires-in must be between 0 and %s", account.MaxAPIKeyLifetime)
	}
	token, hash, prefix, err := auth.GenerateToken()
	if err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	e, closeFn, err := open(ctx)
	if err != nil {
		return err
	}
	defer closeFn()

	user, err := resolveUser(ctx, e.repo, *userRef)
	if err != nil {
		return err
	}
	if user == nil {
		// Backwards-compatible behaviour: create a machine account.
		now := time.Now().UTC()
		user = &domain.User{
			ID:        uuid.New(),
			Username:  "machine-" + strings.ReplaceAll(uuid.NewString(), "-", ""),
			Status:    domain.UserActive,
			CreatedAt: now,
			UpdatedAt: now,
		}
		if err := e.repo.CreateUser(ctx, *user, ""); err != nil {
			return fmt.Errorf("create machine user: %w", err)
		}
	}
	for _, sc := range scopes {
		if sc == auth.ScopeAdmin && !user.IsAdmin {
			return fmt.Errorf("user %s is not an administrator; cannot grant the admin scope", user.Username)
		}
	}
	now := time.Now().UTC()
	var expiresAt *time.Time
	if *expiresIn > 0 {
		t := now.Add(*expiresIn)
		expiresAt = &t
	}
	key := auth.Key{
		ID:        uuid.New(),
		UserID:    user.ID,
		Name:      *name,
		Hash:      hash,
		Prefix:    prefix,
		Scopes:    scopes,
		CreatedAt: now,
		ExpiresAt: expiresAt,
	}
	if err := e.repo.CreateAPIKey(ctx, key); err != nil {
		return err
	}
	expires := "never"
	if key.ExpiresAt != nil {
		expires = key.ExpiresAt.Format(time.RFC3339)
	}
	fmt.Printf("id:      %s\nuser:    %s (%s)\nname:    %s\nscopes:  %s\nprefix:  %s\nexpires: %s\ntoken:   %s\n\nStore the token now: it cannot be retrieved later.\n",
		key.ID, user.Username, user.ID, key.Name, *scopesRaw, key.Prefix, expires, token)
	return nil
}

func cmdCreateUser(args []string) error {
	fs := flags("create-user")
	username := fs.String("username", "", "unique username (3-32 chars, required)")
	email := fs.String("email", "", "optional email address")
	password := fs.String("password", "", "optional password (empty creates a machine account)")
	admin := fs.Bool("admin", false, "grant administrator role")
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
	svc, err := accountService(e)
	if err != nil {
		return err
	}
	user, err := svc.CreateUser(ctx, account.RegisterRequest{
		Username: *username,
		Email:    *email,
		Password: *password,
	}, *admin)
	if err != nil {
		return err
	}
	fmt.Printf("id:       %s\nusername: %s\nadmin:    %v\nstatus:   %s\n", user.ID, user.Username, user.IsAdmin, user.Status)
	return nil
}

func cmdListUsers(args []string) error {
	fs := flags("list-users")
	limit := fs.Int("limit", 100, "maximum users to show")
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
	users, err := e.repo.ListUsers(ctx, *limit)
	if err != nil {
		return err
	}
	tw := tabwriter.NewWriter(os.Stdout, 2, 4, 2, ' ', 0)
	_, _ = fmt.Fprintln(tw, "ID\tUSERNAME\tEMAIL\tADMIN\tSTATUS\tCREATED\tLAST_LOGIN")
	for _, u := range users {
		email := "-"
		if u.Email != nil {
			email = *u.Email
		}
		last := "-"
		if u.LastLoginAt != nil {
			last = u.LastLoginAt.Format(time.RFC3339)
		}
		_, _ = fmt.Fprintf(tw, "%s\t%s\t%s\t%v\t%s\t%s\t%s\n",
			u.ID, u.Username, email, u.IsAdmin, u.Status, u.CreatedAt.Format(time.RFC3339), last)
	}
	return tw.Flush()
}

func cmdResetPassword(args []string) error {
	fs := flags("reset-password")
	userRef := fs.String("user", "", "user id or username (required)")
	password := fs.String("password", "", "new password (required)")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *userRef == "" || *password == "" {
		return errors.New("-user and -password are required")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	e, closeFn, err := open(ctx)
	if err != nil {
		return err
	}
	defer closeFn()
	user, err := resolveUser(ctx, e.repo, *userRef)
	if err != nil {
		return err
	}
	if user == nil {
		return fmt.Errorf("user %q not found", *userRef)
	}
	svc, err := accountService(e)
	if err != nil {
		return err
	}
	if err := svc.SetPassword(ctx, user.ID, *password); err != nil {
		return err
	}
	fmt.Println("password updated; all sessions revoked")
	return nil
}

func cmdSetUserStatus(args []string) error {
	fs := flags("set-user-status")
	userRef := fs.String("user", "", "user id or username (required)")
	status := fs.String("status", "", "active or disabled (required)")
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
	user, err := resolveUser(ctx, e.repo, *userRef)
	if err != nil {
		return err
	}
	if user == nil {
		return fmt.Errorf("user %q not found", *userRef)
	}
	svc, err := accountService(e)
	if err != nil {
		return err
	}
	admin := auth.Principal{IsAdmin: true, Scopes: map[auth.Scope]bool{auth.ScopeAdmin: true}}
	st := domain.UserStatus(*status)
	updated, err := svc.UpdateUser(ctx, admin, user.ID, account.UpdateUserParams{Status: &st})
	if err != nil {
		return err
	}
	fmt.Printf("user %s status=%s\n", updated.Username, updated.Status)
	return nil
}

func cmdSetAdmin(args []string) error {
	fs := flags("set-admin")
	userRef := fs.String("user", "", "user id or username (required)")
	adminFlag := fs.Bool("admin", true, "grant (true) or revoke (false) administrator role")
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
	user, err := resolveUser(ctx, e.repo, *userRef)
	if err != nil {
		return err
	}
	if user == nil {
		return fmt.Errorf("user %q not found", *userRef)
	}
	svc, err := accountService(e)
	if err != nil {
		return err
	}
	admin := auth.Principal{IsAdmin: true, Scopes: map[auth.Scope]bool{auth.ScopeAdmin: true}}
	updated, err := svc.UpdateUser(ctx, admin, user.ID, account.UpdateUserParams{IsAdmin: adminFlag})
	if err != nil {
		return err
	}
	fmt.Printf("user %s is_admin=%v\n", updated.Username, updated.IsAdmin)
	return nil
}

// resolveUser resolves a user reference by UUID or username/email. A nil user
// with nil error means the reference was empty.
func resolveUser(ctx context.Context, repo *postgres.Store, ref string) (*domain.User, error) {
	ref = strings.TrimSpace(ref)
	if ref == "" {
		return nil, nil
	}
	if id, err := uuid.Parse(ref); err == nil {
		user, err := repo.GetUser(ctx, id)
		if err != nil {
			if errors.Is(err, domain.ErrNotFound) {
				return nil, nil
			}
			return nil, err
		}
		return &user, nil
	}
	user, _, err := repo.FindUserByLogin(ctx, ref)
	if err != nil {
		if errors.Is(err, domain.ErrNotFound) {
			return nil, nil
		}
		return nil, err
	}
	return &user, nil
}

func accountService(e *env) (*account.Service, error) {
	return account.New(account.Options{
		Repository:          e.repo,
		Logger:              e.log,
		SessionTTL:          e.cfg.Auth.SessionTTL,
		BcryptCost:          e.cfg.Auth.BcryptCost,
		RegistrationEnabled: true,
	})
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
	now := time.Now()
	tw := tabwriter.NewWriter(os.Stdout, 2, 4, 2, ' ', 0)
	_, _ = fmt.Fprintln(tw, "ID\tUSER\tNAME\tPREFIX\tSCOPES\tCREATED\tEXPIRES\tSTATUS")
	for _, k := range keys {
		status := "active"
		switch {
		case k.RevokedAt != nil:
			status = "revoked"
		case k.Expired(now):
			status = "expired"
		}
		expires := "never"
		if k.ExpiresAt != nil {
			expires = k.ExpiresAt.Format(time.RFC3339)
		}
		_, _ = fmt.Fprintf(tw, "%s\t%s\t%s\t%s\t%v\t%s\t%s\t%s\n",
			k.ID, k.Username, k.Name, k.Prefix, k.Scopes, k.CreatedAt.Format(time.RFC3339), expires, status)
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

func cmdRotateKey(args []string) error {
	fs := flags("rotate-key")
	idRaw := fs.String("id", "", "api key id to replace (required)")
	expiresIn := fs.Duration("expires-in", -1, "new lifetime (-1 preserves the old expiry, 0 = never expires)")
	if err := fs.Parse(args); err != nil {
		return err
	}
	id, err := uuid.Parse(*idRaw)
	if err != nil {
		return fmt.Errorf("invalid -id: %w", err)
	}
	if *expiresIn < -1 || *expiresIn > account.MaxAPIKeyLifetime {
		return fmt.Errorf("-expires-in must be between -1 and %s", account.MaxAPIKeyLifetime)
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
	var old *auth.Key
	for i := range keys {
		if keys[i].ID == id {
			old = &keys[i]
			break
		}
	}
	if old == nil {
		return fmt.Errorf("key %s not found", id)
	}
	if old.RevokedAt != nil {
		return fmt.Errorf("key %s is already revoked", id)
	}
	svc, err := accountService(e)
	if err != nil {
		return err
	}
	var expiresPtr *time.Duration
	if *expiresIn >= 0 {
		d := *expiresIn
		expiresPtr = &d
	}
	key, token, err := svc.RotateAPIKey(ctx, account.RotateAPIKeyRequest{
		Principal: auth.Principal{UserID: old.UserID, Username: old.Username, Name: old.Username},
		ID:        id, ExpiresIn: expiresPtr,
	})
	if err != nil {
		return err
	}
	expires := "never"
	if key.ExpiresAt != nil {
		expires = key.ExpiresAt.Format(time.RFC3339)
	}
	fmt.Printf("old_id:  %s\nid:      %s\nname:    %s\nscopes:  %v\nexpires: %s\ntoken:   %s\n",
		old.ID, key.ID, key.Name, key.Scopes, expires, token)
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
	parts, err := partstore.New(e.cfg.Storage.Dir, e.cfg.Storage.Fsync)
	if err != nil {
		return err
	}
	svc, err := service.New(service.Options{
		Repository:          e.repo,
		Blobs:               e.store,
		Spooler:             e.store,
		Parts:               parts,
		PartSize:            e.cfg.Upload.PartSize,
		UploadTTL:           e.cfg.Upload.SessionTTL,
		MaxActiveUploads:    e.cfg.Upload.MaxActive,
		MaxUploadBytes:      e.cfg.HTTP.MaxUploadBytes,
		Logger:              e.log,
		QuotaBytesPerKey:    e.cfg.Quota.MaxBytesPerKey,
		QuotaFilesPerKey:    e.cfg.Quota.MaxFilesPerKey,
		QuotaStorageBytes:   e.cfg.Quota.MaxStorageBytes,
		AllowedContentTypes: e.cfg.Upload.AllowedContentTypes,
		TrashRetention:      e.cfg.Storage.TrashRetention,
		AuditRetention:      e.cfg.Storage.AuditRetention,
		SharePasswordCost:   e.cfg.Auth.BcryptCost,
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
	var p2pPeersDeleted int64
	if !*dryRun && e.cfg.P2P.Enabled {
		p2pPeersDeleted, err = e.repo.DeleteExpiredP2PPeers(ctx, time.Now().UTC().Add(-p2p.PeerCleanupGrace), *limit)
		if err != nil {
			return err
		}
	}
	fmt.Printf("dry_run=%v skipped=%v trash_purged=%d blob_rows_deleted=%d blob_files_deleted=%d orphan_files=%d orphan_files_deleted=%d uploads_deleted=%d audit_pruned=%d p2p_peers_deleted=%d\n",
		report.DryRun, report.Skipped, report.TrashPurged, report.BlobRowsDeleted, report.BlobFilesDeleted,
		report.OrphanFilesFound, report.OrphanFilesDelete, report.UploadsDeleted, report.AuditPruned, p2pPeersDeleted)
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
	userID := fs.String("user", "", "filter by actor user id")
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
	if *userID != "" {
		id, err := uuid.Parse(*userID)
		if err != nil {
			return fmt.Errorf("invalid -user: %w", err)
		}
		query.ActorUserID = id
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
	_, _ = fmt.Fprintln(tw, "TIME\tACTION\tOUTCOME\tACTOR_USER\tACTOR_KEY\tFILE\tSIZE\tHASH\tREQUEST_ID\tREMOTE")
	for _, ev := range events {
		actorUser := ev.ActorUserID.String()
		if ev.ActorUserID == uuid.Nil {
			actorUser = "system"
		}
		actorKey := ev.ActorKeyID.String()
		if ev.ActorKeyID == uuid.Nil {
			actorKey = "-"
		}
		fileID := ev.FileID.String()
		if ev.FileID == uuid.Nil {
			fileID = "-"
		}
		hash := "-"
		if ev.Hash != nil {
			hash = blob.HashHex(*ev.Hash)
		}
		_, _ = fmt.Fprintf(tw, "%s\t%s\t%s\t%s\t%s\t%s\t%d\t%s\t%s\t%s\n",
			ev.CreatedAt.UTC().Format(time.RFC3339), ev.Action, ev.Outcome, actorUser, actorKey, fileID,
			ev.Size, hash, ev.RequestID, ev.RemoteAddr)
	}
	return tw.Flush()
}

func writeAuditCSV(events []domain.AuditEvent) error {
	w := csv.NewWriter(os.Stdout)
	header := []string{"time", "action", "outcome", "actor_user_id", "actor_key_id", "file_id", "size_bytes", "hash", "request_id", "remote_addr"}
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
			ev.ActorUserID.String(), ev.ActorKeyID.String(), ev.FileID.String(), strconv.FormatInt(ev.Size, 10),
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
	limit := fs.Int("limit", 0, "stop after N blobs per pass (0 = all)")
	checkDisk := fs.Bool("disk", true, "verify payload files on disk (hash + size)")
	checkDB := fs.Bool("db", true, "check every DB blob row has a readable payload file")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if !*checkDisk && !*checkDB {
		return errors.New("at least one of -disk or -db must be enabled")
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	e, closeFn, err := open(ctx)
	if err != nil {
		return err
	}
	defer closeFn()

	checked, failed, dbChecked, missing := 0, 0, 0, 0
	if *checkDisk {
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
	}

	if *checkDB {
		remaining := *limit
		var after *[32]byte
		for {
			pageLimit := 1000
			if remaining > 0 && remaining < pageLimit {
				pageLimit = remaining
			}
			rows, err := e.repo.ListBlobsAfter(ctx, after, pageLimit)
			if err != nil {
				return err
			}
			for i := range rows {
				b := rows[i]
				dbChecked++
				desc, statErr := e.store.Stat(ctx, b.Hash)
				switch {
				case blob.IsNotFound(statErr):
					missing++
					_, _ = fmt.Fprintf(os.Stderr, "MISSING %s (metadata size=%d)\n", blob.HashHex(b.Hash), b.Size)
				case statErr != nil:
					failed++
					_, _ = fmt.Fprintf(os.Stderr, "FAIL %s: %v\n", blob.HashHex(b.Hash), statErr)
				case desc.Size != b.Size:
					failed++
					_, _ = fmt.Fprintf(os.Stderr, "FAIL %s: metadata size=%d payload size=%d\n", blob.HashHex(b.Hash), b.Size, desc.Size)
				}
				if remaining > 0 {
					remaining--
					if remaining == 0 {
						break
					}
				}
			}
			if len(rows) < pageLimit || (remaining == 0 && *limit > 0) || len(rows) == 0 {
				break
			}
			last := rows[len(rows)-1].Hash
			after = &last
		}
	}

	fmt.Printf("verified=%d failed=%d db_checked=%d missing=%d\n", checked, failed, dbChecked, missing)
	if failed > 0 || missing > 0 {
		return fmt.Errorf("%d blob(s) failed verification, %d missing", failed, missing)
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
