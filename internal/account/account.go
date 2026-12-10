// Package account implements user registration, login sessions, self-service
// API keys and administrator user management.
package account

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net/mail"
	"regexp"
	"strings"
	"time"
	"unicode"

	"github.com/google/uuid"
	"golang.org/x/crypto/bcrypt"

	"github.com/123panNextGen/123png-server/internal/alert"
	"github.com/123panNextGen/123png-server/internal/auth"
	"github.com/123panNextGen/123png-server/internal/domain"
	"github.com/123panNextGen/123png-server/internal/metrics"
	"github.com/123panNextGen/123png-server/internal/reqmeta"
)

// ErrInvalidCredentials is intentionally generic to avoid user enumeration.
var ErrInvalidCredentials = errors.New("invalid username or password")

// Password and username limits.
const (
	MinPasswordLength = 8
	MaxPasswordBytes  = 72 // bcrypt input limit
	DefaultSessionTTL = 30 * 24 * time.Hour
	DefaultBcryptCost = 12
	MinBcryptCost     = 4
	MaxBcryptCost     = 16
	// MaxAPIKeyLifetime bounds explicit key expiry (10 years).
	MaxAPIKeyLifetime = 10 * 365 * 24 * time.Hour
)

var usernameRE = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9_.-]{2,31}$`)

// Repository is the persistence interface required by the account service.
type Repository interface {
	CreateUser(ctx context.Context, user domain.User, passwordHash string) error
	FindUserByLogin(ctx context.Context, login string) (domain.User, string, error)
	GetUser(ctx context.Context, id uuid.UUID) (domain.User, error)
	ListUsers(ctx context.Context, limit int) ([]domain.User, error)
	CountActiveAdmins(ctx context.Context) (int64, error)
	UpdateUserStatus(ctx context.Context, id uuid.UUID, status domain.UserStatus, now time.Time) (domain.User, error)
	UpdateUserAdmin(ctx context.Context, id uuid.UUID, admin bool, now time.Time) (domain.User, error)
	SetUserPassword(ctx context.Context, id uuid.UUID, passwordHash string, now time.Time) error
	UpdateLastLogin(ctx context.Context, id uuid.UUID, at time.Time) error

	CreateSession(ctx context.Context, session domain.Session) error
	RevokeSession(ctx context.Context, id uuid.UUID, now time.Time) (bool, error)
	RevokeSessionForUser(ctx context.Context, id, userID uuid.UUID, now time.Time) (bool, error)
	RevokeOtherSessions(ctx context.Context, userID, keepID uuid.UUID, now time.Time) (int64, error)
	RevokeUserSessions(ctx context.Context, userID uuid.UUID, now time.Time) (int64, error)
	ListSessions(ctx context.Context, userID uuid.UUID, now time.Time, limit int) ([]domain.Session, error)

	CreateAPIKey(ctx context.Context, key auth.Key) error
	GetAPIKeyForUser(ctx context.Context, id, userID uuid.UUID) (auth.Key, error)
	ListAPIKeysByUser(ctx context.Context, userID uuid.UUID) ([]auth.Key, error)
	RevokeAPIKeyForUser(ctx context.Context, id, userID uuid.UUID) (bool, [32]byte, error)
	RotateAPIKeyForUser(ctx context.Context, oldID, userID uuid.UUID, key auth.Key, now time.Time) ([32]byte, error)

	RecordAudit(ctx context.Context, ev domain.AuditEvent) error
}

// Options configures the account service.
type Options struct {
	Repository          Repository
	Logger              *slog.Logger
	Metrics             *metrics.Registry
	Now                 func() time.Time
	NewID               func() uuid.UUID
	SessionTTL          time.Duration
	BcryptCost          int
	RegistrationEnabled bool
	// InvalidateKey drops a cached API key after revocation.
	InvalidateKey func(hash [32]byte)
	// InvalidateAllKeys flushes the key cache after a user is disabled or a
	// password reset, where individual key hashes are not known.
	InvalidateAllKeys func()
	// Alerts optionally delivers selected audit events to a webhook.
	Alerts *alert.Dispatcher
}

// Service implements account use cases.
type Service struct {
	repo          Repository
	logger        *slog.Logger
	sessionTTL    time.Duration
	bcryptCost    int
	registration  bool
	now           func() time.Time
	newID         func() uuid.UUID
	dummyHash     []byte
	invalidate    func([32]byte)
	invalidateAll func()
	alerts        *alert.Dispatcher

	registered   *metrics.Counter
	loginsOK     *metrics.Counter
	loginsFailed *metrics.Counter
	keysCreated  *metrics.Counter
}

// New validates options and builds the service.
func New(opts Options) (*Service, error) {
	if opts.Repository == nil {
		return nil, errors.New("account: repository is required")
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
	if opts.SessionTTL <= 0 {
		opts.SessionTTL = DefaultSessionTTL
	}
	if opts.BcryptCost == 0 {
		opts.BcryptCost = DefaultBcryptCost
	}
	if opts.BcryptCost < MinBcryptCost || opts.BcryptCost > MaxBcryptCost {
		return nil, fmt.Errorf("account: bcrypt cost must be between %d and %d", MinBcryptCost, MaxBcryptCost)
	}
	dummy, err := bcrypt.GenerateFromPassword([]byte("dummy-password-for-timing"), opts.BcryptCost)
	if err != nil {
		return nil, fmt.Errorf("account: prepare dummy password hash: %w", err)
	}
	s := &Service{
		repo:          opts.Repository,
		logger:        opts.Logger,
		sessionTTL:    opts.SessionTTL,
		bcryptCost:    opts.BcryptCost,
		registration:  opts.RegistrationEnabled,
		now:           opts.Now,
		newID:         opts.NewID,
		dummyHash:     dummy,
		invalidate:    opts.InvalidateKey,
		invalidateAll: opts.InvalidateAllKeys,
		alerts:        opts.Alerts,
	}
	if opts.Metrics != nil {
		s.registered = opts.Metrics.Counter("auth_registrations_total", "Successful user registrations.", nil)
		s.loginsOK = opts.Metrics.Counter("auth_logins_total", "Login attempts.", map[string]string{"result": "success"})
		s.loginsFailed = opts.Metrics.Counter("auth_logins_total", "Login attempts.", map[string]string{"result": "failure"})
		s.keysCreated = opts.Metrics.Counter("auth_api_keys_created_total", "API keys created.", nil)
	}
	return s, nil
}

// RegisterRequest describes a self-service registration.
type RegisterRequest struct {
	Username string
	Email    string
	Password string
}

// LoginRequest describes a login attempt (username or email).
type LoginRequest struct {
	Login    string
	Password string
}

// AuthResult is returned by registration and login.
type AuthResult struct {
	User      domain.User
	Token     string
	SessionID uuid.UUID
	ExpiresAt time.Time
}

// Register creates a user and an initial session.
func (s *Service) Register(ctx context.Context, req RegisterRequest) (AuthResult, error) {
	if !s.registration {
		return AuthResult{}, fmt.Errorf("%w: self-service registration is disabled", domain.ErrForbidden)
	}
	username, email, err := ValidateRegistration(req.Username, req.Email, req.Password)
	if err != nil {
		return AuthResult{}, err
	}
	hash, err := s.hashPassword(req.Password)
	if err != nil {
		return AuthResult{}, err
	}
	now := s.now().UTC()
	user := domain.User{
		ID:        s.newID(),
		Username:  username,
		Email:     email,
		Status:    domain.UserActive,
		CreatedAt: now,
		UpdatedAt: now,
	}
	if err := s.repo.CreateUser(ctx, user, hash); err != nil {
		return AuthResult{}, err
	}
	if s.registered != nil {
		s.registered.Inc()
	}
	res, err := s.issueSession(ctx, user, domain.ActionUserRegister)
	if err != nil {
		return AuthResult{}, err
	}
	s.logger.InfoContext(ctx, "user registered", "user_id", user.ID, "username", user.Username)
	return res, nil
}

// CreateUser creates a user without a self-service session (admin CLI).
func (s *Service) CreateUser(ctx context.Context, req RegisterRequest, isAdmin bool) (domain.User, error) {
	username, email, err := ValidateRegistration(req.Username, req.Email, req.Password)
	if err != nil {
		// A password may be omitted for machine users created by the CLI.
		if req.Password != "" {
			return domain.User{}, err
		}
		username, email, err = validateProfile(req.Username, req.Email)
		if err != nil {
			return domain.User{}, err
		}
	}
	hash := ""
	if req.Password != "" {
		hash, err = s.hashPassword(req.Password)
		if err != nil {
			return domain.User{}, err
		}
	}
	now := s.now().UTC()
	user := domain.User{
		ID:        s.newID(),
		Username:  username,
		Email:     email,
		IsAdmin:   isAdmin,
		Status:    domain.UserActive,
		CreatedAt: now,
		UpdatedAt: now,
	}
	if err := s.repo.CreateUser(ctx, user, hash); err != nil {
		return domain.User{}, err
	}
	s.audit(ctx, auth.Principal{}, domain.ActionUserRegister, "cli")
	return user, nil
}

// Login verifies credentials and creates a session.
func (s *Service) Login(ctx context.Context, req LoginRequest) (AuthResult, error) {
	login := strings.TrimSpace(req.Login)
	if login == "" || len(login) > 254 {
		return AuthResult{}, fmt.Errorf("%w: login is required", domain.ErrInvalid)
	}
	user, hash, err := s.repo.FindUserByLogin(ctx, login)
	if err != nil {
		if errors.Is(err, domain.ErrNotFound) {
			_ = bcrypt.CompareHashAndPassword(s.dummyHash, []byte(req.Password))
			s.observe(s.loginsFailed)
			return AuthResult{}, ErrInvalidCredentials
		}
		return AuthResult{}, err
	}
	if hash == "" {
		_ = bcrypt.CompareHashAndPassword(s.dummyHash, []byte(req.Password))
		s.observe(s.loginsFailed)
		return AuthResult{}, ErrInvalidCredentials
	}
	if err := bcrypt.CompareHashAndPassword([]byte(hash), []byte(req.Password)); err != nil {
		s.observe(s.loginsFailed)
		return AuthResult{}, ErrInvalidCredentials
	}
	if user.Status != domain.UserActive {
		return AuthResult{}, fmt.Errorf("%w: account is disabled", domain.ErrForbidden)
	}
	res, err := s.issueSession(ctx, user, domain.ActionUserLogin)
	if err != nil {
		return AuthResult{}, err
	}
	s.observe(s.loginsOK)
	return res, nil
}

// Logout revokes the current login session. API key principals are a no-op.
func (s *Service) Logout(ctx context.Context, p auth.Principal) error {
	if p.SessionID == uuid.Nil {
		return nil
	}
	if _, err := s.repo.RevokeSession(ctx, p.SessionID, s.now()); err != nil {
		return err
	}
	s.audit(ctx, p, domain.ActionUserLogout, "success")
	return nil
}

// ListSessions returns the caller's active login sessions.
func (s *Service) ListSessions(ctx context.Context, p auth.Principal, limit int) ([]domain.Session, error) {
	if p.UserID == uuid.Nil {
		return nil, domain.ErrForbidden
	}
	if limit <= 0 || limit > 1000 {
		limit = 100
	}
	return s.repo.ListSessions(ctx, p.UserID, s.now().UTC(), limit)
}

// RevokeSession revokes one of the caller's sessions by id.
func (s *Service) RevokeSession(ctx context.Context, p auth.Principal, id uuid.UUID) error {
	if p.UserID == uuid.Nil || id == uuid.Nil {
		return domain.ErrForbidden
	}
	ok, err := s.repo.RevokeSessionForUser(ctx, id, p.UserID, s.now().UTC())
	if err != nil {
		return err
	}
	if !ok {
		return domain.ErrNotFound
	}
	s.audit(ctx, p, domain.ActionSessionRevoke, "success")
	return nil
}

// RevokeOtherSessions keeps the current login session and revokes all others.
// With an API key caller there is no current session, so all sessions are
// revoked.
func (s *Service) RevokeOtherSessions(ctx context.Context, p auth.Principal) (int64, error) {
	if p.UserID == uuid.Nil {
		return 0, domain.ErrForbidden
	}
	n, err := s.repo.RevokeOtherSessions(ctx, p.UserID, p.SessionID, s.now().UTC())
	if err != nil {
		return 0, err
	}
	s.audit(ctx, p, domain.ActionSessionRevokeOthers, "success")
	return n, nil
}

// GetUser returns a user profile.
func (s *Service) GetUser(ctx context.Context, id uuid.UUID) (domain.User, error) {
	if id == uuid.Nil {
		return domain.User{}, fmt.Errorf("%w: user id is required", domain.ErrInvalid)
	}
	return s.repo.GetUser(ctx, id)
}

// CreateAPIKeyRequest describes a self-service API key.
type CreateAPIKeyRequest struct {
	Principal auth.Principal
	Name      string
	Scopes    []auth.Scope
	// ExpiresIn optionally sets a lifetime; zero means no expiry.
	ExpiresIn time.Duration
}

// CreateAPIKey issues a new API key for the authenticated user.
func (s *Service) CreateAPIKey(ctx context.Context, req CreateAPIKeyRequest) (auth.Key, string, error) {
	if req.Principal.UserID == uuid.Nil {
		return auth.Key{}, "", fmt.Errorf("%w: user is required", domain.ErrForbidden)
	}
	name, err := validateKeyName(req.Name)
	if err != nil {
		return auth.Key{}, "", err
	}
	scopes := req.Scopes
	if len(scopes) == 0 {
		scopes = []auth.Scope{auth.ScopeRead, auth.ScopeWrite}
	}
	seen := make(map[auth.Scope]bool, len(scopes))
	clean := make([]auth.Scope, 0, len(scopes))
	for _, sc := range scopes {
		if !sc.Valid() {
			return auth.Key{}, "", fmt.Errorf("%w: unknown scope %q", domain.ErrInvalid, sc)
		}
		if sc == auth.ScopeAdmin && !req.Principal.Has(auth.ScopeAdmin) {
			return auth.Key{}, "", fmt.Errorf("%w: an admin-scoped credential is required to create admin-scoped keys", domain.ErrForbidden)
		}
		if !seen[sc] {
			seen[sc] = true
			clean = append(clean, sc)
		}
	}
	token, hash, prefix, err := auth.GenerateToken()
	if err != nil {
		return auth.Key{}, "", err
	}
	now := s.now().UTC()
	expires, err := apiKeyExpiry(now, req.ExpiresIn)
	if err != nil {
		return auth.Key{}, "", err
	}
	key := auth.Key{
		ID:        s.newID(),
		UserID:    req.Principal.UserID,
		Name:      name,
		Hash:      hash,
		Prefix:    prefix,
		Scopes:    clean,
		CreatedAt: now,
		ExpiresAt: expires,
	}
	if err := s.repo.CreateAPIKey(ctx, key); err != nil {
		return auth.Key{}, "", err
	}
	if s.keysCreated != nil {
		s.keysCreated.Inc()
	}
	s.audit(ctx, req.Principal, domain.ActionKeyCreate, "success")
	return key, token, nil
}

// RotateAPIKeyRequest asks to replace one key with a newly generated one.
type RotateAPIKeyRequest struct {
	Principal auth.Principal
	ID        uuid.UUID
	// ExpiresIn nil preserves the old key's expiry policy. A non-nil zero
	// removes expiry; a positive value sets a new lifetime.
	ExpiresIn *time.Duration
}

// RotateAPIKey atomically issues a replacement key and revokes the old one.
// The old hash is evicted from the auth cache so it stops working immediately.
func (s *Service) RotateAPIKey(ctx context.Context, req RotateAPIKeyRequest) (auth.Key, string, error) {
	if req.Principal.UserID == uuid.Nil {
		return auth.Key{}, "", fmt.Errorf("%w: user is required", domain.ErrForbidden)
	}
	old, err := s.repo.GetAPIKeyForUser(ctx, req.ID, req.Principal.UserID)
	if err != nil {
		return auth.Key{}, "", err
	}
	if old.RevokedAt != nil {
		return auth.Key{}, "", domain.ErrNotFound
	}
	now := s.now().UTC()
	expires := old.ExpiresAt
	if req.ExpiresIn != nil {
		expires, err = apiKeyExpiry(now, *req.ExpiresIn)
		if err != nil {
			return auth.Key{}, "", err
		}
	} else if expires != nil && !now.Before(*expires) {
		return auth.Key{}, "", fmt.Errorf("%w: key already expired; provide a new expiry", domain.ErrInvalid)
	}
	token, hash, prefix, err := auth.GenerateToken()
	if err != nil {
		return auth.Key{}, "", err
	}
	key := auth.Key{
		ID: s.newID(), UserID: old.UserID, Name: old.Name, Hash: hash, Prefix: prefix,
		Scopes: old.Scopes, CreatedAt: now, ExpiresAt: expires,
	}
	oldHash, err := s.repo.RotateAPIKeyForUser(ctx, old.ID, req.Principal.UserID, key, now)
	if err != nil {
		return auth.Key{}, "", err
	}
	if s.invalidate != nil {
		s.invalidate(oldHash)
	}
	if s.keysCreated != nil {
		s.keysCreated.Inc()
	}
	s.audit(ctx, req.Principal, domain.ActionKeyRotate, "success")
	return key, token, nil
}

func apiKeyExpiry(now time.Time, lifetime time.Duration) (*time.Time, error) {
	if lifetime < 0 {
		return nil, fmt.Errorf("%w: expiry must not be negative", domain.ErrInvalid)
	}
	if lifetime > MaxAPIKeyLifetime {
		return nil, fmt.Errorf("%w: expiry exceeds the maximum of %s", domain.ErrInvalid, MaxAPIKeyLifetime)
	}
	if lifetime == 0 {
		return nil, nil
	}
	t := now.Add(lifetime)
	return &t, nil
}

// ListAPIKeys lists the authenticated user's API keys.
func (s *Service) ListAPIKeys(ctx context.Context, p auth.Principal) ([]auth.Key, error) {
	if p.UserID == uuid.Nil {
		return nil, fmt.Errorf("%w: user is required", domain.ErrForbidden)
	}
	return s.repo.ListAPIKeysByUser(ctx, p.UserID)
}

// RevokeAPIKey revokes one of the authenticated user's keys.
func (s *Service) RevokeAPIKey(ctx context.Context, p auth.Principal, id uuid.UUID) error {
	if p.UserID == uuid.Nil {
		return fmt.Errorf("%w: user is required", domain.ErrForbidden)
	}
	ok, hash, err := s.repo.RevokeAPIKeyForUser(ctx, id, p.UserID)
	if err != nil {
		return err
	}
	if !ok {
		return domain.ErrNotFound
	}
	if s.invalidate != nil {
		s.invalidate(hash)
	}
	s.audit(ctx, p, domain.ActionKeyRevoke, "success")
	return nil
}

// ListUsers lists users (administrators only).
func (s *Service) ListUsers(ctx context.Context, p auth.Principal, limit int) ([]domain.User, error) {
	if !p.Has(auth.ScopeAdmin) {
		return nil, domain.ErrForbidden
	}
	if limit <= 0 {
		limit = 100
	}
	if limit > 1000 {
		limit = 1000
	}
	return s.repo.ListUsers(ctx, limit)
}

// UpdateUserParams contains optional administrator changes.
type UpdateUserParams struct {
	Status  *domain.UserStatus
	IsAdmin *bool
}

// UpdateUser applies administrator changes and revokes sessions on disable.
func (s *Service) UpdateUser(ctx context.Context, p auth.Principal, id uuid.UUID, params UpdateUserParams) (domain.User, error) {
	if !p.Has(auth.ScopeAdmin) {
		return domain.User{}, domain.ErrForbidden
	}
	if params.Status == nil && params.IsAdmin == nil {
		return domain.User{}, fmt.Errorf("%w: no fields to update", domain.ErrInvalid)
	}
	if id == p.UserID {
		if params.Status != nil && *params.Status == domain.UserDisabled {
			return domain.User{}, fmt.Errorf("%w: cannot disable your own account", domain.ErrInvalid)
		}
		if params.IsAdmin != nil && !*params.IsAdmin {
			return domain.User{}, fmt.Errorf("%w: cannot remove your own administrator role", domain.ErrInvalid)
		}
	}
	user, err := s.repo.GetUser(ctx, id)
	if err != nil {
		return domain.User{}, err
	}
	removingAdmin := user.IsAdmin && ((params.Status != nil && *params.Status == domain.UserDisabled) || (params.IsAdmin != nil && !*params.IsAdmin))
	if removingAdmin {
		admins, err := s.repo.CountActiveAdmins(ctx)
		if err != nil {
			return domain.User{}, err
		}
		if admins <= 1 {
			return domain.User{}, fmt.Errorf("%w: cannot remove or disable the last active administrator", domain.ErrInvalid)
		}
	}
	now := s.now()
	if params.Status != nil {
		if !params.Status.Valid() {
			return domain.User{}, fmt.Errorf("%w: invalid status", domain.ErrInvalid)
		}
		user, err = s.repo.UpdateUserStatus(ctx, id, *params.Status, now)
		if err != nil {
			return domain.User{}, err
		}
		if *params.Status == domain.UserDisabled {
			if _, err := s.repo.RevokeUserSessions(ctx, id, now); err != nil {
				return domain.User{}, err
			}
			if s.invalidateAll != nil {
				s.invalidateAll()
			}
		}
	}
	if params.IsAdmin != nil {
		user, err = s.repo.UpdateUserAdmin(ctx, id, *params.IsAdmin, now)
		if err != nil {
			return domain.User{}, err
		}
	}
	s.audit(ctx, p, domain.ActionUserStatus, "success")
	s.logger.InfoContext(ctx, "user updated", "user_id", user.ID, "status", user.Status, "is_admin", user.IsAdmin)
	return user, nil
}

// SetPassword resets a user's password and revokes all sessions.
func (s *Service) SetPassword(ctx context.Context, userID uuid.UUID, password string) error {
	if err := validatePassword(password); err != nil {
		return err
	}
	hash, err := s.hashPassword(password)
	if err != nil {
		return err
	}
	now := s.now()
	if err := s.repo.SetUserPassword(ctx, userID, hash, now); err != nil {
		return err
	}
	if _, err := s.repo.RevokeUserSessions(ctx, userID, now); err != nil {
		return err
	}
	if s.invalidateAll != nil {
		s.invalidateAll()
	}
	return nil
}

func (s *Service) issueSession(ctx context.Context, user domain.User, action string) (AuthResult, error) {
	token, hash, prefix, err := auth.GenerateSessionToken()
	if err != nil {
		return AuthResult{}, err
	}
	now := s.now().UTC()
	meta := reqmeta.From(ctx)
	session := domain.Session{
		ID:          s.newID(),
		UserID:      user.ID,
		TokenPrefix: prefix,
		TokenHash:   hash,
		CreatedAt:   now,
		ExpiresAt:   now.Add(s.sessionTTL),
		LastSeenAt:  &now,
		UserAgent:   truncateRunes(meta.UserAgent, 512),
		RemoteAddr:  truncateRunes(meta.RemoteAddr, 128),
	}
	if err := s.repo.CreateSession(ctx, session); err != nil {
		return AuthResult{}, err
	}
	if err := s.repo.UpdateLastLogin(ctx, user.ID, now); err != nil {
		s.logger.WarnContext(ctx, "update last login failed", "user_id", user.ID, "error", err)
	}
	user.LastLoginAt = &now
	s.audit(ctx, auth.Principal{UserID: user.ID, Username: user.Username}, action, "success")
	return AuthResult{User: user, Token: token, SessionID: session.ID, ExpiresAt: session.ExpiresAt}, nil
}

func (s *Service) hashPassword(password string) (string, error) {
	if err := validatePassword(password); err != nil {
		return "", err
	}
	hash, err := bcrypt.GenerateFromPassword([]byte(password), s.bcryptCost)
	if err != nil {
		return "", fmt.Errorf("hash password: %w", err)
	}
	return string(hash), nil
}

// HashPassword exposes password hashing for admin tooling.
func HashPassword(password string, cost int) (string, error) {
	if cost == 0 {
		cost = DefaultBcryptCost
	}
	if err := validatePassword(password); err != nil {
		return "", err
	}
	hash, err := bcrypt.GenerateFromPassword([]byte(password), cost)
	if err != nil {
		return "", fmt.Errorf("hash password: %w", err)
	}
	return string(hash), nil
}

// ValidateRegistration validates and normalises registration input.
func ValidateRegistration(username, email, password string) (string, *string, error) {
	name, mail, err := validateProfile(username, email)
	if err != nil {
		return "", nil, err
	}
	if err := validatePassword(password); err != nil {
		return "", nil, err
	}
	return name, mail, nil
}

func validateProfile(username, email string) (string, *string, error) {
	username = strings.TrimSpace(username)
	if !usernameRE.MatchString(username) {
		return "", nil, fmt.Errorf("%w: username must be 3-32 characters, start with a letter or digit, and contain only letters, digits, '.', '_' or '-'", domain.ErrInvalid)
	}
	var mailPtr *string
	email = strings.ToLower(strings.TrimSpace(email))
	if email != "" {
		addr, err := mail.ParseAddress(email)
		if err != nil || strings.ToLower(addr.Address) != email || len(email) > 254 {
			return "", nil, fmt.Errorf("%w: invalid email address", domain.ErrInvalid)
		}
		mailPtr = &email
	}
	return username, mailPtr, nil
}

func truncateRunes(value string, max int) string {
	if max <= 0 || len(value) <= max {
		return value
	}
	runes := []rune(value)
	if len(runes) <= max {
		return value
	}
	return string(runes[:max])
}

func validatePassword(password string) error {
	if len(password) < MinPasswordLength {
		return fmt.Errorf("%w: password must be at least %d characters", domain.ErrInvalid, MinPasswordLength)
	}
	if len(password) > MaxPasswordBytes {
		return fmt.Errorf("%w: password must be at most %d bytes", domain.ErrInvalid, MaxPasswordBytes)
	}
	for _, r := range password {
		if unicode.IsControl(r) {
			return fmt.Errorf("%w: password must not contain control characters", domain.ErrInvalid)
		}
	}
	return nil
}

func validateKeyName(name string) (string, error) {
	name = strings.TrimSpace(name)
	if name == "" || len(name) > 128 {
		return "", fmt.Errorf("%w: key name must be 1-128 characters", domain.ErrInvalid)
	}
	for _, r := range name {
		if unicode.IsControl(r) {
			return "", fmt.Errorf("%w: key name must not contain control characters", domain.ErrInvalid)
		}
	}
	return name, nil
}

// ParseScopes parses and validates a comma separated scope list.
func ParseScopes(raw string) ([]auth.Scope, error) {
	return auth.ParseScopes(raw)
}

func (s *Service) audit(ctx context.Context, p auth.Principal, action, outcome string) {
	meta := reqmeta.From(ctx)
	ev := domain.AuditEvent{
		ActorKeyID:  p.KeyID,
		ActorUserID: p.UserID,
		Action:      action,
		Outcome:     outcome,
		RequestID:   meta.RequestID,
		RemoteAddr:  meta.RemoteAddr,
	}
	if err := s.repo.RecordAudit(ctx, ev); err != nil {
		s.logger.WarnContext(ctx, "record audit event failed", "action", action, "error", err)
		if s.alerts != nil {
			s.alerts.NotifyFailure(alert.FromAudit(ev))
		}
		return
	}
	if s.alerts != nil {
		s.alerts.Notify(alert.FromAudit(ev))
	}
}

func (s *Service) observe(c *metrics.Counter) {
	if c != nil {
		c.Inc()
	}
}
