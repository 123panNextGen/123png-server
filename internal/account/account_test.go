package account

import (
	"context"
	"errors"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/123panNextGen/123png-server/internal/auth"
	"github.com/123panNextGen/123png-server/internal/domain"
)

type fakeRepo struct {
	mu       sync.Mutex
	users    map[uuid.UUID]domain.User
	hashes   map[uuid.UUID]string
	sessions map[uuid.UUID]domain.Session
	keys     map[uuid.UUID]auth.Key
	audits   []domain.AuditEvent
	revoked  []uuid.UUID
}

func newFakeRepo() *fakeRepo {
	return &fakeRepo{
		users:    make(map[uuid.UUID]domain.User),
		hashes:   make(map[uuid.UUID]string),
		sessions: make(map[uuid.UUID]domain.Session),
		keys:     make(map[uuid.UUID]auth.Key),
	}
}

func (r *fakeRepo) CreateUser(_ context.Context, u domain.User, hash string) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	for _, existing := range r.users {
		if strings.EqualFold(existing.Username, u.Username) {
			return domain.ErrConflict
		}
		if existing.Email != nil && u.Email != nil && strings.EqualFold(*existing.Email, *u.Email) {
			return domain.ErrConflict
		}
	}
	r.users[u.ID] = u
	r.hashes[u.ID] = hash
	return nil
}

func (r *fakeRepo) FindUserByLogin(_ context.Context, login string) (domain.User, string, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	for _, u := range r.users {
		if strings.EqualFold(u.Username, login) || (u.Email != nil && strings.EqualFold(*u.Email, login)) {
			return u, r.hashes[u.ID], nil
		}
	}
	return domain.User{}, "", domain.ErrNotFound
}

func (r *fakeRepo) GetUser(_ context.Context, id uuid.UUID) (domain.User, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	u, ok := r.users[id]
	if !ok {
		return domain.User{}, domain.ErrNotFound
	}
	return u, nil
}

func (r *fakeRepo) CountActiveAdmins(context.Context) (int64, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	var n int64
	for _, u := range r.users {
		if u.IsAdmin && u.Status == domain.UserActive {
			n++
		}
	}
	return n, nil
}

func (r *fakeRepo) ListUsers(_ context.Context, limit int) ([]domain.User, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	out := make([]domain.User, 0, len(r.users))
	for _, u := range r.users {
		out = append(out, u)
		if len(out) >= limit {
			break
		}
	}
	return out, nil
}

func (r *fakeRepo) UpdateUserStatus(_ context.Context, id uuid.UUID, status domain.UserStatus, _ time.Time) (domain.User, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	u, ok := r.users[id]
	if !ok {
		return domain.User{}, domain.ErrNotFound
	}
	u.Status = status
	r.users[id] = u
	return u, nil
}

func (r *fakeRepo) UpdateUserAdmin(_ context.Context, id uuid.UUID, admin bool, _ time.Time) (domain.User, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	u, ok := r.users[id]
	if !ok {
		return domain.User{}, domain.ErrNotFound
	}
	u.IsAdmin = admin
	r.users[id] = u
	return u, nil
}

func (r *fakeRepo) SetUserPassword(_ context.Context, id uuid.UUID, hash string, _ time.Time) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	if _, ok := r.users[id]; !ok {
		return domain.ErrNotFound
	}
	r.hashes[id] = hash
	return nil
}

func (r *fakeRepo) UpdateLastLogin(_ context.Context, id uuid.UUID, at time.Time) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	u := r.users[id]
	u.LastLoginAt = &at
	r.users[id] = u
	return nil
}

func (r *fakeRepo) CreateSession(_ context.Context, session domain.Session) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.sessions[session.ID] = session
	return nil
}

func (r *fakeRepo) RevokeSession(_ context.Context, id uuid.UUID, now time.Time) (bool, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	session, ok := r.sessions[id]
	if !ok || session.RevokedAt != nil {
		return false, nil
	}
	session.RevokedAt = &now
	r.sessions[id] = session
	r.revoked = append(r.revoked, id)
	return true, nil
}

func (r *fakeRepo) RevokeSessionForUser(_ context.Context, id, userID uuid.UUID, now time.Time) (bool, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	session, ok := r.sessions[id]
	if !ok || session.UserID != userID || session.RevokedAt != nil {
		return false, nil
	}
	revoked := now
	session.RevokedAt = &revoked
	r.sessions[id] = session
	r.revoked = append(r.revoked, id)
	return true, nil
}

func (r *fakeRepo) RevokeOtherSessions(_ context.Context, userID, keepID uuid.UUID, now time.Time) (int64, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	var n int64
	for id, session := range r.sessions {
		if session.UserID != userID || session.RevokedAt != nil || id == keepID {
			continue
		}
		revoked := now
		session.RevokedAt = &revoked
		r.sessions[id] = session
		r.revoked = append(r.revoked, id)
		n++
	}
	return n, nil
}

func (r *fakeRepo) ListSessions(_ context.Context, userID uuid.UUID, now time.Time, limit int) ([]domain.Session, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	out := make([]domain.Session, 0)
	for _, session := range r.sessions {
		if session.UserID == userID && session.Active(now) {
			out = append(out, session)
		}
		if len(out) >= limit {
			break
		}
	}
	return out, nil
}

func (r *fakeRepo) RevokeUserSessions(_ context.Context, userID uuid.UUID, now time.Time) (int64, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	var n int64
	for id, session := range r.sessions {
		if session.UserID == userID && session.RevokedAt == nil {
			revoked := now
			session.RevokedAt = &revoked
			r.sessions[id] = session
			n++
		}
	}
	return n, nil
}

func (r *fakeRepo) CreateAPIKey(_ context.Context, key auth.Key) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.keys[key.ID] = key
	return nil
}

func (r *fakeRepo) GetAPIKeyForUser(_ context.Context, id, userID uuid.UUID) (auth.Key, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	k, ok := r.keys[id]
	if !ok || k.UserID != userID {
		return auth.Key{}, domain.ErrNotFound
	}
	return k, nil
}

func (r *fakeRepo) RotateAPIKeyForUser(_ context.Context, oldID, userID uuid.UUID, key auth.Key, now time.Time) ([32]byte, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	old, ok := r.keys[oldID]
	if !ok || old.UserID != userID || old.RevokedAt != nil {
		return [32]byte{}, domain.ErrNotFound
	}
	revoked := now
	old.RevokedAt = &revoked
	r.keys[oldID] = old
	r.keys[key.ID] = key
	return old.Hash, nil
}

func (r *fakeRepo) ListAPIKeysByUser(_ context.Context, userID uuid.UUID) ([]auth.Key, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	var out []auth.Key
	for _, k := range r.keys {
		if k.UserID == userID {
			out = append(out, k)
		}
	}
	return out, nil
}

func (r *fakeRepo) RevokeAPIKeyForUser(_ context.Context, id, userID uuid.UUID) (bool, [32]byte, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	key, ok := r.keys[id]
	if !ok || key.UserID != userID || key.RevokedAt != nil {
		return false, [32]byte{}, nil
	}
	now := time.Now().UTC()
	key.RevokedAt = &now
	r.keys[id] = key
	return true, key.Hash, nil
}

func (r *fakeRepo) RecordAudit(_ context.Context, ev domain.AuditEvent) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.audits = append(r.audits, ev)
	return nil
}

func testService(t *testing.T, registration bool) *Service {
	t.Helper()
	svc, err := New(Options{
		Repository:          newFakeRepo(),
		SessionTTL:          time.Hour,
		BcryptCost:          4,
		RegistrationEnabled: registration,
	})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	return svc
}

func TestRegisterAndLogin(t *testing.T) {
	t.Parallel()
	svc := testService(t, true)
	ctx := context.Background()

	res, err := svc.Register(ctx, RegisterRequest{Username: "alice", Email: "Alice@Example.com", Password: "password123"})
	if err != nil {
		t.Fatalf("Register: %v", err)
	}
	if !strings.HasPrefix(res.Token, auth.SessionPrefix) || !auth.ValidSessionTokenShape(res.Token) {
		t.Fatalf("session token = %q", res.Token)
	}
	if res.User.Username != "alice" || res.User.Email == nil || *res.User.Email != "alice@example.com" {
		t.Fatalf("user = %+v", res.User)
	}
	if res.ExpiresAt.Before(time.Now()) {
		t.Fatal("session already expired")
	}

	// Duplicate registration is rejected.
	if _, err := svc.Register(ctx, RegisterRequest{Username: "ALICE", Password: "password123"}); !errors.Is(err, domain.ErrConflict) {
		t.Fatalf("expected ErrConflict, got %v", err)
	}

	// Login by email.
	login, err := svc.Login(ctx, LoginRequest{Login: "alice@example.com", Password: "password123"})
	if err != nil {
		t.Fatalf("Login: %v", err)
	}
	if login.User.ID != res.User.ID || login.Token == res.Token {
		t.Fatalf("login result = %+v", login)
	}
	if _, err := svc.Login(ctx, LoginRequest{Login: "alice", Password: "wrong-password"}); !errors.Is(err, ErrInvalidCredentials) {
		t.Fatalf("expected ErrInvalidCredentials, got %v", err)
	}
	if _, err := svc.Login(ctx, LoginRequest{Login: "nobody", Password: "password123"}); !errors.Is(err, ErrInvalidCredentials) {
		t.Fatalf("expected ErrInvalidCredentials, got %v", err)
	}
	if _, err := svc.Login(ctx, LoginRequest{Login: "", Password: "x"}); !errors.Is(err, domain.ErrInvalid) {
		t.Fatalf("expected ErrInvalid, got %v", err)
	}
}

func TestRegisterValidation(t *testing.T) {
	t.Parallel()
	svc := testService(t, true)
	ctx := context.Background()
	cases := []RegisterRequest{
		{Username: "ab", Password: "password123"},
		{Username: "-bad", Password: "password123"},
		{Username: "good", Password: "short"},
		{Username: "good", Password: strings.Repeat("a", 73)},
		{Username: "good", Email: "not-an-email", Password: "password123"},
	}
	for _, req := range cases {
		if _, err := svc.Register(ctx, req); !errors.Is(err, domain.ErrInvalid) {
			t.Errorf("Register(%+v) error = %v, want ErrInvalid", req, err)
		}
	}
}

func TestRegistrationDisabled(t *testing.T) {
	t.Parallel()
	svc := testService(t, false)
	if _, err := svc.Register(context.Background(), RegisterRequest{Username: "alice", Password: "password123"}); !errors.Is(err, domain.ErrForbidden) {
		t.Fatalf("expected ErrForbidden, got %v", err)
	}
}

func TestLogoutAndPasswordResetRevokeSessions(t *testing.T) {
	t.Parallel()
	svc := testService(t, true)
	ctx := context.Background()
	res, err := svc.Register(ctx, RegisterRequest{Username: "bob", Password: "password123"})
	if err != nil {
		t.Fatal(err)
	}
	p := auth.Principal{UserID: res.User.ID, SessionID: res.SessionID}
	if err := svc.Logout(ctx, p); err != nil {
		t.Fatalf("Logout: %v", err)
	}
	// API-key principals are a no-op.
	if err := svc.Logout(ctx, auth.Principal{UserID: res.User.ID}); err != nil {
		t.Fatalf("Logout(key): %v", err)
	}
	if err := svc.SetPassword(ctx, res.User.ID, "newpassword123"); err != nil {
		t.Fatalf("SetPassword: %v", err)
	}
	if _, err := svc.Login(ctx, LoginRequest{Login: "bob", Password: "password123"}); !errors.Is(err, ErrInvalidCredentials) {
		t.Fatalf("old password still works: %v", err)
	}
	if _, err := svc.Login(ctx, LoginRequest{Login: "bob", Password: "newpassword123"}); err != nil {
		t.Fatalf("new password login: %v", err)
	}
}

func TestAPIKeyManagement(t *testing.T) {
	t.Parallel()
	svc := testService(t, true)
	ctx := context.Background()
	res, err := svc.Register(ctx, RegisterRequest{Username: "carol", Password: "password123"})
	if err != nil {
		t.Fatal(err)
	}
	p := auth.Principal{UserID: res.User.ID, Username: res.User.Username, Scopes: map[auth.Scope]bool{auth.ScopeRead: true, auth.ScopeWrite: true}}

	key, token, err := svc.CreateAPIKey(ctx, CreateAPIKeyRequest{Principal: p, Name: "cli"})
	if err != nil {
		t.Fatalf("CreateAPIKey: %v", err)
	}
	if !strings.HasPrefix(token, auth.TokenPrefix) || !auth.ValidTokenShape(token) {
		t.Fatalf("key token = %q", token)
	}
	if key.UserID != res.User.ID || len(key.Scopes) != 2 {
		t.Fatalf("key = %+v", key)
	}
	if _, _, err := svc.CreateAPIKey(ctx, CreateAPIKeyRequest{
		Principal: p, Name: "admin-key", Scopes: []auth.Scope{auth.ScopeAdmin},
	}); !errors.Is(err, domain.ErrForbidden) {
		t.Fatalf("expected ErrForbidden for admin scope, got %v", err)
	}
	keys, err := svc.ListAPIKeys(ctx, p)
	if err != nil || len(keys) != 1 {
		t.Fatalf("ListAPIKeys = %d, %v", len(keys), err)
	}
	if err := svc.RevokeAPIKey(ctx, p, key.ID); err != nil {
		t.Fatalf("RevokeAPIKey: %v", err)
	}
	if err := svc.RevokeAPIKey(ctx, p, key.ID); !errors.Is(err, domain.ErrNotFound) {
		t.Fatalf("expected ErrNotFound, got %v", err)
	}
	other := auth.Principal{UserID: uuid.New(), Scopes: p.Scopes}
	if err := svc.RevokeAPIKey(ctx, other, key.ID); !errors.Is(err, domain.ErrNotFound) {
		t.Fatalf("foreign revoke should 404, got %v", err)
	}

	// Administrator can issue admin-scoped keys.
	admin := auth.Principal{UserID: res.User.ID, IsAdmin: true, Scopes: map[auth.Scope]bool{auth.ScopeAdmin: true}}
	if _, _, err := svc.CreateAPIKey(ctx, CreateAPIKeyRequest{
		Principal: admin, Name: "admin-key", Scopes: []auth.Scope{auth.ScopeRead, auth.ScopeAdmin},
	}); err != nil {
		t.Fatalf("admin key: %v", err)
	}
}

func TestAdminUserManagement(t *testing.T) {
	t.Parallel()
	repo := newFakeRepo()
	svc, err := New(Options{Repository: repo, SessionTTL: time.Hour, BcryptCost: 4, RegistrationEnabled: true})
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	alice := mustRegister(t, svc, "alice")
	bob := mustRegister(t, svc, "bob")
	adminPrincipal := auth.Principal{UserID: alice.User.ID, IsAdmin: true, Scopes: map[auth.Scope]bool{auth.ScopeAdmin: true}}
	userPrincipal := auth.Principal{UserID: bob.User.ID, Scopes: map[auth.Scope]bool{auth.ScopeRead: true, auth.ScopeWrite: true}}

	if _, err := svc.ListUsers(ctx, userPrincipal, 10); !errors.Is(err, domain.ErrForbidden) {
		t.Fatalf("expected ErrForbidden, got %v", err)
	}
	users, err := svc.ListUsers(ctx, adminPrincipal, 10)
	if err != nil || len(users) != 2 {
		t.Fatalf("ListUsers = %d, %v", len(users), err)
	}
	status := domain.UserDisabled
	updated, err := svc.UpdateUser(ctx, adminPrincipal, bob.User.ID, UpdateUserParams{Status: &status})
	if err != nil || updated.Status != domain.UserDisabled {
		t.Fatalf("disable bob = %+v, %v", updated, err)
	}
	if _, err := svc.Login(ctx, LoginRequest{Login: "bob", Password: "password123"}); !errors.Is(err, domain.ErrForbidden) {
		t.Fatalf("disabled user login = %v", err)
	}
	if _, err := svc.UpdateUser(ctx, adminPrincipal, alice.User.ID, UpdateUserParams{Status: &status}); !errors.Is(err, domain.ErrInvalid) {
		t.Fatalf("self disable = %v", err)
	}
	noAdmin := false
	if _, err := svc.UpdateUser(ctx, adminPrincipal, alice.User.ID, UpdateUserParams{IsAdmin: &noAdmin}); !errors.Is(err, domain.ErrInvalid) {
		t.Fatalf("self demote = %v", err)
	}
	if _, err := svc.UpdateUser(ctx, adminPrincipal, bob.User.ID, UpdateUserParams{}); !errors.Is(err, domain.ErrInvalid) {
		t.Fatalf("empty update = %v", err)
	}
	active := domain.UserActive
	if _, err := svc.UpdateUser(ctx, adminPrincipal, bob.User.ID, UpdateUserParams{Status: &active}); err != nil {
		t.Fatalf("re-enable: %v", err)
	}

	// A synthetic admin principal (e.g. CLI) cannot remove the last admin.
	yes := true
	if _, err := svc.UpdateUser(ctx, adminPrincipal, alice.User.ID, UpdateUserParams{IsAdmin: &yes}); err != nil {
		t.Fatalf("idempotent promote: %v", err)
	}
	cliAdmin := auth.Principal{UserID: uuid.New(), IsAdmin: true, Scopes: map[auth.Scope]bool{auth.ScopeAdmin: true}}
	if _, err := svc.UpdateUser(ctx, cliAdmin, alice.User.ID, UpdateUserParams{IsAdmin: &noAdmin}); !errors.Is(err, domain.ErrInvalid) {
		t.Fatalf("last admin demotion = %v", err)
	}
	if _, err := svc.UpdateUser(ctx, cliAdmin, alice.User.ID, UpdateUserParams{Status: &status}); !errors.Is(err, domain.ErrInvalid) {
		t.Fatalf("last admin disable = %v", err)
	}
}

func mustRegister(t *testing.T, svc *Service, username string) AuthResult {
	t.Helper()
	res, err := svc.Register(context.Background(), RegisterRequest{Username: username, Password: "password123"})
	if err != nil {
		t.Fatalf("register %s: %v", username, err)
	}
	return res
}

func TestAPIKeyExpiryAndRotation(t *testing.T) {
	t.Parallel()
	svc := testService(t, true)
	ctx := context.Background()
	res, err := svc.Register(ctx, RegisterRequest{Username: "expiry", Password: "password123"})
	if err != nil {
		t.Fatal(err)
	}
	p := auth.Principal{UserID: res.User.ID, Username: res.User.Username, Scopes: map[auth.Scope]bool{auth.ScopeRead: true, auth.ScopeWrite: true}}
	key, _, err := svc.CreateAPIKey(ctx, CreateAPIKeyRequest{Principal: p, Name: "short", ExpiresIn: time.Hour})
	if err != nil {
		t.Fatal(err)
	}
	if key.ExpiresAt == nil || time.Until(*key.ExpiresAt) > time.Hour || time.Until(*key.ExpiresAt) < 55*time.Minute {
		t.Fatalf("expiry = %v", key.ExpiresAt)
	}
	if _, _, err := svc.CreateAPIKey(ctx, CreateAPIKeyRequest{Principal: p, Name: "bad", ExpiresIn: -time.Second}); !errors.Is(err, domain.ErrInvalid) {
		t.Fatalf("negative expiry = %v", err)
	}
	if _, _, err := svc.CreateAPIKey(ctx, CreateAPIKeyRequest{Principal: p, Name: "long", ExpiresIn: MaxAPIKeyLifetime + time.Second}); !errors.Is(err, domain.ErrInvalid) {
		t.Fatalf("too long expiry = %v", err)
	}

	rotated, token, err := svc.RotateAPIKey(ctx, RotateAPIKeyRequest{Principal: p, ID: key.ID})
	if err != nil {
		t.Fatalf("rotate: %v", err)
	}
	if rotated.ID == key.ID || rotated.ExpiresAt == nil || !rotated.ExpiresAt.Equal(*key.ExpiresAt) {
		t.Fatalf("rotated = %+v", rotated)
	}
	keys, err := svc.ListAPIKeys(ctx, p)
	if err != nil || len(keys) != 2 {
		t.Fatalf("keys after rotate = %d, %v", len(keys), err)
	}
	old, _ := svc.repo.GetAPIKeyForUser(ctx, key.ID, p.UserID)
	if old.RevokedAt == nil {
		t.Fatal("old key was not revoked")
	}
	if !strings.HasPrefix(token, auth.TokenPrefix) {
		t.Fatalf("new token = %q", token)
	}

	// Explicit zero removes expiry.
	noExpiry := time.Duration(0)
	permanent, _, err := svc.RotateAPIKey(ctx, RotateAPIKeyRequest{Principal: p, ID: rotated.ID, ExpiresIn: &noExpiry})
	if err != nil || permanent.ExpiresAt != nil {
		t.Fatalf("permanent rotation = %+v, %v", permanent, err)
	}
	if _, _, err := svc.RotateAPIKey(ctx, RotateAPIKeyRequest{Principal: p, ID: key.ID}); !errors.Is(err, domain.ErrNotFound) {
		t.Fatalf("rotate revoked key = %v", err)
	}
	other := auth.Principal{UserID: uuid.New(), Scopes: p.Scopes}
	if _, _, err := svc.RotateAPIKey(ctx, RotateAPIKeyRequest{Principal: other, ID: permanent.ID}); !errors.Is(err, domain.ErrNotFound) {
		t.Fatalf("foreign rotate = %v", err)
	}
}

func TestSessionManagement(t *testing.T) {
	t.Parallel()
	svc := testService(t, true)
	ctx := context.Background()
	first, err := svc.Register(ctx, RegisterRequest{Username: "session-user", Password: "password123"})
	if err != nil {
		t.Fatal(err)
	}
	second, err := svc.Login(ctx, LoginRequest{Login: "session-user", Password: "password123"})
	if err != nil {
		t.Fatal(err)
	}
	p := auth.Principal{UserID: first.User.ID, SessionID: first.SessionID}
	sessions, err := svc.ListSessions(ctx, p, 10)
	if err != nil || len(sessions) != 2 {
		t.Fatalf("ListSessions = %d, %v", len(sessions), err)
	}
	if err := svc.RevokeSession(ctx, p, second.SessionID); err != nil {
		t.Fatalf("RevokeSession: %v", err)
	}
	sessions, err = svc.ListSessions(ctx, p, 10)
	if err != nil || len(sessions) != 1 || sessions[0].ID != first.SessionID {
		t.Fatalf("sessions after revoke = %+v, %v", sessions, err)
	}
	third, err := svc.Login(ctx, LoginRequest{Login: "session-user", Password: "password123"})
	if err != nil {
		t.Fatal(err)
	}
	n, err := svc.RevokeOtherSessions(ctx, p)
	if err != nil || n != 1 {
		t.Fatalf("RevokeOtherSessions = %d, %v", n, err)
	}
	_ = third
	other := auth.Principal{UserID: uuid.New(), SessionID: uuid.New()}
	if err := svc.RevokeSession(ctx, other, first.SessionID); !errors.Is(err, domain.ErrNotFound) {
		t.Fatalf("foreign revoke = %v", err)
	}
}
