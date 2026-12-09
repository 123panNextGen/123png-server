package api

import (
	"net/http"
	"time"

	"github.com/google/uuid"

	"github.com/123panNextGen/123png-server/internal/account"
	"github.com/123panNextGen/123png-server/internal/auth"
	"github.com/123panNextGen/123png-server/internal/domain"
)

type userResponse struct {
	ID          uuid.UUID  `json:"id"`
	Username    string     `json:"username"`
	Email       *string    `json:"email,omitempty"`
	IsAdmin     bool       `json:"is_admin"`
	Status      string     `json:"status"`
	CreatedAt   time.Time  `json:"created_at"`
	UpdatedAt   time.Time  `json:"updated_at"`
	LastLoginAt *time.Time `json:"last_login_at,omitempty"`
}

type sessionResponse struct {
	Token     string    `json:"token"`
	SessionID uuid.UUID `json:"session_id"`
	ExpiresAt time.Time `json:"expires_at"`
}

type authResponse struct {
	User    userResponse    `json:"user"`
	Session sessionResponse `json:"session"`
}

type apiKeyResponse struct {
	ID        uuid.UUID  `json:"id"`
	UserID    uuid.UUID  `json:"user_id"`
	Name      string     `json:"name"`
	KeyPrefix string     `json:"key_prefix"`
	Scopes    []string   `json:"scopes"`
	CreatedAt time.Time  `json:"created_at"`
	RevokedAt *time.Time `json:"revoked_at,omitempty"`
}

type apiKeyCreateResponse struct {
	Key   apiKeyResponse `json:"key"`
	Token string         `json:"token"`
}

func toUserResponse(u domain.User) userResponse {
	var last *time.Time
	if u.LastLoginAt != nil {
		t := u.LastLoginAt.UTC()
		last = &t
	}
	return userResponse{
		ID:          u.ID,
		Username:    u.Username,
		Email:       u.Email,
		IsAdmin:     u.IsAdmin,
		Status:      string(u.Status),
		CreatedAt:   u.CreatedAt.UTC(),
		UpdatedAt:   u.UpdatedAt.UTC(),
		LastLoginAt: last,
	}
}

func toAuthResponse(res account.AuthResult) authResponse {
	return authResponse{
		User: toUserResponse(res.User),
		Session: sessionResponse{
			Token:     res.Token,
			SessionID: res.SessionID,
			ExpiresAt: res.ExpiresAt.UTC(),
		},
	}
}

func toAPIKeyResponse(k auth.Key) apiKeyResponse {
	scopes := make([]string, 0, len(k.Scopes))
	for _, sc := range k.Scopes {
		scopes = append(scopes, string(sc))
	}
	var revoked *time.Time
	if k.RevokedAt != nil {
		t := k.RevokedAt.UTC()
		revoked = &t
	}
	return apiKeyResponse{
		ID:        k.ID,
		UserID:    k.UserID,
		Name:      k.Name,
		KeyPrefix: k.Prefix,
		Scopes:    scopes,
		CreatedAt: k.CreatedAt.UTC(),
		RevokedAt: revoked,
	}
}

// allowAuthIP applies the shared token bucket to unauthenticated auth endpoints.
func (s *Server) allowAuthIP(w http.ResponseWriter, r *http.Request, prefix string) bool {
	if s.limiter == nil {
		return true
	}
	if s.limiter.Allow(prefix + clientIP(r)) {
		return true
	}
	w.Header().Set("Retry-After", "1")
	writeError(w, r, http.StatusTooManyRequests, "rate_limited", "too many requests")
	return false
}

type registerRequest struct {
	Username string `json:"username"`
	Email    string `json:"email"`
	Password string `json:"password"`
}

func (s *Server) handleRegister(w http.ResponseWriter, r *http.Request) {
	if !s.allowAuthIP(w, r, "auth-ip:") {
		return
	}
	var req registerRequest
	if !s.decodeJSON(w, r, &req) {
		return
	}
	res, err := s.accounts.Register(r.Context(), account.RegisterRequest{
		Username: req.Username,
		Email:    req.Email,
		Password: req.Password,
	})
	if err != nil {
		s.fail(w, r, err)
		return
	}
	writeJSON(w, http.StatusCreated, toAuthResponse(res))
}

type loginRequest struct {
	Login    string `json:"login"`
	Password string `json:"password"`
}

func (s *Server) handleLogin(w http.ResponseWriter, r *http.Request) {
	if !s.allowAuthIP(w, r, "auth-ip:") {
		return
	}
	var req loginRequest
	if !s.decodeJSON(w, r, &req) {
		return
	}
	res, err := s.accounts.Login(r.Context(), account.LoginRequest{Login: req.Login, Password: req.Password})
	if err != nil {
		s.fail(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, toAuthResponse(res))
}

func (s *Server) handleLogout(w http.ResponseWriter, r *http.Request) {
	p, _ := PrincipalFrom(r.Context())
	if err := s.accounts.Logout(r.Context(), p); err != nil {
		s.fail(w, r, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func (s *Server) handleMe(w http.ResponseWriter, r *http.Request) {
	p, _ := PrincipalFrom(r.Context())
	user, err := s.accounts.GetUser(r.Context(), p.UserID)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, toUserResponse(user))
}

func (s *Server) handleListMyKeys(w http.ResponseWriter, r *http.Request) {
	p, _ := PrincipalFrom(r.Context())
	keys, err := s.accounts.ListAPIKeys(r.Context(), p)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	items := make([]apiKeyResponse, 0, len(keys))
	for _, k := range keys {
		items = append(items, toAPIKeyResponse(k))
	}
	writeJSON(w, http.StatusOK, map[string]any{"items": items})
}

type createAPIKeyRequest struct {
	Name   string   `json:"name"`
	Scopes []string `json:"scopes"`
}

func (s *Server) handleCreateMyKey(w http.ResponseWriter, r *http.Request) {
	p, _ := PrincipalFrom(r.Context())
	var req createAPIKeyRequest
	if !s.decodeJSON(w, r, &req) {
		return
	}
	scopes := make([]auth.Scope, 0, len(req.Scopes))
	for _, raw := range req.Scopes {
		sc := auth.Scope(raw)
		if !sc.Valid() {
			writeError(w, r, http.StatusBadRequest, "invalid_request", "unknown scope "+raw)
			return
		}
		scopes = append(scopes, sc)
	}
	key, token, err := s.accounts.CreateAPIKey(r.Context(), account.CreateAPIKeyRequest{
		Principal: p,
		Name:      req.Name,
		Scopes:    scopes,
	})
	if err != nil {
		s.fail(w, r, err)
		return
	}
	writeJSON(w, http.StatusCreated, apiKeyCreateResponse{Key: toAPIKeyResponse(key), Token: token})
}

func (s *Server) handleRevokeMyKey(w http.ResponseWriter, r *http.Request) {
	p, _ := PrincipalFrom(r.Context())
	id, err := uuid.Parse(r.PathValue("id"))
	if err != nil {
		writeError(w, r, http.StatusBadRequest, "invalid_request", "key id must be a UUID")
		return
	}
	if err := s.accounts.RevokeAPIKey(r.Context(), p, id); err != nil {
		s.fail(w, r, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func (s *Server) handleAdminListUsers(w http.ResponseWriter, r *http.Request) {
	p, _ := PrincipalFrom(r.Context())
	limit, err := parseIntQuery(r, "limit", 100)
	if err != nil {
		writeError(w, r, http.StatusBadRequest, "invalid_request", err.Error())
		return
	}
	if limit > 1000 {
		limit = 1000
	}
	users, err := s.accounts.ListUsers(r.Context(), p, limit)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	items := make([]userResponse, 0, len(users))
	for _, u := range users {
		items = append(items, toUserResponse(u))
	}
	writeJSON(w, http.StatusOK, map[string]any{"items": items})
}

type adminUpdateUserRequest struct {
	Status  *string `json:"status"`
	IsAdmin *bool   `json:"is_admin"`
}

func (s *Server) handleAdminUpdateUser(w http.ResponseWriter, r *http.Request) {
	p, _ := PrincipalFrom(r.Context())
	id, err := uuid.Parse(r.PathValue("id"))
	if err != nil {
		writeError(w, r, http.StatusBadRequest, "invalid_request", "user id must be a UUID")
		return
	}
	var req adminUpdateUserRequest
	if !s.decodeJSON(w, r, &req) {
		return
	}
	params := account.UpdateUserParams{IsAdmin: req.IsAdmin}
	if req.Status != nil {
		status := domain.UserStatus(*req.Status)
		if !status.Valid() {
			writeError(w, r, http.StatusBadRequest, "invalid_request", "status must be active or disabled")
			return
		}
		params.Status = &status
	}
	user, err := s.accounts.UpdateUser(r.Context(), p, id, params)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, toUserResponse(user))
}
