package uiapi

import (
	"encoding/json"
	"fmt"
	"net/http"
	"regexp"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/saim-sahabir/ngatex/internal/auth"
	"github.com/saim-sahabir/ngatex/internal/auth/rbac"
	"github.com/saim-sahabir/ngatex/internal/config"
	"github.com/saim-sahabir/ngatex/internal/storage"
)

var usernameRegex = regexp.MustCompile(`^[a-zA-Z0-9._-]{3,64}$`)

func validateUserFields(username, password, role string, checkPassword bool) error {
	if !usernameRegex.MatchString(username) {
		return fmt.Errorf("username must be 3-64 characters and contain only alphanumeric, '_', '.', or '-'")
	}
	if checkPassword {
		if len(password) < 8 || len(password) > 128 {
			return fmt.Errorf("password must be between 8 and 128 characters")
		}
	}
	if role != "" && !rbac.ValidRole(role) {
		return fmt.Errorf("invalid role: %s", role)
	}
	return nil
}

// --- Setup & Authentication Handlers ---

func (s *Server) handleSetupStatus(w http.ResponseWriter, r *http.Request) {
	users, err := s.store.ListUsers(r.Context())
	if err != nil {
		respondJSON(w, http.StatusOK, map[string]interface{}{
			"setup_required": true,
			"user_count":     0,
		})
		return
	}
	superAdminCount := 0
	for _, u := range users {
		if u.Role == "SuperAdmin" || u.Role == "Admin" {
			superAdminCount++
		}
	}
	respondJSON(w, http.StatusOK, map[string]interface{}{
		"setup_required": superAdminCount == 0,
		"user_count":     len(users),
	})
}

func (s *Server) handleSetup(w http.ResponseWriter, r *http.Request) {
	users, err := s.store.ListUsers(r.Context())
	if err == nil && len(users) > 0 {
		for _, u := range users {
			if u.Role == "SuperAdmin" || u.Role == "Admin" {
				respondError(w, http.StatusForbidden, "First-time setup has already been completed")
				return
			}
		}
	}

	var req struct {
		Username  string `json:"username"`
		Password  string `json:"password"`
		Host      string `json:"host,omitempty"`
		Port      int    `json:"port,omitempty"`
		AdminPort int    `json:"admin_port,omitempty"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		respondError(w, http.StatusBadRequest, "Invalid request payload")
		return
	}
	if req.Username == "" || req.Password == "" {
		respondError(w, http.StatusBadRequest, "Username and password are required")
		return
	}
	if err := validateUserFields(req.Username, req.Password, "SuperAdmin", true); err != nil {
		respondError(w, http.StatusBadRequest, err.Error())
		return
	}

	user := storage.UserRecord{
		ID:           "root-user-1",
		Username:     req.Username,
		PasswordHash: auth.HashPassword(req.Password),
		Role:         "SuperAdmin",
		CreatedAt:    time.Now(),
		UpdatedAt:    time.Now(),
	}
	if err := s.store.CreateUser(r.Context(), &user); err != nil {
		respondError(w, http.StatusInternalServerError, fmt.Sprintf("Failed to create root user: %v", err))
		return
	}

	if s.configMgr != nil && (req.Host != "" || req.Port != 0 || req.AdminPort != 0) {
		s.configMgr.SetRuntimeOverride(func(cfg *config.Config) {
			if req.Host != "" {
				cfg.Server.Host = req.Host
			}
			if req.Port != 0 {
				cfg.Server.Port = req.Port
			}
			if req.AdminPort != 0 {
				cfg.Server.AdminPort = req.AdminPort
			}
		})
	}

	jwtAuth := auth.NewJWTAuthenticator(auth.JWTConfig{Secret: s.jwtSecret()})
	token, _ := jwtAuth.CreateToken(map[string]interface{}{
		"sub":  user.ID,
		"name": user.Username,
		"role": user.Role,
		"exp":  time.Now().Add(24 * time.Hour).Unix(),
	})

	respondJSON(w, http.StatusCreated, map[string]interface{}{
		"status":  "success",
		"message": "First-time setup completed successfully",
		"token":   token,
		"user": map[string]interface{}{
			"id":       user.ID,
			"username": user.Username,
			"role":     user.Role,
		},
	})
}

func (s *Server) handleLogin(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Username string `json:"username"`
		Password string `json:"password"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		respondError(w, http.StatusBadRequest, "Invalid login request payload")
		return
	}

	user, err := s.store.GetUserByUsername(r.Context(), req.Username)
	if err != nil || user == nil {
		respondError(w, http.StatusUnauthorized, "Invalid username or password")
		return
	}

	if !auth.CheckPasswordHash(req.Password, user.PasswordHash) {
		respondError(w, http.StatusUnauthorized, "Invalid username or password")
		return
	}

	jwtAuth := auth.NewJWTAuthenticator(auth.JWTConfig{Secret: s.jwtSecret()})
	token, _ := jwtAuth.CreateToken(map[string]interface{}{
		"sub":  user.ID,
		"name": user.Username,
		"role": user.Role,
		"exp":  time.Now().Add(24 * time.Hour).Unix(),
	})

	respondJSON(w, http.StatusOK, map[string]interface{}{
		"status": "success",
		"token":  token,
		"user": map[string]interface{}{
			"id":       user.ID,
			"username": user.Username,
			"role":     user.Role,
		},
	})
}

func (s *Server) handleAuthMe(w http.ResponseWriter, r *http.Request) {
	id := auth.IdentityFromContext(r.Context())
	if id == nil {
		respondJSON(w, http.StatusOK, map[string]interface{}{"authenticated": false})
		return
	}
	respondJSON(w, http.StatusOK, map[string]interface{}{
		"authenticated": true,
		"user": map[string]interface{}{
			"id":       id.ID,
			"username": id.Username,
			"role":     id.Role,
		},
	})
}

// --- Users CRUD Handlers ---

func (s *Server) handleListUsers(w http.ResponseWriter, r *http.Request) {
	users, err := s.store.ListUsers(r.Context())
	if err != nil {
		respondError(w, http.StatusInternalServerError, err.Error())
		return
	}
	for i := range users {
		users[i].PasswordHash = ""
	}
	respondJSON(w, http.StatusOK, users)
}

func (s *Server) handleGetUser(w http.ResponseWriter, r *http.Request) {
	id := chi.URLParam(r, "id")
	user, err := s.store.GetUser(r.Context(), id)
	if err != nil {
		respondError(w, http.StatusInternalServerError, err.Error())
		return
	}
	if user == nil {
		respondError(w, http.StatusNotFound, "user not found")
		return
	}
	user.PasswordHash = ""
	respondJSON(w, http.StatusOK, user)
}

func (s *Server) handleCreateUser(w http.ResponseWriter, r *http.Request) {
	var req struct {
		ID           string `json:"id"`
		Username     string `json:"username"`
		Password     string `json:"password"`
		PasswordHash string `json:"password_hash"`
		Role         string `json:"role"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		respondError(w, http.StatusBadRequest, "invalid JSON")
		return
	}
	if req.Username == "" {
		respondError(w, http.StatusBadRequest, "username is required")
		return
	}
	if req.Role == "" {
		req.Role = "Viewer"
	}
	rawPass := req.Password
	if rawPass == "" {
		rawPass = req.PasswordHash
	}
	if err := validateUserFields(req.Username, rawPass, req.Role, true); err != nil {
		respondError(w, http.StatusBadRequest, err.Error())
		return
	}
	user := storage.UserRecord{
		ID:        req.ID,
		Username:  req.Username,
		Role:      req.Role,
		CreatedAt: time.Now(),
		UpdatedAt: time.Now(),
	}
	if user.ID == "" {
		user.ID = fmt.Sprintf("user-%d", time.Now().UnixNano())
	}
	if rawPass != "" {
		user.PasswordHash = auth.HashPassword(rawPass)
	}
	if err := s.store.CreateUser(r.Context(), &user); err != nil {
		respondError(w, http.StatusInternalServerError, err.Error())
		return
	}
	user.PasswordHash = ""
	respondJSON(w, http.StatusCreated, user)
}

func (s *Server) handleUpdateUser(w http.ResponseWriter, r *http.Request) {
	id := chi.URLParam(r, "id")
	var req struct {
		Username     string `json:"username"`
		Password     string `json:"password"`
		PasswordHash string `json:"password_hash"`
		Role         string `json:"role"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		respondError(w, http.StatusBadRequest, "invalid JSON")
		return
	}

	existing, err := s.store.GetUser(r.Context(), id)
	if err != nil || existing == nil {
		respondError(w, http.StatusNotFound, "user not found")
		return
	}

	if req.Username != "" {
		existing.Username = req.Username
	}
	if req.Role != "" {
		existing.Role = req.Role
	}

	rawPass := req.Password
	if rawPass == "" {
		rawPass = req.PasswordHash
	}
	checkPassword := rawPass != ""
	if err := validateUserFields(existing.Username, rawPass, existing.Role, checkPassword); err != nil {
		respondError(w, http.StatusBadRequest, err.Error())
		return
	}

	if rawPass != "" {
		existing.PasswordHash = auth.HashPassword(rawPass)
	}
	existing.UpdatedAt = time.Now()

	if err := s.store.UpdateUser(r.Context(), existing); err != nil {
		respondError(w, http.StatusInternalServerError, err.Error())
		return
	}
	existing.PasswordHash = ""
	respondJSON(w, http.StatusOK, existing)
}

func (s *Server) handleDeleteUser(w http.ResponseWriter, r *http.Request) {
	id := chi.URLParam(r, "id")
	target, err := s.store.GetUser(r.Context(), id)
	if err != nil || target == nil {
		respondError(w, http.StatusNotFound, "user not found")
		return
	}

	if target.Role == "SuperAdmin" {
		users, err := s.store.ListUsers(r.Context())
		if err == nil {
			superAdminCount := 0
			for _, u := range users {
				if u.Role == "SuperAdmin" {
					superAdminCount++
				}
			}
			if superAdminCount <= 1 {
				respondError(w, http.StatusForbidden, "cannot delete the last SuperAdmin root user")
				return
			}
		}
	}

	if err := s.store.DeleteUser(r.Context(), id); err != nil {
		respondError(w, http.StatusInternalServerError, err.Error())
		return
	}
	respondJSON(w, http.StatusNoContent, nil)
}
