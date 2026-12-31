// Package uiapi implements the management REST API server.
// It provides CRUD endpoints for routes, services, users, API keys,
// feature toggles, config, and system status.
package uiapi

import (
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"strings"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/go-chi/chi/v5/middleware"

	"github.com/saim-sahabir/ngatex/internal/auth"
	"github.com/saim-sahabir/ngatex/internal/auth/rbac"
	"github.com/saim-sahabir/ngatex/internal/cache"
	"github.com/saim-sahabir/ngatex/internal/config"
	"github.com/saim-sahabir/ngatex/internal/gateway/features"
	"github.com/saim-sahabir/ngatex/internal/storage"
)

// maxAPIRequestBodyBytes caps JSON request bodies on Admin API endpoints (2 MiB).
const maxAPIRequestBodyBytes = 2 << 20

// Server is the management API server.
type Server struct {
	store              storage.Provider
	cache              cache.Provider
	configMgr          *config.Manager
	registry           *features.Registry
	authChain          *auth.Chain
	logger             *slog.Logger
	ephemeralSecret    string
	onServerPortChange func(host string, port int, adminPort int)
	router             chi.Router
}

// ServerConfig configures the uiapi server.
type ServerConfig struct {
	Store              storage.Provider
	Cache              cache.Provider
	ConfigMgr          *config.Manager
	Registry           *features.Registry
	AuthChain          *auth.Chain
	Logger             *slog.Logger
	OnServerPortChange func(host string, port int, adminPort int)
}

// generateEphemeralSecret returns a cryptographically random 32-byte hex secret.
func generateEphemeralSecret() string {
	buf := make([]byte, 32)
	if _, err := rand.Read(buf); err != nil {
		// Fall back to nanosecond entropy only if OS CSPRNG fails unexpectedly.
		return fmt.Sprintf("ephemeral-%d", time.Now().UnixNano())
	}
	return hex.EncodeToString(buf)
}

// jwtSecret returns the configured JWT signing secret or the per-process ephemeral secret.
func (s *Server) jwtSecret() string {
	if s.configMgr != nil {
		if secret := s.configMgr.Get().Auth.JWT.Secret; secret != "" {
			return secret
		}
	}
	return s.ephemeralSecret
}

// NewServer creates a new management API server.
func NewServer(cfg ServerConfig) *Server {
	ephemeralSecret := generateEphemeralSecret()
	authChain := cfg.AuthChain
	if authChain == nil {
		var secret string
		if cfg.ConfigMgr != nil {
			secret = cfg.ConfigMgr.Get().Auth.JWT.Secret
		}
		if secret == "" {
			secret = ephemeralSecret
			if cfg.Logger != nil {
				cfg.Logger.Warn("auth.jwt.secret is not configured; using ephemeral random signing key for this session")
			}
		}
		jwtAuth := auth.NewJWTAuthenticator(auth.JWTConfig{Secret: secret})
		authChain = auth.NewChain(jwtAuth)
	}
	s := &Server{
		store:              cfg.Store,
		cache:              cfg.Cache,
		configMgr:          cfg.ConfigMgr,
		registry:           cfg.Registry,
		authChain:          authChain,
		logger:             cfg.Logger,
		ephemeralSecret:    ephemeralSecret,
		onServerPortChange: cfg.OnServerPortChange,
	}
	if cfg.ConfigMgr != nil {
		// Sync dynamic roles configurations on startup.
		rbac.UpdateFromConfig(cfg.ConfigMgr.Get().Roles)
	}
	s.router = s.buildRouter()
	return s
}

// SetPortChangeCallback updates the port change callback.
func (s *Server) SetPortChangeCallback(fn func(host string, port int, adminPort int)) {
	s.onServerPortChange = fn
}

// ServeHTTP implements http.Handler.
func (s *Server) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	s.router.ServeHTTP(w, r)
}

// buildRouter creates the chi router with all API endpoints.
func (s *Server) buildRouter() chi.Router {
	r := chi.NewRouter()

	// Middleware stack.
	r.Use(middleware.RequestID)
	r.Use(middleware.RealIP)
	r.Use(middleware.Recoverer)
	r.Use(securityHeaders)
	r.Use(limitAPIRequestBody)
	r.Use(jsonContentType)

	// Serve embedded web dashboard at root.
	r.Handle("/*", WebHandler())

	// Health check — no auth.
	r.Get("/api/health", s.handleHealth)

	// Prometheus metrics endpoint — no auth.
	r.Get("/api/metrics", s.handleMetrics)
	r.Get("/api/traces", s.handleTraces)
	r.Get("/api/metrics/summary", s.handleMetricsSummary)

	// API routes (v1).
	r.Route("/api/v1", func(r chi.Router) {
		// Attach identity context for authenticated requests.
		if s.authChain != nil {
			r.Use(auth.Middleware(s.authChain, false))
		}

		// Public setup & login endpoints (no auth token required).
		r.Get("/setup/status", s.handleSetupStatus)
		r.Post("/setup", s.handleSetup)
		r.Post("/auth/login", s.handleLogin)
		r.Get("/auth/me", s.handleAuthMe)
		r.Get("/metrics", s.handleMetrics)
		r.Get("/metrics/summary", s.handleMetricsSummary)
		r.Get("/health", s.handleHealth)

		// Routes CRUD.
		r.Route("/routes", func(r chi.Router) {
			r.Get("/", s.handleListRoutes)
			r.Post("/", s.withPerm(rbac.PermWrite, s.handleCreateRoute))
			r.Get("/{id}", s.handleGetRoute)
			r.Put("/{id}", s.withPerm(rbac.PermWrite, s.handleUpdateRoute))
			r.Delete("/{id}", s.withPerm(rbac.PermDelete, s.handleDeleteRoute))
		})

		// Services CRUD.
		r.Route("/services", func(r chi.Router) {
			r.Get("/", s.handleListServices)
			r.Post("/", s.withPerm(rbac.PermWrite, s.handleCreateService))
			r.Get("/{id}", s.handleGetService)
			r.Put("/{id}", s.withPerm(rbac.PermWrite, s.handleUpdateService))
			r.Delete("/{id}", s.withPerm(rbac.PermDelete, s.handleDeleteService))
		})

		// Users CRUD.
		r.Route("/users", func(r chi.Router) {
			r.Use(rbac.Middleware(rbac.PermAdmin))
			r.Get("/", s.handleListUsers)
			r.Post("/", s.handleCreateUser)
			r.Get("/{id}", s.handleGetUser)
			r.Put("/{id}", s.handleUpdateUser)
			r.Delete("/{id}", s.handleDeleteUser)
		})

		// Roles management.
		r.Route("/roles", func(r chi.Router) {
			r.Get("/", s.handleListRoles)
			r.Post("/", s.withPerm(rbac.PermAdmin, s.handleSaveRole))
			r.Put("/{name}", s.withPerm(rbac.PermAdmin, s.handleSaveRole))
			r.Delete("/{name}", s.withPerm(rbac.PermAdmin, s.handleDeleteRole))
		})

		// API Keys.
		r.Route("/apikeys", func(r chi.Router) {
			r.Get("/", s.handleListAPIKeys)
			r.Post("/", s.withPerm(rbac.PermWrite, s.handleCreateAPIKey))
			r.Delete("/{id}", s.withPerm(rbac.PermDelete, s.handleRevokeAPIKey))
		})

		// Projects.
		r.Route("/projects", func(r chi.Router) {
			r.Get("/", s.handleListProjects)
			r.Post("/", s.withPerm(rbac.PermWrite, s.handleCreateProject))
			r.Get("/{id}", s.handleGetProject)
			r.Put("/{id}", s.withPerm(rbac.PermWrite, s.handleUpdateProject))
			r.Delete("/{id}", s.withPerm(rbac.PermDelete, s.handleDeleteProject))
		})

		// Features.
		r.Route("/features", func(r chi.Router) {
			r.Get("/", s.handleListFeatures)
			r.Put("/{name}/enable", s.withPerm(rbac.PermWrite, s.handleEnableFeature))
			r.Put("/{name}/disable", s.withPerm(rbac.PermWrite, s.handleDisableFeature))
			r.Put("/{name}/config", s.withPerm(rbac.PermWrite, s.handleConfigureFeature))
		})

		// Config.
		r.Route("/config", func(r chi.Router) {
			r.Get("/", s.handleGetConfig)
			r.Put("/", s.withPerm(rbac.PermWrite, s.handleUpdateConfig))
			r.Post("/reload", s.withPerm(rbac.PermWrite, s.handleReloadConfig))
			r.Get("/validate-port", s.handleValidatePort)
			r.Post("/validate-port", s.handleValidatePort)
		})

		// Security Policies.
		r.Get("/policies", s.handleGetPolicies)
		r.Put("/policies", s.withPerm(rbac.PermWrite, s.handleUpdatePolicies))

		// Rate Limits & Circuit Breakers.
		r.Get("/ratelimits", s.handleGetRateLimits)
		r.Put("/ratelimits", s.withPerm(rbac.PermWrite, s.handleUpdateRateLimits))
		r.Get("/circuitbreakers", s.handleGetCircuitBreakers)
		r.Put("/circuitbreakers", s.withPerm(rbac.PermWrite, s.handleUpdateCircuitBreakers))

		// Monitoring & Analytics.
		r.Get("/analytics", s.handleGetAnalytics)

		// Cluster Management.
		r.Get("/cluster", s.handleGetCluster)

		// Plugin Management.
		r.Get("/plugins", s.handleGetPlugins)

		// Certificates.
		r.Get("/certificates", s.handleGetCertificates)
		r.Put("/certificates", s.withPerm(rbac.PermWrite, s.handleUpdateCertificates))

		// Backup & Restore.
		r.Get("/backup", s.handleListBackups)
		r.Post("/backup/create", s.withPerm(rbac.PermWrite, s.handleCreateBackup))
		r.Post("/backup/restore/{filename}", s.withPerm(rbac.PermWrite, s.handleRestoreBackup))
		r.Delete("/backup/{filename}", s.withPerm(rbac.PermDelete, s.handleDeleteBackup))

		// Audit logs.
		r.Get("/audit", s.handleListAuditLogs)

		// System status & restart.
		r.Get("/status", s.handleStatus)
		r.Post("/system/restart", s.withPerm(rbac.PermWrite, s.handleRestartSystem))
	})

	return r
}

// --- Middleware & Helper Functions ---

func securityHeaders(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.Header().Set("X-Frame-Options", "DENY")
		w.Header().Set("Referrer-Policy", "no-referrer")
		if strings.HasPrefix(r.URL.Path, "/api/") {
			w.Header().Set("Cache-Control", "no-store")
		}
		next.ServeHTTP(w, r)
	})
}

func limitAPIRequestBody(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.HasPrefix(r.URL.Path, "/api/") && r.Body != nil {
			r.Body = http.MaxBytesReader(w, r.Body, maxAPIRequestBodyBytes)
		}
		next.ServeHTTP(w, r)
	})
}

func jsonContentType(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.HasPrefix(r.URL.Path, "/api/") {
			w.Header().Set("Content-Type", "application/json")
		}
		next.ServeHTTP(w, r)
	})
}

func (s *Server) withPerm(perm rbac.Permission, fn http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		identity := auth.IdentityFromContext(r.Context())
		if identity != nil && !rbac.HasPermission(rbac.Role(identity.Role), perm) {
			respondError(w, http.StatusForbidden, "insufficient permissions")
			return
		}
		fn(w, r)
	}
}

func respondJSON(w http.ResponseWriter, code int, data interface{}) {
	w.WriteHeader(code)
	json.NewEncoder(w).Encode(data)
}

func respondError(w http.ResponseWriter, code int, message string) {
	w.WriteHeader(code)
	json.NewEncoder(w).Encode(map[string]string{"error": message})
}

func (s *Server) writeAudit(r *http.Request, action, resource, detail string) {
	if s.store == nil {
		return
	}
	actor := "anonymous"
	if username, _, ok := r.BasicAuth(); ok {
		actor = username
	} else if id := auth.IdentityFromContext(r.Context()); id != nil {
		actor = id.Username
	}
	ip := r.RemoteAddr
	if host, _, err := net.SplitHostPort(ip); err == nil {
		ip = host
	}
	entry := &storage.AuditLogEntry{
		ID:        fmt.Sprintf("audit_%d", time.Now().UnixNano()),
		Timestamp: time.Now(),
		Actor:     actor,
		Action:    action,
		Resource:  resource,
		Detail:    detail,
		IP:        ip,
	}
	_ = s.store.InsertAuditLog(r.Context(), entry)
}
