package uiapi

import (
	"bytes"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestSecurityResponseHeaders(t *testing.T) {
	srv := setupTestServer(t)

	req := httptest.NewRequest("GET", "/api/health", nil)
	rec := httptest.NewRecorder()
	srv.ServeHTTP(rec, req)

	if rec.Header().Get("X-Content-Type-Options") != "nosniff" {
		t.Errorf("expected X-Content-Type-Options=nosniff, got %q", rec.Header().Get("X-Content-Type-Options"))
	}
	if rec.Header().Get("X-Frame-Options") != "DENY" {
		t.Errorf("expected X-Frame-Options=DENY, got %q", rec.Header().Get("X-Frame-Options"))
	}
	if rec.Header().Get("Referrer-Policy") != "no-referrer" {
		t.Errorf("expected Referrer-Policy=no-referrer, got %q", rec.Header().Get("Referrer-Policy"))
	}
	if rec.Header().Get("Cache-Control") != "no-store" {
		t.Errorf("expected Cache-Control=no-store on /api/ response, got %q", rec.Header().Get("Cache-Control"))
	}
}

func TestEphemeralJWTSecretNotHardcoded(t *testing.T) {
	srv1 := setupTestServer(t)
	srv2 := setupTestServer(t)

	s1 := srv1.jwtSecret()
	s2 := srv2.jwtSecret()

	if s1 == "" || s1 == "ngatex-admin-secret-key" {
		t.Fatalf("expected non-hardcoded ephemeral secret, got %q", s1)
	}
	if s1 == s2 {
		t.Fatalf("expected distinct ephemeral secrets across server instances")
	}
}

func TestBackupFilenameValidationRejectsTraversal(t *testing.T) {
	invalid := []string{
		"",
		"../ngatex_backup_20260721_150020.db",
		"ngatex_backup_../evil.db",
		"ngatex_backup_abc_def.db",
		"ngatex_backup_20260721_150020.db.bak",
		"other.db",
	}
	for _, name := range invalid {
		if isValidBackupFilename(name) {
			t.Errorf("expected %q to be rejected as invalid backup filename", name)
		}
	}
	if !isValidBackupFilename("ngatex_backup_20260721_150020.db") {
		t.Error("expected valid timestamped backup filename to be accepted")
	}
}

func TestAdminAPIRejectsOversizedBody(t *testing.T) {
	srv := setupTestServer(t)

	// Send a >2 MiB payload to an API endpoint.
	oversized := `{"path":"/` + strings.Repeat("a", maxAPIRequestBodyBytes+1024) + `","upstream":"http://localhost:9000"}`
	req := httptest.NewRequest("POST", "/api/v1/routes", bytes.NewBufferString(oversized))
	rec := httptest.NewRecorder()
	srv.ServeHTTP(rec, req)

	if rec.Code != http.StatusBadRequest {
		t.Errorf("expected 400 Bad Request for oversized JSON body, got %d", rec.Code)
	}
}
