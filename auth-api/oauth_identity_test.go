package main

import (
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestLoadOAuthUsersRestoresRBACAfterRestart(t *testing.T) {
	if credentialDB != nil {
		t.Fatal("credentialDB must be nil before this isolated database test")
	}

	// TempDir cleanup is registered first, so our cleanup closes SQLite first.
	tempDir := t.TempDir()
	previousPath, hadPreviousPath := os.LookupEnv("DATABASE_PATH")
	previousUsers := users
	previousRoles := roles
	previousSitePermissions := sitePermissions
	previousEndpointPermissions := endpointPermissions

	t.Cleanup(func() {
		_ = closeCredentialDatabase()
		users = previousUsers
		roles = previousRoles
		sitePermissions = previousSitePermissions
		endpointPermissions = previousEndpointPermissions
		if hadPreviousPath {
			_ = os.Setenv("DATABASE_PATH", previousPath)
		} else {
			_ = os.Unsetenv("DATABASE_PATH")
		}
	})

	if err := os.Setenv("DATABASE_PATH", filepath.Join(tempDir, "oauth-test.db")); err != nil {
		t.Fatal(err)
	}

	// Mô phỏng trạng thái RAM mới sau khi Auth API khởi động lại.
	users = make(map[string]User)
	initRoles()
	initSitePermissions()
	initEndpointPermissions()

	if err := initCredentialDatabase(); err != nil {
		t.Fatalf("initialize test database: %v", err)
	}

	now := time.Now().UTC().Format(time.RFC3339Nano)
	_, err := credentialDB.Exec(`
		INSERT INTO oauth_identities (
			provider, provider_user_id, user_id, username, email, created_at, updated_at
		) VALUES (?, ?, ?, ?, ?, ?, ?)
	`, "google", "google-subject-test", "user_oauth_test", "google_test_user", "test@example.com", now, now)
	if err != nil {
		t.Fatalf("insert OAuth identity fixture: %v", err)
	}

	loaded, err := loadOAuthUsers()
	if err != nil {
		t.Fatalf("load OAuth users: %v", err)
	}
	if loaded != 1 {
		t.Fatalf("expected 1 restored OAuth user, got %d", loaded)
	}

	user, exists := findUserByID("user_oauth_test")
	if !exists {
		t.Fatal("OAuth user should be restored to the in-memory user map")
	}
	if user.RoleID != "role_user" || user.Status != "active" {
		t.Fatalf("unexpected restored user role/status: role=%q status=%q", user.RoleID, user.Status)
	}

	if !checkEndpointAccess("user_oauth_test", "site_google", "/google/test", "GET") {
		t.Fatal("restored OAuth user should retain the default Google GET permission")
	}
	if checkEndpointAccess("user_oauth_test", "site_google", "/google/test", "POST") {
		t.Fatal("restored OAuth user must not gain POST permission")
	}
}
