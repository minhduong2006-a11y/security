package main

import (
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestSessionPersistsAndRevocationSurvivesReopen(t *testing.T) {
	previousDB := credentialDB
	if previousDB != nil {
		t.Fatal("credentialDB must be nil before this isolated database test")
	}

	// Tạo thư mục tạm trước khi đăng ký Cleanup.
	// Go chạy Cleanup theo thứ tự ngược, nên database sẽ được đóng
	// trước khi TempDir tự động xóa thư mục.
	tempDir := t.TempDir()

	previousPath, hadPreviousPath := os.LookupEnv("DATABASE_PATH")

	t.Cleanup(func() {
		_ = closeCredentialDatabase()
		credentialDB = previousDB

		if hadPreviousPath {
			_ = os.Setenv("DATABASE_PATH", previousPath)
		} else {
			_ = os.Unsetenv("DATABASE_PATH")
		}
	})

	dbPath := filepath.Join(tempDir, "module3-test.db")

	if err := os.Setenv("DATABASE_PATH", dbPath); err != nil {
		t.Fatal(err)
	}
	if err := initCredentialDatabase(); err != nil {
		t.Fatalf("initialize test database: %v", err)
	}

	jti := "test-session-id"
	userID := "test-user"
	if err := registerSession(jti, userID, time.Now().Add(time.Hour)); err != nil {
		t.Fatalf("register session: %v", err)
	}
	if !isSessionActive(jti, userID) {
		t.Fatal("new session should be active")
	}
	if isSessionActive(jti, "another-user") {
		t.Fatal("session must not be usable by another user")
	}

	// Mô phỏng Auth API restart: đóng và mở lại cùng SQLite database.
	if err := closeCredentialDatabase(); err != nil {
		t.Fatalf("close database: %v", err)
	}
	if err := initCredentialDatabase(); err != nil {
		t.Fatalf("reopen database: %v", err)
	}
	if !isSessionActive(jti, userID) {
		t.Fatal("active session should survive database reopen")
	}

	if !revokeSession(jti, userID) {
		t.Fatal("revoking active session should update one row")
	}
	if isSessionActive(jti, userID) {
		t.Fatal("revoked session must be inactive")
	}
	if revokeSession(jti, userID) {
		t.Fatal("revoking the same session twice should not update a row")
	}

	// Mô phỏng restart lần nữa: trạng thái revoked phải còn trong DB.
	if err := closeCredentialDatabase(); err != nil {
		t.Fatalf("close database after revoke: %v", err)
	}
	if err := initCredentialDatabase(); err != nil {
		t.Fatalf("reopen database after revoke: %v", err)
	}
	if isSessionActive(jti, userID) {
		t.Fatal("revocation must survive database reopen")
	}
}
