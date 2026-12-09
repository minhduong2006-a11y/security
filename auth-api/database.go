package main

import (
	"context"
	"database/sql"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	_ "modernc.org/sqlite"
)

var credentialDB *sql.DB

// Khởi tạo SQLite và tạo bảng Credential nếu chưa tồn tại.
func initCredentialDatabase() error {
	dbPath := strings.TrimSpace(os.Getenv("DATABASE_PATH"))

	if dbPath == "" {
		dbPath = "./data/module3.db"
	}

	// Tạo thư mục chứa database nếu chưa tồn tại.
	if dbPath != ":memory:" && !strings.HasPrefix(dbPath, "file::memory:") {
		dir := filepath.Dir(dbPath)

		if err := os.MkdirAll(dir, 0700); err != nil {
			return fmt.Errorf("create database directory: %w", err)
		}
	}

	db, err := sql.Open("sqlite", dbPath)
	if err != nil {
		return fmt.Errorf("open SQLite database: %w", err)
	}

	// MVP chỉ có một Auth API instance.
	// Một connection giúp đơn giản hóa việc quản lý PRAGMA.
	db.SetMaxOpenConns(1)
	db.SetMaxIdleConns(1)

	ctx, cancel := context.WithTimeout(
		context.Background(),
		10*time.Second,
	)
	defer cancel()

	if err := db.PingContext(ctx); err != nil {
		db.Close()
		return fmt.Errorf("connect SQLite database: %w", err)
	}

	// Cấu hình SQLite.
	if _, err := db.ExecContext(ctx, "PRAGMA busy_timeout = 5000"); err != nil {
		db.Close()
		return fmt.Errorf("configure SQLite busy timeout: %w", err)
	}

	var journalMode string
	if err := db.QueryRowContext(
		ctx,
		"PRAGMA journal_mode = WAL",
	).Scan(&journalMode); err != nil {
		db.Close()
		return fmt.Errorf("enable SQLite WAL: %w", err)
	}

	if _, err := db.ExecContext(ctx, "PRAGMA foreign_keys = ON"); err != nil {
		db.Close()
		return fmt.Errorf("enable SQLite foreign keys: %w", err)
	}

	// Bảng lưu credential đã được mã hóa AES-256-GCM.
	_, err = db.ExecContext(ctx, `
		CREATE TABLE IF NOT EXISTS credentials (
			credential_id TEXT PRIMARY KEY NOT NULL,
			site_id TEXT NOT NULL,
			credential_type TEXT NOT NULL
				CHECK (
					credential_type IN (
						'basic_auth',
						'api_key',
						'cookie'
					)
				),
			header_name TEXT NOT NULL,
			encrypted_value TEXT NOT NULL,
			created_at TEXT NOT NULL,
			updated_at TEXT NOT NULL,

			UNIQUE (
				site_id,
				credential_type,
				header_name
			)
		)
	`)
	if err != nil {
		db.Close()
		return fmt.Errorf("create credentials table: %w", err)
	}

	_, err = db.ExecContext(ctx, `
		CREATE INDEX IF NOT EXISTS idx_credentials_site
		ON credentials(site_id)
	`)
	if err != nil {
		db.Close()
		return fmt.Errorf("create credential index: %w", err)
	}
	// Lưu liên kết giữa tài khoản nội bộ và OAuth Provider.
	_, err = db.ExecContext(ctx, `
    	CREATE TABLE IF NOT EXISTS oauth_identities (
        	provider TEXT NOT NULL
           	 CHECK (provider IN ('google', 'github')),

        	provider_user_id TEXT NOT NULL,
        	user_id TEXT NOT NULL UNIQUE,
        	username TEXT NOT NULL UNIQUE,
        	email TEXT NOT NULL DEFAULT '',

        	created_at TEXT NOT NULL,
        	updated_at TEXT NOT NULL,

        	PRIMARY KEY (provider, provider_user_id)
    	)
	`)
	if err != nil {
		db.Close()
		return fmt.Errorf("create OAuth identity table: %w", err)
	}

	_, err = db.ExecContext(ctx, `
    	CREATE INDEX IF NOT EXISTS idx_oauth_identities_user
    	ON oauth_identities(user_id)
	`)
	if err != nil {
		db.Close()
		return fmt.Errorf("create OAuth identity index: %w", err)
	}

	// Lưu trạng thái session/JWT ID (jti) bền vững qua các lần restart.
	_, err = db.ExecContext(ctx, `
		CREATE TABLE IF NOT EXISTS sessions (
			jti TEXT PRIMARY KEY NOT NULL,
			user_id TEXT NOT NULL,
			expires_at INTEGER NOT NULL,
			revoked_at INTEGER,
			created_at INTEGER NOT NULL
		)
	`)
	if err != nil {
		db.Close()
		return fmt.Errorf("create sessions table: %w", err)
	}

	_, err = db.ExecContext(ctx, `
		CREATE INDEX IF NOT EXISTS idx_sessions_user
		ON sessions(user_id)
	`)
	if err != nil {
		db.Close()
		return fmt.Errorf("create session user index: %w", err)
	}

	_, err = db.ExecContext(ctx, `
		CREATE INDEX IF NOT EXISTS idx_sessions_expiry
		ON sessions(expires_at)
	`)
	if err != nil {
		db.Close()
		return fmt.Errorf("create session expiry index: %w", err)
	}

	credentialDB = db

	return nil
}

// Đóng database khi cần kết thúc ứng dụng.
func closeCredentialDatabase() error {
	if credentialDB == nil {
		return nil
	}

	err := credentialDB.Close()
	credentialDB = nil

	return err
}
