package main

import (
	"database/sql"
	"fmt"
	"strings"
	"time"
)

// Tìm tài khoản OAuth đã liên kết hoặc tạo tài khoản nội bộ mới.
func findOrCreateOAuthIdentity(
	provider string,
	providerUserID string,
	email string,
) (User, error) {

	var user User

	if credentialDB == nil {
		return user, fmt.Errorf("database unavailable")
	}

	provider = strings.ToLower(strings.TrimSpace(provider))
	providerUserID = strings.TrimSpace(providerUserID)
	email = strings.ToLower(strings.TrimSpace(email))

	if provider != "google" && provider != "github" {
		return user, fmt.Errorf("unsupported OAuth provider")
	}

	if providerUserID == "" {
		return user, fmt.Errorf("missing provider user ID")
	}

	if _, exists := roles["role_user"]; !exists {
		return user, fmt.Errorf("default user role not found")
	}

	tx, err := credentialDB.Begin()
	if err != nil {
		return user, err
	}
	defer tx.Rollback()

	var (
		userID   string
		username string
	)

	err = tx.QueryRow(`
        SELECT user_id, username
        FROM oauth_identities
        WHERE provider = ?
          AND provider_user_id = ?
    `, provider, providerUserID).Scan(
		&userID,
		&username,
	)

	now := time.Now().UTC().Format(time.RFC3339Nano)

	if err == sql.ErrNoRows {
		// Chưa có Identity: tạo tài khoản mới.
		randomID, err := generateTokenID()
		if err != nil {
			return user, err
		}

		userID = "user_oauth_" + randomID[:24]
		username = provider + "_" + randomID[:12]

		_, err = tx.Exec(`
            INSERT INTO oauth_identities (
                provider,
                provider_user_id,
                user_id,
                username,
                email,
                created_at,
                updated_at
            )
            VALUES (?, ?, ?, ?, ?, ?, ?)
        `,
			provider,
			providerUserID,
			userID,
			username,
			email,
			now,
			now,
		)

		if err != nil {
			return user, err
		}

	} else if err != nil {
		return user, err

	} else {
		// Identity đã tồn tại: chỉ cập nhật email.
		_, err = tx.Exec(`
            UPDATE oauth_identities
            SET email = ?, updated_at = ?
            WHERE provider = ?
              AND provider_user_id = ?
        `,
			email,
			now,
			provider,
			providerUserID,
		)

		if err != nil {
			return user, err
		}
	}

	if err := tx.Commit(); err != nil {
		return user, err
	}

	// Tài khoản OAuth mới luôn được cấp role user.
	user = User{
		UserID:   userID,
		Username: username,
		RoleID:   "role_user",
		Status:   "active",
	}

	// Cache User để JWT và RBAC hiện tại sử dụng được.
	usersMutex.Lock()
	defer usersMutex.Unlock()

	if users == nil {
		users = make(map[string]User)
	}

	if existing, exists := users[username]; exists {
		if existing.UserID != userID {
			return User{}, fmt.Errorf("OAuth username conflict")
		}

		// Không ghi đè trạng thái tài khoản đã có.
		return existing, nil
	}

	users[username] = user

	return user, nil
}
