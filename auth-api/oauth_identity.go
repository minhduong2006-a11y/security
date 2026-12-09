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

// Nạp lại các tài khoản OAuth từ SQLite vào users map khi Auth API khởi động.
// RBAC hiện tra cứu user trong users map, vì vậy chỉ lưu identity trong DB là chưa đủ.
func loadOAuthUsers() (int, error) {
	if credentialDB == nil {
		return 0, fmt.Errorf("credential database is not initialized")
	}

	if _, exists := roles["role_user"]; !exists {
		return 0, fmt.Errorf("default user role not found")
	}

	rows, err := credentialDB.Query(`
		SELECT user_id, username
		FROM oauth_identities
		ORDER BY created_at, username
	`)
	if err != nil {
		return 0, fmt.Errorf("query OAuth identities: %w", err)
	}
	defer rows.Close()

	loaded := make([]User, 0)
	for rows.Next() {
		var userID, username string
		if err := rows.Scan(&userID, &username); err != nil {
			return 0, fmt.Errorf("read OAuth identity: %w", err)
		}

		userID = strings.TrimSpace(userID)
		username = strings.TrimSpace(username)
		if userID == "" || username == "" {
			return 0, fmt.Errorf("OAuth identity contains an empty user ID or username")
		}

		loaded = append(loaded, User{
			UserID:   userID,
			Username: username,
			RoleID:   "role_user",
			Status:   "active",
		})
	}
	if err := rows.Err(); err != nil {
		return 0, fmt.Errorf("iterate OAuth identities: %w", err)
	}

	usersMutex.Lock()
	defer usersMutex.Unlock()

	if users == nil {
		users = make(map[string]User)
	}

	// Kiểm tra xung đột trước để không nạp dở dang một phần danh sách.
	for _, user := range loaded {
		if existing, exists := users[user.Username]; exists && existing.UserID != user.UserID {
			return 0, fmt.Errorf("OAuth username conflicts with an existing user: %q", user.Username)
		}
	}

	for _, user := range loaded {
		if _, exists := users[user.Username]; !exists {
			users[user.Username] = user
		}
	}

	return len(loaded), nil
}
