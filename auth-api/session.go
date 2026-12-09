package main

import (
	"database/sql"
	"errors"
	"time"
)

// Session được lưu bền vững trong SQLite thay vì map trong RAM.
// revoked_at = NULL nghĩa là phiên chưa bị thu hồi.
func registerSession(jti, userID string, expiresAt time.Time) error {
	if credentialDB == nil {
		return errors.New("session database is not initialized")
	}
	if jti == "" || userID == "" {
		return errors.New("session ID and user ID are required")
	}

	now := time.Now().Unix()

	tx, err := credentialDB.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()

	// Dọn các session hết hạn trước khi thêm session mới.
	if _, err := tx.Exec(
		`DELETE FROM sessions WHERE expires_at <= ?`,
		now,
	); err != nil {
		return err
	}

	_, err = tx.Exec(`
		INSERT INTO sessions (
			jti,
			user_id,
			expires_at,
			revoked_at,
			created_at
		)
		VALUES (?, ?, ?, NULL, ?)
	`, jti, userID, expiresAt.Unix(), now)
	if err != nil {
		return err
	}

	return tx.Commit()
}

// Chỉ chấp nhận session tồn tại, đúng user, chưa revoked và chưa hết hạn.
// Mọi lỗi truy vấn đều fail closed: trả về false.
func isSessionActive(jti, userID string) bool {
	if credentialDB == nil || jti == "" || userID == "" {
		return false
	}

	var (
		storedUserID string
		expiresAt    int64
		revokedAt    sql.NullInt64
	)

	err := credentialDB.QueryRow(`
		SELECT user_id, expires_at, revoked_at
		FROM sessions
		WHERE jti = ?
	`, jti).Scan(&storedUserID, &expiresAt, &revokedAt)
	if err != nil {
		return false
	}

	if storedUserID != userID || revokedAt.Valid {
		return false
	}

	return time.Now().Unix() < expiresAt
}

// Thu hồi đúng một session. UPDATE có điều kiện để tránh thu hồi nhầm user
// hoặc ghi đè một session đã bị revoked trước đó.
func revokeSession(jti, userID string) bool {
	if credentialDB == nil || jti == "" || userID == "" {
		return false
	}

	now := time.Now().Unix()
	result, err := credentialDB.Exec(`
		UPDATE sessions
		SET revoked_at = ?
		WHERE jti = ?
		  AND user_id = ?
		  AND revoked_at IS NULL
		  AND expires_at > ?
	`, now, jti, userID, now)
	if err != nil {
		return false
	}

	rowsAffected, err := result.RowsAffected()
	return err == nil && rowsAffected == 1
}
