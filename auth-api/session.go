package main

import (
	"sync"
	"time"
)

type Session struct {
	UserID    string
	ExpiresAt time.Time
	Revoked   bool
	RevokedAt time.Time
}

var (
	sessionMutex sync.RWMutex
	sessions     = make(map[string]Session)
)

// Lưu phiên đăng nhập mới.
func registerSession(jti, userID string, expiresAt time.Time) {
	sessionMutex.Lock()
	defer sessionMutex.Unlock()

	now := time.Now()

	// Dọn các phiên đã hết hạn để tránh map tăng mãi.
	for id, session := range sessions {
		if !now.Before(session.ExpiresAt) {
			delete(sessions, id)
		}
	}

	sessions[jti] = Session{
		UserID:    userID,
		ExpiresAt: expiresAt,
		Revoked:   false,
	}
}

// Kiểm tra phiên có tồn tại, đúng người dùng và chưa bị thu hồi.
func isSessionActive(jti, userID string) bool {
	sessionMutex.RLock()
	defer sessionMutex.RUnlock()

	session, exists := sessions[jti]
	if !exists {
		return false
	}

	if session.UserID != userID {
		return false
	}

	if session.Revoked {
		return false
	}

	if !time.Now().Before(session.ExpiresAt) {
		return false
	}

	return true
}

// Thu hồi một phiên đăng nhập.
func revokeSession(jti, userID string) bool {
	sessionMutex.Lock()
	defer sessionMutex.Unlock()

	session, exists := sessions[jti]
	if !exists || session.UserID != userID || session.Revoked {
		return false
	}

	session.Revoked = true
	session.RevokedAt = time.Now()

	sessions[jti] = session
	return true
}
