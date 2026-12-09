package main

import (
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/golang-jwt/jwt/v5"
)

func setupExpirationTestDatabase(t *testing.T) {
	t.Helper()

	if credentialDB != nil {
		t.Fatal("credentialDB must be nil before this isolated database test")
	}

	// TempDir cleanup is registered first. The database cleanup below is
	// therefore executed before Go removes the directory on Windows.
	tempDir := t.TempDir()
	previousPath, hadPreviousPath := os.LookupEnv("DATABASE_PATH")

	if err := os.Setenv("DATABASE_PATH", filepath.Join(tempDir, "expiration-test.db")); err != nil {
		t.Fatalf("set DATABASE_PATH: %v", err)
	}

	t.Cleanup(func() {
		if err := closeCredentialDatabase(); err != nil {
			t.Errorf("close expiration test database: %v", err)
		}
		if hadPreviousPath {
			_ = os.Setenv("DATABASE_PATH", previousPath)
		} else {
			_ = os.Unsetenv("DATABASE_PATH")
		}
	})

	if err := initCredentialDatabase(); err != nil {
		t.Fatalf("initialize expiration test database: %v", err)
	}
}

func expirationTestSigningKey(t *testing.T) string {
	t.Helper()
	secret := strings.Repeat("module3-expiration-test-secret-", 2)
	t.Setenv("JWT_SECRET", secret)
	return secret
}

func signExpirationTestToken(t *testing.T, secret string, claims Claims) string {
	t.Helper()
	token := jwt.NewWithClaims(jwt.SigningMethodHS256, claims)
	signed, err := token.SignedString([]byte(secret))
	if err != nil {
		t.Fatalf("sign test JWT: %v", err)
	}
	return signed
}

func TestExpiredJWTIsRejectedEvenWhenSessionIsActive(t *testing.T) {
	secret := expirationTestSigningKey(t)
	setupExpirationTestDatabase(t)

	jti := "expired-jwt-active-session"
	userID := "user_001"
	if err := registerSession(jti, userID, time.Now().Add(30*time.Minute)); err != nil {
		t.Fatalf("register active session: %v", err)
	}
	if !isSessionActive(jti, userID) {
		t.Fatal("test precondition failed: session should be active")
	}

	now := time.Now()
	tokenString := signExpirationTestToken(t, secret, Claims{
		Username: "minh",
		Role:     "user",
		RegisteredClaims: jwt.RegisteredClaims{
			Subject:   userID,
			ID:        jti,
			IssuedAt:  jwt.NewNumericDate(now.Add(-2 * time.Hour)),
			ExpiresAt: jwt.NewNumericDate(now.Add(-time.Minute)),
		},
	})

	if _, err := validateJWT(tokenString); err == nil {
		t.Fatal("expired JWT must be rejected even when its database session is active")
	}
}

func TestExpiredSessionRejectsJWTThatHasNotExpired(t *testing.T) {
	secret := expirationTestSigningKey(t)
	setupExpirationTestDatabase(t)

	jti := "active-jwt-expired-session"
	userID := "user_001"
	if err := registerSession(jti, userID, time.Now().Add(-time.Minute)); err != nil {
		t.Fatalf("register expired session: %v", err)
	}
	if isSessionActive(jti, userID) {
		t.Fatal("test precondition failed: expired session must be inactive")
	}

	now := time.Now()
	tokenString := signExpirationTestToken(t, secret, Claims{
		Username: "minh",
		Role:     "user",
		RegisteredClaims: jwt.RegisteredClaims{
			Subject:   userID,
			ID:        jti,
			IssuedAt:  jwt.NewNumericDate(now),
			ExpiresAt: jwt.NewNumericDate(now.Add(30 * time.Minute)),
		},
	})

	if _, err := validateJWT(tokenString); err == nil {
		t.Fatal("JWT must be rejected when its persisted session has expired")
	}
}

func TestGeneratedJWTAndPersistedSessionShareOneHourLifetime(t *testing.T) {
	expirationTestSigningKey(t)
	setupExpirationTestDatabase(t)

	previousRoles := roles
	roles = map[string]Role{
		"role_user": {RoleID: "role_user", RoleName: "user"},
	}
	t.Cleanup(func() { roles = previousRoles })

	tokenString, err := generateJWT(User{
		UserID:   "user_001",
		Username: "minh",
		RoleID:   "role_user",
	})
	if err != nil {
		t.Fatalf("generate JWT: %v", err)
	}

	claims, err := validateJWT(tokenString)
	if err != nil {
		t.Fatalf("newly generated JWT should validate: %v", err)
	}
	if claims.IssuedAt == nil || claims.ExpiresAt == nil {
		t.Fatal("generated JWT must include iat and exp claims")
	}

	lifetime := claims.ExpiresAt.Time.Sub(claims.IssuedAt.Time)
	if lifetime != time.Hour {
		t.Fatalf("JWT lifetime = %s, want 1h", lifetime)
	}

	var persistedExpiry int64
	if err := credentialDB.QueryRow(
		"SELECT expires_at FROM sessions WHERE jti = ?",
		claims.ID,
	).Scan(&persistedExpiry); err != nil {
		t.Fatalf("read persisted session expiry: %v", err)
	}
	if persistedExpiry != claims.ExpiresAt.Unix() {
		t.Fatalf("session expiry = %d, JWT exp = %d; they must match", persistedExpiry, claims.ExpiresAt.Unix())
	}
}

func TestAuthCookieMaxAgeMatchesTokenLifetime(t *testing.T) {
	t.Setenv("COOKIE_SECURE", "false")

	before := time.Now()
	recorder := httptest.NewRecorder()
	setAuthCookie(recorder, "test-only-token")
	cookies := recorder.Result().Cookies()
	if len(cookies) != 1 {
		t.Fatalf("Set-Cookie count = %d, want 1", len(cookies))
	}

	cookie := cookies[0]
	if cookie.Name != authCookieName {
		t.Fatalf("cookie name = %q, want %q", cookie.Name, authCookieName)
	}
	if cookie.MaxAge != int(tokenLifetime.Seconds()) {
		t.Fatalf("cookie Max-Age = %d, want %d", cookie.MaxAge, int(tokenLifetime.Seconds()))
	}
	if cookie.Expires.Before(before.Add(tokenLifetime-time.Second)) || cookie.Expires.After(time.Now().Add(tokenLifetime+time.Second)) {
		t.Fatalf("cookie Expires %v is not approximately one token lifetime from now", cookie.Expires)
	}
	if !cookie.HttpOnly {
		t.Fatal("auth cookie must remain HttpOnly")
	}
}
