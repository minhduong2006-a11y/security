package main

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"net/http"
	"os"
	"strconv"
	"strings"
	"time"
)

const (
	csrfCookieName = "csrf_token"
	csrfTokenTTL   = time.Hour
	csrfClockSkew  = time.Minute
)

func csrfSigningKey() ([]byte, error) {
	secret := os.Getenv("JWT_SECRET")
	if secret == "" {
		return nil, fmt.Errorf("JWT_SECRET is required for CSRF signing")
	}
	// Derive a fixed-size, purpose-specific HMAC key from the existing JWT secret.
	// The security of this key still depends on JWT_SECRET being high-entropy.
	derived := sha256.Sum256([]byte("module3-security/csrf/v1\x00" + secret))
	return derived[:], nil
}

func csrfSignature(message string, key []byte) string {
	mac := hmac.New(sha256.New, key)
	_, _ = mac.Write([]byte(message))
	return hex.EncodeToString(mac.Sum(nil))
}

func newCSRFToken() (string, error) {
	return newCSRFTokenAt(time.Now())
}

func newCSRFTokenAt(now time.Time) (string, error) {
	key, err := csrfSigningKey()
	if err != nil {
		return "", err
	}

	nonce := make([]byte, 32)
	if _, err := rand.Read(nonce); err != nil {
		return "", fmt.Errorf("generate CSRF nonce: %w", err)
	}

	message := strconv.FormatInt(now.Unix(), 10) + "." + base64.RawURLEncoding.EncodeToString(nonce)
	return message + "." + csrfSignature(message, key), nil
}

func validCSRFToken(cookieToken, submittedToken string) bool {
	if cookieToken == "" || submittedToken == "" || len(cookieToken) > 512 || len(submittedToken) > 512 {
		return false
	}
	if subtle.ConstantTimeCompare([]byte(cookieToken), []byte(submittedToken)) != 1 {
		return false
	}

	parts := strings.Split(cookieToken, ".")
	if len(parts) != 3 {
		return false
	}

	issuedUnix, err := strconv.ParseInt(parts[0], 10, 64)
	if err != nil {
		return false
	}
	nonce, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil || len(nonce) != 32 {
		return false
	}

	issuedAt := time.Unix(issuedUnix, 0)
	now := time.Now()
	if issuedAt.After(now.Add(csrfClockSkew)) || now.Sub(issuedAt) > csrfTokenTTL {
		return false
	}

	key, err := csrfSigningKey()
	if err != nil {
		return false
	}
	expected := csrfSignature(parts[0]+"."+parts[1], key)
	provided, err := hex.DecodeString(parts[2])
	if err != nil {
		return false
	}
	expectedBytes, _ := hex.DecodeString(expected)
	return hmac.Equal(expectedBytes, provided)
}

func validCSRFRequest(r *http.Request, submittedToken string) bool {
	if r == nil {
		return false
	}
	cookie, err := r.Cookie(csrfCookieName)
	if err != nil {
		return false
	}
	return validCSRFToken(cookie.Value, submittedToken)
}

func setCSRFTokenCookie(w http.ResponseWriter, token string) {
	secure := cookieSecureEnabled()
	http.SetCookie(w, &http.Cookie{
		Name:     csrfCookieName,
		Value:    token,
		Path:     "/",
		Expires:  time.Now().Add(csrfTokenTTL),
		MaxAge:   int(csrfTokenTTL.Seconds()),
		HttpOnly: false,
		Secure:   secure,
		SameSite: http.SameSiteStrictMode,
	})
}

func clearCSRFTokenCookie(w http.ResponseWriter) {
	secure := cookieSecureEnabled()
	http.SetCookie(w, &http.Cookie{
		Name:     csrfCookieName,
		Value:    "",
		Path:     "/",
		Expires:  time.Unix(0, 0),
		MaxAge:   -1,
		HttpOnly: false,
		Secure:   secure,
		SameSite: http.SameSiteStrictMode,
	})
}
