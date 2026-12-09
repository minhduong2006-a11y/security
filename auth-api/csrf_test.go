package main

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func TestCSRFTokenRoundTrip(t *testing.T) {
	t.Setenv("JWT_SECRET", strings.Repeat("s", 48))

	token, err := newCSRFToken()
	if err != nil {
		t.Fatalf("newCSRFToken() error = %v", err)
	}
	if !validCSRFToken(token, token) {
		t.Fatal("valid CSRF token was rejected")
	}
}

func TestCSRFRejectsTamperedToken(t *testing.T) {
	t.Setenv("JWT_SECRET", strings.Repeat("s", 48))

	token, err := newCSRFToken()
	if err != nil {
		t.Fatalf("newCSRFToken() error = %v", err)
	}
	tampered := token + "x"
	if validCSRFToken(tampered, tampered) {
		t.Fatal("tampered CSRF token was accepted")
	}
}

func TestCSRFRejectsCookieFormMismatch(t *testing.T) {
	t.Setenv("JWT_SECRET", strings.Repeat("s", 48))

	cookieToken, err := newCSRFToken()
	if err != nil {
		t.Fatalf("newCSRFToken() error = %v", err)
	}
	otherToken, err := newCSRFToken()
	if err != nil {
		t.Fatalf("newCSRFToken() error = %v", err)
	}
	if validCSRFToken(cookieToken, otherToken) {
		t.Fatal("mismatched cookie and form tokens were accepted")
	}
}

func TestCSRFRejectsExpiredToken(t *testing.T) {
	t.Setenv("JWT_SECRET", strings.Repeat("s", 48))

	token, err := newCSRFTokenAt(time.Now().Add(-2 * csrfTokenTTL))
	if err != nil {
		t.Fatalf("newCSRFTokenAt() error = %v", err)
	}
	if validCSRFToken(token, token) {
		t.Fatal("expired CSRF token was accepted")
	}
}

func TestCSRFRequestRequiresMatchingCookie(t *testing.T) {
	t.Setenv("JWT_SECRET", strings.Repeat("s", 48))

	token, err := newCSRFToken()
	if err != nil {
		t.Fatalf("newCSRFToken() error = %v", err)
	}

	req := httptest.NewRequest("POST", "/logout", nil)
	req.AddCookie(&http.Cookie{Name: csrfCookieName, Value: token})
	if !validCSRFRequest(req, token) {
		t.Fatal("request with matching CSRF cookie and form token was rejected")
	}
	if validCSRFRequest(req, "") {
		t.Fatal("request without submitted CSRF token was accepted")
	}
}

func TestCSRFCookieUsesStrictSameSite(t *testing.T) {
	t.Setenv("COOKIE_SECURE", "true")
	w := httptest.NewRecorder()
	setCSRFTokenCookie(w, "test-token")

	cookies := w.Result().Cookies()
	if len(cookies) != 1 {
		t.Fatalf("expected one CSRF cookie, got %d", len(cookies))
	}
	cookie := cookies[0]
	if cookie.Name != csrfCookieName || cookie.SameSite != http.SameSiteStrictMode || !cookie.Secure {
		t.Fatalf("unexpected CSRF cookie attributes: %+v", cookie)
	}
}
