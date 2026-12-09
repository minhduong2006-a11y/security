package main

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestLoginPageIssuesSignedCSRFToken(t *testing.T) {
	t.Setenv("JWT_SECRET", strings.Repeat("s", 48))

	req := httptest.NewRequest("GET", "/login", nil)
	w := httptest.NewRecorder()
	loginUIHandler(w, req)

	if w.Code != http.StatusOK {
		t.Fatalf("GET /login status = %d, want %d", w.Code, http.StatusOK)
	}
	var csrfCookie *http.Cookie
	for _, cookie := range w.Result().Cookies() {
		if cookie.Name == csrfCookieName {
			csrfCookie = cookie
			break
		}
	}
	if csrfCookie == nil || !validCSRFToken(csrfCookie.Value, csrfCookie.Value) {
		t.Fatal("login page did not issue a valid signed CSRF cookie")
	}
	if !strings.Contains(w.Body.String(), `name="csrf_token"`) ||
		!strings.Contains(w.Body.String(), csrfCookie.Value) {
		t.Fatal("login page did not include the matching CSRF form field")
	}
}

func TestLoginPOSTRejectsMissingCSRFToken(t *testing.T) {
	t.Setenv("JWT_SECRET", strings.Repeat("s", 48))

	body := strings.NewReader("username=admin&password=not-a-real-password")
	req := httptest.NewRequest("POST", "/login", body)
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	w := httptest.NewRecorder()
	loginUIHandler(w, req)

	if w.Code != http.StatusForbidden {
		t.Fatalf("POST /login without CSRF token status = %d, want %d", w.Code, http.StatusForbidden)
	}
}

func TestLogoutUIRejectsMissingCSRFToken(t *testing.T) {
	t.Setenv("JWT_SECRET", strings.Repeat("s", 48))

	req := httptest.NewRequest("POST", "/logout", strings.NewReader(""))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	w := httptest.NewRecorder()
	logoutUIHandler(w, req)

	if w.Code != http.StatusForbidden {
		t.Fatalf("POST /logout without CSRF token status = %d, want %d", w.Code, http.StatusForbidden)
	}
}

func TestCookieAuthenticatedLogoutAPIRequiresCSRFHeader(t *testing.T) {
	t.Setenv("JWT_SECRET", strings.Repeat("s", 48))

	req := httptest.NewRequest("POST", "/api/v1/auth/logout", nil)
	req.AddCookie(&http.Cookie{Name: authCookieName, Value: "some-cookie-token"})
	w := httptest.NewRecorder()
	logoutAPIHandler(w, req)

	if w.Code != http.StatusForbidden {
		t.Fatalf("cookie-authenticated logout without CSRF header status = %d, want %d", w.Code, http.StatusForbidden)
	}
}
