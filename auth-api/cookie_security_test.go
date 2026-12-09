package main

import (
	"net/http"
	"net/http/httptest"
	"testing"
)

func cookieByName(t *testing.T, rr *httptest.ResponseRecorder, name string) *http.Cookie {
	t.Helper()
	for _, cookie := range rr.Result().Cookies() {
		if cookie.Name == name {
			return cookie
		}
	}
	t.Fatalf("cookie %q was not set", name)
	return nil
}

func assertCookieBase(t *testing.T, got *http.Cookie, wantSecure, wantHTTPOnly bool, wantSameSite http.SameSite, wantPath string) {
	t.Helper()
	if got.Secure != wantSecure {
		t.Errorf("cookie %s Secure = %v, want %v", got.Name, got.Secure, wantSecure)
	}
	if got.HttpOnly != wantHTTPOnly {
		t.Errorf("cookie %s HttpOnly = %v, want %v", got.Name, got.HttpOnly, wantHTTPOnly)
	}
	if got.SameSite != wantSameSite {
		t.Errorf("cookie %s SameSite = %v, want %v", got.Name, got.SameSite, wantSameSite)
	}
	if got.Path != wantPath {
		t.Errorf("cookie %s Path = %q, want %q", got.Name, got.Path, wantPath)
	}
	if got.Domain != "" {
		t.Errorf("cookie %s should be host-only; unexpected Domain=%q", got.Name, got.Domain)
	}
}

func TestAuthCookieUsesSecureHttpOnlyLaxInHTTPSMode(t *testing.T) {
	t.Setenv("COOKIE_SECURE", "true")
	rr := httptest.NewRecorder()
	setAuthCookie(rr, "test.jwt.value")
	got := cookieByName(t, rr, authCookieName)
	assertCookieBase(t, got, true, true, http.SameSiteLaxMode, "/")
	if got.MaxAge <= 0 || got.Value != "test.jwt.value" {
		t.Fatalf("unexpected auth cookie lifetime or value: MaxAge=%d", got.MaxAge)
	}
}

func TestClearAuthCookieMatchesSecurityAttributes(t *testing.T) {
	t.Setenv("COOKIE_SECURE", "true")
	rr := httptest.NewRecorder()
	clearAuthCookie(rr)
	got := cookieByName(t, rr, authCookieName)
	assertCookieBase(t, got, true, true, http.SameSiteLaxMode, "/")
	if got.MaxAge >= 0 || got.Value != "" {
		t.Fatalf("auth cookie was not expired: MaxAge=%d", got.MaxAge)
	}
}

func TestCSRFCookieIsReadableStrictAndSecure(t *testing.T) {
	t.Setenv("COOKIE_SECURE", "true")
	rr := httptest.NewRecorder()
	setCSRFTokenCookie(rr, "signed-csrf-token")
	got := cookieByName(t, rr, csrfCookieName)
	assertCookieBase(t, got, true, false, http.SameSiteStrictMode, "/")
	if got.MaxAge <= 0 || got.Value != "signed-csrf-token" {
		t.Fatalf("unexpected CSRF cookie lifetime or value")
	}
}

func TestGoogleFlowCookieIsSecureHttpOnlyLaxAndCallbackScoped(t *testing.T) {
	t.Setenv("COOKIE_SECURE", "true")
	rr := httptest.NewRecorder()
	setGoogleFlowCookie(rr, googleStateCookie, "state-value")
	got := cookieByName(t, rr, googleStateCookie)
	assertCookieBase(t, got, true, true, http.SameSiteLaxMode, googleCallbackPath)
	if got.MaxAge != 300 || got.Value != "state-value" {
		t.Fatalf("unexpected Google flow cookie lifetime or value")
	}
}

func TestGitHubFlowCookieIsSecureHttpOnlyLaxAndCallbackScoped(t *testing.T) {
	t.Setenv("COOKIE_SECURE", "true")
	rr := httptest.NewRecorder()
	setGitHubFlowCookie(rr, githubStateCookie, "state-value")
	got := cookieByName(t, rr, githubStateCookie)
	assertCookieBase(t, got, true, true, http.SameSiteLaxMode, githubCallbackPath)
	if got.MaxAge != 300 || got.Value != "state-value" {
		t.Fatalf("unexpected GitHub flow cookie lifetime or value")
	}
}

func TestLocalHTTPModeLeavesSecureFalse(t *testing.T) {
	t.Setenv("COOKIE_SECURE", "false")
	rr := httptest.NewRecorder()
	setAuthCookie(rr, "local.jwt")
	got := cookieByName(t, rr, authCookieName)
	assertCookieBase(t, got, false, true, http.SameSiteLaxMode, "/")
}
