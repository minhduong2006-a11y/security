package main

import (
	"net/http/httptest"
	"testing"
	"time"
)

func resetLoginFailureLimiterForTest() {
	loginFailureLimiter.Lock()
	defer loginFailureLimiter.Unlock()
	loginFailureLimiter.buckets = make(map[string]loginFailureBucket)
}

func TestLoginRateLimitBlocksIdentityAfterFiveFailures(t *testing.T) {
	resetLoginFailureLimiterForTest()
	now := time.Date(2026, 12, 10, 10, 0, 0, 0, time.UTC)

	for i := 0; i < maxLoginFailuresPerUser; i++ {
		if retry := loginRateLimitRetryAt("192.0.2.10", "minh", now); retry != 0 {
			t.Fatalf("attempt %d unexpectedly limited for %v", i+1, retry)
		}
		recordLoginFailureAt("192.0.2.10", "minh", now)
	}

	if retry := loginRateLimitRetryAt("192.0.2.10", "minh", now); retry <= 0 {
		t.Fatal("expected identity to be rate limited after five failures")
	}
}

func TestLoginRateLimitBlocksIPAcrossDifferentUsernames(t *testing.T) {
	resetLoginFailureLimiterForTest()
	now := time.Date(2026, 12, 10, 10, 0, 0, 0, time.UTC)

	for i := 0; i < maxLoginFailuresPerIP; i++ {
		username := "user-" + string(rune('a'+i))
		if retry := loginRateLimitRetryAt("198.51.100.20", username, now); retry != 0 {
			t.Fatalf("attempt %d unexpectedly limited for %v", i+1, retry)
		}
		recordLoginFailureAt("198.51.100.20", username, now)
	}

	if retry := loginRateLimitRetryAt("198.51.100.20", "another-user", now); retry <= 0 {
		t.Fatal("expected IP to be rate limited after twenty failures")
	}
}

func TestLoginRateLimitExpiresAfterWindow(t *testing.T) {
	resetLoginFailureLimiterForTest()
	now := time.Date(2026, 12, 10, 10, 0, 0, 0, time.UTC)

	for i := 0; i < maxLoginFailuresPerUser; i++ {
		recordLoginFailureAt("203.0.113.5", "admin", now)
	}

	if retry := loginRateLimitRetryAt("203.0.113.5", "admin", now.Add(loginFailureWindow+time.Second)); retry != 0 {
		t.Fatalf("expected limiter to expire, got %v remaining", retry)
	}
}

func TestLoginClientIPDoesNotTrustForwardedHeader(t *testing.T) {
	req := httptest.NewRequest("POST", "/api/v1/auth/login", nil)
	req.RemoteAddr = "192.0.2.44:50000"
	req.Header.Set("X-Forwarded-For", "203.0.113.99")

	if got := loginClientIP(req); got != "192.0.2.44" {
		t.Fatalf("loginClientIP() = %q, want 192.0.2.44", got)
	}
}

func TestLoginRetryAfterHeader(t *testing.T) {
	recorder := httptest.NewRecorder()
	setLoginRetryAfter(recorder, 1500*time.Millisecond)

	if got := recorder.Header().Get("Retry-After"); got != "2" {
		t.Fatalf("Retry-After = %q, want 2", got)
	}
}
