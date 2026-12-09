package main

import (
	"net/http"
	"net/http/httptest"
	"net/url"
	"reflect"
	"strings"
	"testing"
)

func TestValidateGitHubRedirectURL(t *testing.T) {
	tests := []struct {
		name    string
		value   string
		wantErr bool
	}{
		{
			name:  "localhost development callback",
			value: "http://localhost:8081/api/v1/auth/github/callback",
		},
		{
			name:  "https callback",
			value: "https://auth.example.com/api/v1/auth/github/callback",
		},
		{
			name:    "non-localhost http is rejected",
			value:   "http://auth.example.com/api/v1/auth/github/callback",
			wantErr: true,
		},
		{
			name:    "wrong callback path is rejected",
			value:   "https://auth.example.com/callback",
			wantErr: true,
		},
		{
			name:    "query string is rejected",
			value:   "https://auth.example.com/api/v1/auth/github/callback?next=/",
			wantErr: true,
		},
		{
			name:    "userinfo is rejected",
			value:   "https://user@auth.example.com/api/v1/auth/github/callback",
			wantErr: true,
		},
		{
			name:    "unsupported scheme is rejected",
			value:   "ftp://localhost/api/v1/auth/github/callback",
			wantErr: true,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			err := validateGitHubRedirectURL(tt.value)
			if (err != nil) != tt.wantErr {
				t.Fatalf("validateGitHubRedirectURL(%q) error = %v, wantErr %v", tt.value, err, tt.wantErr)
			}
		})
	}
}

func TestGetGitHubOAuthConfig(t *testing.T) {
	t.Setenv("GITHUB_CLIENT_ID", "test-client-id")
	t.Setenv("GITHUB_CLIENT_SECRET", "test-client-secret")
	t.Setenv("GITHUB_REDIRECT_URL", "http://localhost:8081/api/v1/auth/github/callback")

	config, err := getGitHubOAuthConfig()
	if err != nil {
		t.Fatalf("getGitHubOAuthConfig() error = %v", err)
	}

	if config.ClientID != "test-client-id" {
		t.Fatalf("ClientID = %q", config.ClientID)
	}
	if config.RedirectURL != "http://localhost:8081/api/v1/auth/github/callback" {
		t.Fatalf("RedirectURL = %q", config.RedirectURL)
	}
	if config.Endpoint.AuthURL != githubAuthorizeURL || config.Endpoint.TokenURL != githubTokenURL {
		t.Fatalf("unexpected GitHub OAuth endpoints: %+v", config.Endpoint)
	}
	if !reflect.DeepEqual(config.Scopes, []string{"read:user", "user:email"}) {
		t.Fatalf("Scopes = %#v", config.Scopes)
	}
}

func TestGetGitHubOAuthConfigRequiresEnvironment(t *testing.T) {
	t.Setenv("GITHUB_CLIENT_ID", "")
	t.Setenv("GITHUB_CLIENT_SECRET", "")
	t.Setenv("GITHUB_REDIRECT_URL", "")

	if _, err := getGitHubOAuthConfig(); err == nil {
		t.Fatal("expected missing GitHub OAuth configuration to return an error")
	}
}

func TestVerifiedPrimaryGitHubEmail(t *testing.T) {
	entries := []githubEmailEntry{
		{Email: "unverified@example.com", Primary: true, Verified: false},
		{Email: "secondary@example.com", Primary: false, Verified: true},
		{Email: "Primary@Example.com ", Primary: true, Verified: true},
	}

	if got, want := verifiedPrimaryGitHubEmail(entries), "primary@example.com"; got != want {
		t.Fatalf("verifiedPrimaryGitHubEmail() = %q, want %q", got, want)
	}

	if got := verifiedPrimaryGitHubEmail([]githubEmailEntry{{Email: "x@example.com", Primary: true, Verified: false}}); got != "" {
		t.Fatalf("unverified primary email must be ignored, got %q", got)
	}
}

func TestGitHubLoginHandlerRejectsNonGET(t *testing.T) {
	req := httptest.NewRequest(http.MethodPost, "/api/v1/auth/github", nil)
	rec := httptest.NewRecorder()

	githubLoginHandler(rec, req)

	if rec.Code != http.StatusMethodNotAllowed {
		t.Fatalf("status = %d, want %d", rec.Code, http.StatusMethodNotAllowed)
	}
	if got := rec.Header().Get("Allow"); got != http.MethodGet {
		t.Fatalf("Allow = %q, want GET", got)
	}
}

func TestGitHubLoginHandlerStartsPKCEFlow(t *testing.T) {
	t.Setenv("GITHUB_CLIENT_ID", "test-client-id")
	t.Setenv("GITHUB_CLIENT_SECRET", "test-client-secret")
	t.Setenv("GITHUB_REDIRECT_URL", "http://localhost:8081/api/v1/auth/github/callback")
	t.Setenv("COOKIE_SECURE", "false")

	req := httptest.NewRequest(http.MethodGet, "/api/v1/auth/github?return_to=%2Fgoogle%2Ftest", nil)
	rec := httptest.NewRecorder()

	githubLoginHandler(rec, req)

	if rec.Code != http.StatusFound {
		t.Fatalf("status = %d, want %d", rec.Code, http.StatusFound)
	}
	location, err := url.Parse(rec.Header().Get("Location"))
	if err != nil {
		t.Fatalf("parse authorization redirect: %v", err)
	}
	if location.Host != "github.com" || location.Path != "/login/oauth/authorize" {
		t.Fatalf("unexpected authorization URL: %q", location.String())
	}
	query := location.Query()
	if query.Get("state") == "" || query.Get("code_challenge") == "" || query.Get("code_challenge_method") != "S256" {
		t.Fatalf("authorization URL is missing state or S256 PKCE parameters: %s", location.RawQuery)
	}

	cookies := rec.Result().Cookies()
	if len(cookies) != 3 {
		t.Fatalf("got %d flow cookies, want 3", len(cookies))
	}
	stateCookieFound := false
	for _, cookie := range cookies {
		if !cookie.HttpOnly || cookie.Path != githubCallbackPath {
			t.Fatalf("OAuth flow cookie has unsafe attributes: %+v", cookie)
		}
		if cookie.Name == githubStateCookie && cookie.Value == query.Get("state") {
			stateCookieFound = true
		}
	}
	if !stateCookieFound {
		t.Fatal("state cookie does not match the authorization request state")
	}
}

func TestGitHubCallbackRejectsMissingFlowCookies(t *testing.T) {
	t.Setenv("JWT_SECRET", strings.Repeat("t", 48))
	req := httptest.NewRequest(http.MethodGet,
		"/api/v1/auth/github/callback?code=test-code&state=test-state", nil)
	rec := httptest.NewRecorder()

	githubCallbackHandler(rec, req)

	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("status = %d, want %d", rec.Code, http.StatusUnauthorized)
	}
	if len(rec.Result().Cookies()) < 3 {
		t.Fatalf("expected flow cookies to be cleared; got %d Set-Cookie values", len(rec.Result().Cookies()))
	}
}
