package main

import (
	"context"
	"crypto/subtle"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"strconv"
	"strings"
	"time"

	"golang.org/x/oauth2"
)

const (
	githubCallbackPath = "/api/v1/auth/github/callback"

	githubStateCookie    = "github_oauth_state"
	githubVerifierCookie = "github_oauth_verifier"
	githubReturnCookie   = "github_oauth_return_to"

	githubAuthorizeURL = "https://github.com/login/oauth/authorize"
	githubTokenURL     = "https://github.com/login/oauth/access_token"
	githubUserAPIURL   = "https://api.github.com/user"
	githubEmailsAPIURL = "https://api.github.com/user/emails"
)

func validateGitHubRedirectURL(raw string) error {
	parsed, err := url.Parse(strings.TrimSpace(raw))
	if err != nil ||
		parsed.Host == "" ||
		parsed.Path != githubCallbackPath ||
		parsed.RawQuery != "" ||
		parsed.Fragment != "" ||
		parsed.User != nil {
		return fmt.Errorf("invalid GitHub redirect URL")
	}

	if parsed.Scheme == "http" {
		host := strings.ToLower(parsed.Hostname())
		if host != "localhost" && host != "127.0.0.1" && host != "::1" {
			return fmt.Errorf("GitHub redirect URL must use HTTPS")
		}
	} else if parsed.Scheme != "https" {
		return fmt.Errorf("unsupported GitHub redirect URL scheme")
	}

	return nil
}

func getGitHubOAuthConfig() (*oauth2.Config, error) {
	clientID := strings.TrimSpace(os.Getenv("GITHUB_CLIENT_ID"))
	clientSecret := strings.TrimSpace(os.Getenv("GITHUB_CLIENT_SECRET"))
	redirectURL := strings.TrimSpace(os.Getenv("GITHUB_REDIRECT_URL"))

	if clientID == "" || clientSecret == "" || redirectURL == "" {
		return nil, fmt.Errorf("GitHub OAuth environment variables are missing")
	}

	if err := validateGitHubRedirectURL(redirectURL); err != nil {
		return nil, err
	}

	return &oauth2.Config{
		ClientID:     clientID,
		ClientSecret: clientSecret,
		RedirectURL:  redirectURL,
		Endpoint: oauth2.Endpoint{
			AuthURL:   githubAuthorizeURL,
			TokenURL:  githubTokenURL,
			AuthStyle: oauth2.AuthStyleInParams,
		},
		Scopes: []string{"read:user", "user:email"},
	}, nil
}

func setGitHubFlowCookie(w http.ResponseWriter, name, value string) {
	http.SetCookie(w, &http.Cookie{
		Name:     name,
		Value:    value,
		Path:     githubCallbackPath,
		Expires:  time.Now().Add(5 * time.Minute),
		MaxAge:   300,
		HttpOnly: true,
		Secure:   cookieSecureEnabled(),
		SameSite: http.SameSiteLaxMode,
	})
}

func clearGitHubFlowCookies(w http.ResponseWriter) {
	for _, name := range []string{
		githubStateCookie,
		githubVerifierCookie,
		githubReturnCookie,
	} {
		http.SetCookie(w, &http.Cookie{
			Name:     name,
			Value:    "",
			Path:     githubCallbackPath,
			Expires:  time.Unix(0, 0),
			MaxAge:   -1,
			HttpOnly: true,
			Secure:   cookieSecureEnabled(),
			SameSite: http.SameSiteLaxMode,
		})
	}
}

func githubLoginError(w http.ResponseWriter, status int, returnTo, message string) {
	clearGitHubFlowCookies(w)
	renderLoginPage(w, status, safeReturnPath(returnTo), message)
}

// GET /api/v1/auth/github
func githubLoginHandler(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		w.Header().Set("Allow", http.MethodGet)
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}

	config, err := getGitHubOAuthConfig()
	if err != nil {
		http.Error(w, "GitHub login is not configured", http.StatusServiceUnavailable)
		return
	}

	state, err := newOAuthRandomValue()
	if err != nil {
		http.Error(w, "could not create OAuth state", http.StatusInternalServerError)
		return
	}

	verifier := oauth2.GenerateVerifier()
	returnTo := safeReturnPath(r.URL.Query().Get("return_to"))
	encodedReturn := base64.RawURLEncoding.EncodeToString([]byte(returnTo))

	setGitHubFlowCookie(w, githubStateCookie, state)
	setGitHubFlowCookie(w, githubVerifierCookie, verifier)
	setGitHubFlowCookie(w, githubReturnCookie, encodedReturn)

	authorizationURL := config.AuthCodeURL(
		state,
		oauth2.S256ChallengeOption(verifier),
	)
	http.Redirect(w, r, authorizationURL, http.StatusFound)
}

type githubUserProfile struct {
	ID int64 `json:"id"`
}

type githubEmailEntry struct {
	Email    string `json:"email"`
	Primary  bool   `json:"primary"`
	Verified bool   `json:"verified"`
}

func verifiedPrimaryGitHubEmail(entries []githubEmailEntry) string {
	for _, entry := range entries {
		if entry.Primary && entry.Verified {
			return strings.ToLower(strings.TrimSpace(entry.Email))
		}
	}
	return ""
}

func fetchGitHubJSON(ctx context.Context, token *oauth2.Token, endpoint string, target any) error {
	client := oauth2.NewClient(ctx, oauth2.StaticTokenSource(token))
	client.Timeout = 10 * time.Second

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, endpoint, nil)
	if err != nil {
		return err
	}
	req.Header.Set("Accept", "application/vnd.github+json")
	req.Header.Set("X-GitHub-Api-Version", "2022-11-28")
	req.Header.Set("User-Agent", "module3-security-auth-api")

	resp, err := client.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("GitHub API returned HTTP %d", resp.StatusCode)
	}

	decoder := json.NewDecoder(io.LimitReader(resp.Body, 1<<20))
	if err := decoder.Decode(target); err != nil {
		return fmt.Errorf("decode GitHub API response: %w", err)
	}
	return nil
}

func fetchGitHubIdentity(ctx context.Context, token *oauth2.Token) (string, string, error) {
	var profile githubUserProfile
	if err := fetchGitHubJSON(ctx, token, githubUserAPIURL, &profile); err != nil {
		return "", "", fmt.Errorf("fetch GitHub profile: %w", err)
	}
	if profile.ID <= 0 {
		return "", "", fmt.Errorf("GitHub profile has an invalid user ID")
	}

	var emails []githubEmailEntry
	if err := fetchGitHubJSON(ctx, token, githubEmailsAPIURL, &emails); err != nil {
		return "", "", fmt.Errorf("fetch GitHub email information: %w", err)
	}

	return strconv.FormatInt(profile.ID, 10), verifiedPrimaryGitHubEmail(emails), nil
}

// GET /api/v1/auth/github/callback
func githubCallbackHandler(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		w.Header().Set("Allow", http.MethodGet)
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}

	stateCookie, stateErr := r.Cookie(githubStateCookie)
	verifierCookie, verifierErr := r.Cookie(githubVerifierCookie)
	returnCookie, returnErr := r.Cookie(githubReturnCookie)

	returnTo := "/"
	if returnErr == nil {
		decoded, err := base64.RawURLEncoding.DecodeString(returnCookie.Value)
		if err == nil {
			returnTo = safeReturnPath(string(decoded))
		}
	}

	clearGitHubFlowCookies(w)

	if stateErr != nil || verifierErr != nil || returnErr != nil ||
		stateCookie.Value == "" || verifierCookie.Value == "" {
		renderLoginPage(w, http.StatusUnauthorized, returnTo,
			"Phiên đăng nhập GitHub không hợp lệ hoặc đã hết hạn.")
		return
	}

	returnedState := r.URL.Query().Get("state")
	if returnedState == "" || subtle.ConstantTimeCompare(
		[]byte(stateCookie.Value), []byte(returnedState),
	) != 1 {
		renderLoginPage(w, http.StatusUnauthorized, returnTo, "GitHub OAuth state không hợp lệ.")
		return
	}

	if r.URL.Query().Get("error") != "" {
		renderLoginPage(w, http.StatusUnauthorized, returnTo,
			"Bạn đã hủy hoặc không hoàn thành đăng nhập GitHub.")
		return
	}

	code := r.URL.Query().Get("code")
	if code == "" {
		renderLoginPage(w, http.StatusBadRequest, returnTo,
			"GitHub không trả về authorization code.")
		return
	}

	ctx, cancel := context.WithTimeout(r.Context(), 20*time.Second)
	defer cancel()

	config, err := getGitHubOAuthConfig()
	if err != nil {
		renderLoginPage(w, http.StatusServiceUnavailable, returnTo,
			"GitHub login is not configured.")
		return
	}

	token, err := config.Exchange(
		ctx,
		code,
		oauth2.VerifierOption(verifierCookie.Value),
	)
	if err != nil || token == nil || token.AccessToken == "" {
		renderLoginPage(w, http.StatusUnauthorized, returnTo,
			"Không thể xác minh authorization code từ GitHub.")
		return
	}

	providerUserID, email, err := fetchGitHubIdentity(ctx, token)
	if err != nil {
		renderLoginPage(w, http.StatusUnauthorized, returnTo,
			"Không thể xác minh thông tin tài khoản GitHub.")
		return
	}

	user, err := findOrCreateOAuthIdentity("github", providerUserID, email)
	if err != nil {
		renderLoginPage(w, http.StatusInternalServerError, returnTo,
			"Không thể lưu thông tin tài khoản GitHub.")
		return
	}

	accessToken, err := generateJWT(user)
	if err != nil {
		renderLoginPage(w, http.StatusInternalServerError, returnTo,
			"Không thể tạo phiên đăng nhập.")
		return
	}

	setAuthCookie(w, accessToken)
	http.Redirect(w, r, proxyBaseURL()+returnTo, http.StatusSeeOther)
}
