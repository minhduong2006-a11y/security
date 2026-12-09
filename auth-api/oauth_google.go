package main

import (
	"context"
	"crypto/rand"
	"crypto/subtle"
	"encoding/base64"
	"fmt"
	"net/http"
	"net/url"
	"os"
	"strings"
	"sync"
	"time"

	"github.com/coreos/go-oidc/v3/oidc"
	"golang.org/x/oauth2"
)

const (
	googleIssuer = "https://accounts.google.com"

	googleCallbackPath = "/api/v1/auth/google/callback"

	googleStateCookie    = "google_oauth_state"
	googleNonceCookie    = "google_oauth_nonce"
	googleVerifierCookie = "google_oauth_verifier"
	googleReturnCookie   = "google_oauth_return_to"
)

var googleProviderCache struct {
	sync.Mutex
	provider *oidc.Provider
}

func getGoogleOAuthConfig(
	ctx context.Context,
) (*oidc.Provider, *oauth2.Config, error) {

	clientID := strings.TrimSpace(os.Getenv("GOOGLE_CLIENT_ID"))
	clientSecret := strings.TrimSpace(os.Getenv("GOOGLE_CLIENT_SECRET"))
	redirectURL := strings.TrimSpace(os.Getenv("GOOGLE_REDIRECT_URL"))

	if clientID == "" || clientSecret == "" || redirectURL == "" {
		return nil, nil, fmt.Errorf("Google OAuth environment variables are missing")
	}

	parsedURL, err := url.Parse(redirectURL)
	if err != nil ||
		parsedURL.Host == "" ||
		parsedURL.Path != googleCallbackPath ||
		parsedURL.RawQuery != "" ||
		parsedURL.Fragment != "" ||
		parsedURL.User != nil {
		return nil, nil, fmt.Errorf("invalid Google redirect URL")
	}

	// HTTP chỉ được phép dùng với localhost trong môi trường development.
	if parsedURL.Scheme == "http" {
		host := strings.ToLower(parsedURL.Hostname())

		if host != "localhost" && host != "127.0.0.1" && host != "::1" {
			return nil, nil, fmt.Errorf("Google redirect URL must use HTTPS")
		}
	} else if parsedURL.Scheme != "https" {
		return nil, nil, fmt.Errorf("unsupported Google redirect URL scheme")
	}

	googleProviderCache.Lock()
	defer googleProviderCache.Unlock()

	if googleProviderCache.provider == nil {
		provider, err := oidc.NewProvider(ctx, googleIssuer)
		if err != nil {
			return nil, nil, fmt.Errorf("Google OIDC discovery failed: %w", err)
		}

		googleProviderCache.provider = provider
	}

	config := &oauth2.Config{
		ClientID:     clientID,
		ClientSecret: clientSecret,
		RedirectURL:  redirectURL,
		Endpoint:     googleProviderCache.provider.Endpoint(),
		Scopes: []string{
			oidc.ScopeOpenID,
			"email",
			"profile",
		},
	}

	return googleProviderCache.provider, config, nil
}

func newOAuthRandomValue() (string, error) {
	data := make([]byte, 32)

	if _, err := rand.Read(data); err != nil {
		return "", err
	}

	return base64.RawURLEncoding.EncodeToString(data), nil
}

func googleCookieSecure() bool {
	return strings.EqualFold(os.Getenv("COOKIE_SECURE"), "true")
}

func setGoogleFlowCookie(
	w http.ResponseWriter,
	name string,
	value string,
) {
	http.SetCookie(w, &http.Cookie{
		Name:     name,
		Value:    value,
		Path:     googleCallbackPath,
		Expires:  time.Now().Add(5 * time.Minute),
		MaxAge:   300,
		HttpOnly: true,
		Secure:   googleCookieSecure(),
		SameSite: http.SameSiteLaxMode,
	})
}

func clearGoogleFlowCookies(w http.ResponseWriter) {
	names := []string{
		googleStateCookie,
		googleNonceCookie,
		googleVerifierCookie,
		googleReturnCookie,
	}

	for _, name := range names {
		http.SetCookie(w, &http.Cookie{
			Name:     name,
			Value:    "",
			Path:     googleCallbackPath,
			Expires:  time.Unix(0, 0),
			MaxAge:   -1,
			HttpOnly: true,
			Secure:   googleCookieSecure(),
			SameSite: http.SameSiteLaxMode,
		})
	}
}

func googleLoginError(
	w http.ResponseWriter,
	status int,
	returnTo string,
	message string,
) {
	clearGoogleFlowCookies(w)

	renderLoginPage(
		w,
		status,
		safeReturnPath(returnTo),
		message,
	)
}

// GET /api/v1/auth/google
func googleLoginHandler(
	w http.ResponseWriter,
	r *http.Request,
) {
	if r.Method != http.MethodGet {
		w.Header().Set("Allow", "GET")
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}

	ctx, cancel := context.WithTimeout(r.Context(), 15*time.Second)
	defer cancel()

	_, config, err := getGoogleOAuthConfig(ctx)
	if err != nil {
		http.Error(w, "Google login is not configured", http.StatusServiceUnavailable)
		return
	}

	state, err := newOAuthRandomValue()
	if err != nil {
		http.Error(w, "could not create OAuth state", http.StatusInternalServerError)
		return
	}

	nonce, err := newOAuthRandomValue()
	if err != nil {
		http.Error(w, "could not create OAuth nonce", http.StatusInternalServerError)
		return
	}

	verifier := oauth2.GenerateVerifier()

	returnTo := safeReturnPath(r.URL.Query().Get("return_to"))
	encodedReturn := base64.RawURLEncoding.EncodeToString([]byte(returnTo))

	setGoogleFlowCookie(w, googleStateCookie, state)
	setGoogleFlowCookie(w, googleNonceCookie, nonce)
	setGoogleFlowCookie(w, googleVerifierCookie, verifier)
	setGoogleFlowCookie(w, googleReturnCookie, encodedReturn)

	authorizationURL := config.AuthCodeURL(
		state,
		oauth2.S256ChallengeOption(verifier),
		oauth2.SetAuthURLParam("nonce", nonce),
		oauth2.SetAuthURLParam("prompt", "select_account"),
	)

	http.Redirect(w, r, authorizationURL, http.StatusFound)
}

// GET /api/v1/auth/google/callback
func googleCallbackHandler(
	w http.ResponseWriter,
	r *http.Request,
) {
	if r.Method != http.MethodGet {
		w.Header().Set("Allow", "GET")
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}

	stateCookie, stateErr := r.Cookie(googleStateCookie)
	nonceCookie, nonceErr := r.Cookie(googleNonceCookie)
	verifierCookie, verifierErr := r.Cookie(googleVerifierCookie)
	returnCookie, returnErr := r.Cookie(googleReturnCookie)

	returnTo := "/"

	if returnErr == nil {
		decoded, err := base64.RawURLEncoding.DecodeString(returnCookie.Value)
		if err == nil {
			returnTo = safeReturnPath(string(decoded))
		}
	}

	// Đọc xong thì xóa các cookie OAuth tạm thời.
	clearGoogleFlowCookies(w)

	if stateErr != nil ||
		nonceErr != nil ||
		verifierErr != nil ||
		returnErr != nil ||
		stateCookie.Value == "" ||
		nonceCookie.Value == "" ||
		verifierCookie.Value == "" {
		renderLoginPage(
			w,
			http.StatusUnauthorized,
			returnTo,
			"Phiên đăng nhập Google không hợp lệ hoặc đã hết hạn.",
		)
		return
	}

	returnedState := r.URL.Query().Get("state")

	if returnedState == "" ||
		subtle.ConstantTimeCompare(
			[]byte(stateCookie.Value),
			[]byte(returnedState),
		) != 1 {
		renderLoginPage(
			w,
			http.StatusUnauthorized,
			returnTo,
			"OAuth state không hợp lệ.",
		)
		return
	}

	if providerError := r.URL.Query().Get("error"); providerError != "" {
		renderLoginPage(
			w,
			http.StatusUnauthorized,
			returnTo,
			"Bạn đã hủy hoặc không hoàn thành đăng nhập Google.",
		)
		return
	}

	code := r.URL.Query().Get("code")
	if code == "" {
		renderLoginPage(
			w,
			http.StatusBadRequest,
			returnTo,
			"Google không trả về authorization code.",
		)
		return
	}

	ctx, cancel := context.WithTimeout(r.Context(), 20*time.Second)
	defer cancel()

	provider, config, err := getGoogleOAuthConfig(ctx)
	if err != nil {
		renderLoginPage(
			w,
			http.StatusServiceUnavailable,
			returnTo,
			"Không thể kết nối Google Identity Provider.",
		)
		return
	}

	// Đổi authorization code lấy token, kèm PKCE verifier.
	oauthToken, err := config.Exchange(
		ctx,
		code,
		oauth2.VerifierOption(verifierCookie.Value),
	)
	if err != nil {
		renderLoginPage(
			w,
			http.StatusUnauthorized,
			returnTo,
			"Không thể xác minh authorization code.",
		)
		return
	}

	rawIDToken, ok := oauthToken.Extra("id_token").(string)
	if !ok || rawIDToken == "" {
		renderLoginPage(
			w,
			http.StatusUnauthorized,
			returnTo,
			"Google không trả về ID Token hợp lệ.",
		)
		return
	}

	// Kiểm tra chữ ký, issuer, audience và expiry.
	verifier := provider.VerifierContext(
		ctx,
		&oidc.Config{
			ClientID: config.ClientID,
		},
	)

	idToken, err := verifier.Verify(ctx, rawIDToken)
	if err != nil {
		renderLoginPage(
			w,
			http.StatusUnauthorized,
			returnTo,
			"Google ID Token không hợp lệ.",
		)
		return
	}

	// go-oidc không tự kiểm tra nonce, nên phải kiểm tra riêng.
	if idToken.Nonce == "" ||
		subtle.ConstantTimeCompare(
			[]byte(idToken.Nonce),
			[]byte(nonceCookie.Value),
		) != 1 {
		renderLoginPage(
			w,
			http.StatusUnauthorized,
			returnTo,
			"Google nonce không hợp lệ.",
		)
		return
	}

	var googleClaims struct {
		Email         string `json:"email"`
		EmailVerified bool   `json:"email_verified"`
		Name          string `json:"name"`
	}

	if err := idToken.Claims(&googleClaims); err != nil {
		renderLoginPage(
			w,
			http.StatusUnauthorized,
			returnTo,
			"Không thể đọc thông tin tài khoản Google.",
		)
		return
	}

	if strings.TrimSpace(idToken.Subject) == "" ||
		strings.TrimSpace(googleClaims.Email) == "" ||
		!googleClaims.EmailVerified {
		renderLoginPage(
			w,
			http.StatusForbidden,
			returnTo,
			"Tài khoản Google chưa có email được xác minh.",
		)
		return
	}

	// Tìm hoặc tạo tài khoản nội bộ dựa trên Google subject.
	user, err := findOrCreateOAuthIdentity(
		"google",
		idToken.Subject,
		googleClaims.Email,
	)
	if err != nil {
		renderLoginPage(
			w,
			http.StatusInternalServerError,
			returnTo,
			"Không thể lưu thông tin tài khoản Google.",
		)
		return
	}

	// Phát hành JWT nội bộ, sử dụng chung cơ chế hiện tại.
	accessToken, err := generateJWT(user)
	if err != nil {
		renderLoginPage(
			w,
			http.StatusInternalServerError,
			returnTo,
			"Không thể tạo phiên đăng nhập.",
		)
		return
	}

	setAuthCookie(w, accessToken)

	http.Redirect(
		w,
		r,
		proxyBaseURL()+returnTo,
		http.StatusSeeOther,
	)
}
