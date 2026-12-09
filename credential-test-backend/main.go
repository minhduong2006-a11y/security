package main

import (
	"crypto/subtle"
	"encoding/json"
	"log"
	"net/http"
	"os"
	"strings"
	"time"
)

type CheckResult struct {
	BasicAuthReceived bool `json:"basic_auth_received"`
	BasicAuthValid    bool `json:"basic_auth_valid"`

	APIKeyReceived bool `json:"api_key_received"`
	APIKeyValid    bool `json:"api_key_valid"`

	SessionCookieReceived bool `json:"session_cookie_received"`
	SessionCookieValid    bool `json:"session_cookie_valid"`

	ProxyJWTLeaked    bool `json:"proxy_jwt_leaked"`
	ProxyCookieLeaked bool `json:"proxy_cookie_leaked"`
}

func secureEqual(value, expected string) bool {
	if value == "" || expected == "" {
		return false
	}

	return subtle.ConstantTimeCompare(
		[]byte(value),
		[]byte(expected),
	) == 1
}

func healthHandler(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(map[string]string{
		"status":  "ok",
		"service": "credential-test-backend",
	})
}

func credentialHandler(w http.ResponseWriter, r *http.Request) {
	// Kiểm tra Basic Auth.
	username, password, hasBasicAuth := r.BasicAuth()

	basicValid := hasBasicAuth &&
		secureEqual(username, os.Getenv("TEST_BASIC_USERNAME")) &&
		secureEqual(password, os.Getenv("TEST_BASIC_PASSWORD"))

	// Kiểm tra API Key.
	apiKey := r.Header.Get("X-API-Key")

	apiKeyValid := secureEqual(
		apiKey,
		os.Getenv("TEST_API_KEY"),
	)

	// Kiểm tra Session Cookie của website đích.
	sessionCookie, cookieErr := r.Cookie("target_session")

	sessionReceived := cookieErr == nil

	sessionValid := sessionReceived &&
		secureEqual(
			sessionCookie.Value,
			os.Getenv("TEST_SESSION_COOKIE_VALUE"),
		)

	// Kiểm tra JWT của Proxy có bị gửi sang backend không.
	authorization := strings.TrimSpace(
		r.Header.Get("Authorization"),
	)

	proxyJWTLeaked := strings.HasPrefix(
		strings.ToLower(authorization),
		"bearer ",
	)

	// Kiểm tra Cookie của Proxy có bị gửi sang backend không.
	proxyCookieLeaked := false

	for _, cookie := range r.Cookies() {
		if cookie.Name == "proxy_token" {
			proxyCookieLeaked = true
			break
		}
	}

	result := CheckResult{
		BasicAuthReceived:     hasBasicAuth,
		BasicAuthValid:        basicValid,
		APIKeyReceived:        apiKey != "",
		APIKeyValid:           apiKeyValid,
		SessionCookieReceived: sessionReceived,
		SessionCookieValid:    sessionValid,
		ProxyJWTLeaked:        proxyJWTLeaked,
		ProxyCookieLeaked:     proxyCookieLeaked,
	}

	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")

	// Chỉ trả về các giá trị true/false.
	// Tuyệt đối không trả lại credential.
	json.NewEncoder(w).Encode(result)
}

func main() {
	mux := http.NewServeMux()

	mux.HandleFunc("/health", healthHandler)
	mux.HandleFunc("/", credentialHandler)

	server := &http.Server{
		Addr:              ":8080",
		Handler:           mux,
		ReadHeaderTimeout: 5 * time.Second,
	}

	log.Println("Credential Test Backend running on :8080")

	if err := server.ListenAndServe(); err != nil {
		log.Fatal(err)
	}
}
