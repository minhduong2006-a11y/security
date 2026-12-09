package traefik_auth_plugin

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"os"
	"strings"
	"time"
)

type Config struct {
	SiteID          string `mapstructure:"siteID"`
	AuthAPIURL      string `mapstructure:"authAPIURL"`
	LoginURL        string `mapstructure:"loginURL"`
	TokenCookieName string `mapstructure:"tokenCookieName"`
	TimeoutSeconds  int    `mapstructure:"timeoutSeconds"`
}

func CreateConfig() *Config {
	return &Config{
		SiteID:          "site_google",
		AuthAPIURL:      "http://localhost:8081",
		LoginURL:        "http://localhost:3000/login",
		TokenCookieName: "proxy_token",
		TimeoutSeconds:  3,
	}
}

type AuthPlugin struct {
	next          http.Handler
	siteID        string
	authURL       string
	loginURL      string
	cookie        string
	internalToken string
	client        *http.Client
}

type AccessResponse struct {
	Allowed bool   `json:"allowed"`
	SiteID  string `json:"site_id"`
}

type CredentialInjectItem struct {
	CredentialID   string `json:"credential_id"`
	CredentialType string `json:"credential_type"`
	HeaderName     string `json:"header_name"`
	Value          string `json:"value"`
}

type CredentialInjectResponse struct {
	SiteID      string                 `json:"site_id"`
	Credentials []CredentialInjectItem `json:"credentials"`
}

func New(
	ctx context.Context,
	next http.Handler,
	config *Config,
	name string,
) (http.Handler, error) {

	if config == nil {
		return nil, fmt.Errorf("plugin config is nil")
	}

	if strings.TrimSpace(config.SiteID) == "" {
		return nil, fmt.Errorf("siteID is required")
	}

	if strings.TrimSpace(config.AuthAPIURL) == "" {
		return nil, fmt.Errorf("authAPIURL is required")
	}

	if strings.TrimSpace(config.LoginURL) == "" {
		return nil, fmt.Errorf("loginURL is required")
	}

	if config.TokenCookieName == "" {
		config.TokenCookieName = "proxy_token"
	}

	if config.TimeoutSeconds <= 0 {
		config.TimeoutSeconds = 3
	}
	internalToken := strings.TrimSpace(
		os.Getenv("INTERNAL_SERVICE_TOKEN"),
	)

	if internalToken == "" {
		return nil, fmt.Errorf(
			"INTERNAL_SERVICE_TOKEN is required",
		)
	}

	return &AuthPlugin{
		next:          next,
		siteID:        config.SiteID,
		authURL:       strings.TrimRight(config.AuthAPIURL, "/"),
		loginURL:      config.LoginURL,
		cookie:        config.TokenCookieName,
		internalToken: internalToken,
		client: &http.Client{
			Timeout: time.Duration(config.TimeoutSeconds) * time.Second,
		},
	}, nil
}

func (p *AuthPlugin) getToken(r *http.Request) string {
	const prefix = "Bearer "

	authHeader := r.Header.Get("Authorization")

	if strings.HasPrefix(authHeader, prefix) {
		token := strings.TrimSpace(
			strings.TrimPrefix(authHeader, prefix),
		)

		if token != "" && !strings.ContainsAny(token, " \t\r\n") {
			return token
		}
	}

	cookie, err := r.Cookie(p.cookie)
	if err == nil {
		return strings.TrimSpace(cookie.Value)
	}

	return ""
}

func (p *AuthPlugin) checkAccess(
	r *http.Request,
	token string,
) (bool, int, error) {

	endpoint, err := url.Parse(
		p.authURL + "/api/v1/auth/check-access",
	)
	if err != nil {
		return false, 0, err
	}

	query := endpoint.Query()
	// Site được xác định bởi middleware cấu hình trong Traefik.
	query.Set("site_id", p.siteID)

	// Lấy path và HTTP method từ request thực tế.
	query.Set("path", r.URL.Path)
	query.Set("method", r.Method)

	endpoint.RawQuery = query.Encode()

	query.Set("site_id", p.siteID)
	endpoint.RawQuery = query.Encode()

	req, err := http.NewRequestWithContext(
		r.Context(),
		http.MethodGet,
		endpoint.String(),
		nil,
	)
	if err != nil {
		return false, 0, err
	}

	req.Header.Set("Authorization", "Bearer "+token)

	resp, err := p.client.Do(req)
	if err != nil {
		return false, 0, err
	}
	defer resp.Body.Close()

	if resp.StatusCode == http.StatusUnauthorized {
		return false, resp.StatusCode, nil
	}

	if resp.StatusCode == http.StatusForbidden {
		return false, resp.StatusCode, nil
	}

	if resp.StatusCode != http.StatusOK {
		return false, resp.StatusCode,
			fmt.Errorf("unexpected Auth API status: %d", resp.StatusCode)
	}

	var result AccessResponse

	if err := json.NewDecoder(resp.Body).Decode(&result); err != nil {
		return false, resp.StatusCode, err
	}

	return result.Allowed && result.SiteID == p.siteID,
		resp.StatusCode,
		nil
}

func (p *AuthPlugin) fetchCredential(
	r *http.Request,
	token string,
) ([]CredentialInjectItem, int, error) {

	endpoint, err := url.Parse(
		p.authURL + "/api/v1/internal/credentials/inject",
	)
	if err != nil {
		return nil, 0, err
	}

	// Xác định website cần lấy credential.
	query := endpoint.Query()
	query.Set("site_id", p.siteID)
	endpoint.RawQuery = query.Encode()

	// Tạo HTTP request tới Auth API.
	req, err := http.NewRequestWithContext(
		r.Context(),
		http.MethodGet,
		endpoint.String(),
		nil,
	)
	if err != nil {
		return nil, 0, err
	}

	// JWT của người dùng đã được xác thực.
	req.Header.Set(
		"Authorization",
		"Bearer "+token,
	)

	// Secret nội bộ giữa Traefik và Auth API.
	req.Header.Set(
		"X-Internal-Service-Token",
		p.internalToken,
	)

	// Gửi request.
	resp, err := p.client.Do(req)
	if err != nil {
		return nil, 0, err
	}
	defer resp.Body.Close()

	// Site chưa cấu hình credential.
	if resp.StatusCode == http.StatusNotFound {
		return nil, resp.StatusCode, nil
	}

	// Xử lý các HTTP status không mong muốn.
	if resp.StatusCode != http.StatusOK {
		return nil, resp.StatusCode,
			fmt.Errorf(
				"credential API returned HTTP %d",
				resp.StatusCode,
			)
	}

	// Đọc danh sách credential.
	var result CredentialInjectResponse

	if err := json.NewDecoder(resp.Body).Decode(&result); err != nil {
		return nil, resp.StatusCode, err
	}

	// Kiểm tra dữ liệu thuộc đúng website.
	if result.SiteID != p.siteID {
		return nil, resp.StatusCode,
			fmt.Errorf("credential site mismatch")
	}

	// Không chấp nhận danh sách rỗng.
	if len(result.Credentials) == 0 {
		return nil, http.StatusNotFound, nil
	}

	// Kiểm tra từng credential trước khi sử dụng.
	for _, credential := range result.Credentials {

		if credential.CredentialID == "" {
			return nil, resp.StatusCode,
				fmt.Errorf("missing credential ID")
		}

		if credential.Value == "" {
			return nil, resp.StatusCode,
				fmt.Errorf("empty credential value")
		}
	}

	return result.Credentials, resp.StatusCode, nil
}

func (p *AuthPlugin) stripProxyCredentials(
	r *http.Request,
) {

	// Authorization Bearer là token của Proxy.
	auth := strings.TrimSpace(
		r.Header.Get("Authorization"),
	)

	if strings.HasPrefix(
		strings.ToLower(auth),
		"bearer ",
	) {
		r.Header.Del("Authorization")
	}

	// Xóa Cookie của Proxy, nhưng giữ lại Cookie khác
	// mà trình duyệt có thể gửi cho website đích.
	cookies := r.Cookies()

	r.Header.Del("Cookie")

	for _, cookie := range cookies {
		if cookie.Name == p.cookie {
			continue
		}

		r.AddCookie(cookie)
	}
}

func (p *AuthPlugin) injectCredential(
	r *http.Request,
	credential CredentialInjectItem,
) error {

	if credential.Value == "" {
		return fmt.Errorf("empty credential value")
	}

	if strings.ContainsAny(credential.Value, "\r\n\x00") {
		return fmt.Errorf("invalid credential value")
	}

	switch credential.CredentialType {

	case "basic_auth":
		// Basic Auth chỉ được phép sử dụng Authorization.
		if !strings.EqualFold(
			credential.HeaderName,
			"Authorization",
		) {
			return fmt.Errorf("invalid Basic Auth header")
		}

		if !strings.HasPrefix(
			credential.Value,
			"Basic ",
		) {
			return fmt.Errorf("invalid Basic Auth value")
		}

		r.Header.Set(
			"Authorization",
			credential.Value,
		)

	case "api_key":
		headerName := http.CanonicalHeaderKey(
			strings.TrimSpace(credential.HeaderName),
		)

		// Chỉ cho phép custom header bắt đầu bằng X-.
		if !strings.HasPrefix(
			strings.ToUpper(headerName),
			"X-",
		) {
			return fmt.Errorf("invalid API Key header")
		}

		if headerName == "X-Internal-Service-Token" ||
			strings.HasPrefix(headerName, "X-Forwarded-") {
			return fmt.Errorf("reserved API Key header")
		}

		r.Header.Set(
			headerName,
			credential.Value,
		)

	case "cookie":
		if !strings.EqualFold(
			credential.HeaderName,
			"Cookie",
		) {
			return fmt.Errorf("invalid Cookie header")
		}

		// Parse các Cookie được cung cấp bởi website đích.
		incomingRequest := &http.Request{
			Header: make(http.Header),
		}

		incomingRequest.Header.Set(
			"Cookie",
			credential.Value,
		)

		incomingCookies := incomingRequest.Cookies()

		if len(incomingCookies) == 0 {
			return fmt.Errorf("invalid destination Cookie")
		}

		// Giữ Cookie hiện có của người dùng,
		// nhưng Cookie đích sẽ ghi đè nếu trùng tên.
		cookieMap := make(map[string]*http.Cookie)
		cookieOrder := make([]string, 0)

		for _, c := range r.Cookies() {
			if c.Name == p.cookie || c.Name == "proxy_token" {
				continue
			}

			if _, exists := cookieMap[c.Name]; !exists {
				cookieOrder = append(cookieOrder, c.Name)
			}

			cookieCopy := *c
			cookieMap[c.Name] = &cookieCopy
		}

		for _, c := range incomingCookies {
			if c.Name == "" ||
				c.Name == p.cookie ||
				c.Name == "proxy_token" {
				return fmt.Errorf("invalid or reserved destination Cookie")
			}

			if _, exists := cookieMap[c.Name]; !exists {
				cookieOrder = append(cookieOrder, c.Name)
			}

			cookieCopy := *c
			cookieMap[c.Name] = &cookieCopy
		}

		var cookieValues []string

		for _, name := range cookieOrder {
			if c, exists := cookieMap[name]; exists {
				cookieValues = append(
					cookieValues,
					c.Name+"="+c.Value,
				)
			}
		}

		r.Header.Set(
			"Cookie",
			strings.Join(cookieValues, "; "),
		)

	default:
		return fmt.Errorf(
			"unsupported credential type: %s",
			credential.CredentialType,
		)
	}

	return nil
}

func (p *AuthPlugin) redirectToLogin(
	w http.ResponseWriter,
	r *http.Request,
) {
	loginURL, err := url.Parse(p.loginURL)
	if err != nil {
		http.Error(w, "invalid login URL", http.StatusInternalServerError)
		return
	}

	query := loginURL.Query()
	query.Set("return_to", r.URL.String())
	loginURL.RawQuery = query.Encode()

	http.Redirect(
		w,
		r,
		loginURL.String(),
		http.StatusFound,
	)
}

func (p *AuthPlugin) ServeHTTP(
	w http.ResponseWriter,
	r *http.Request,
) {
	token := p.getToken(r)

	if token == "" {
		if r.Method == http.MethodGet ||
			r.Method == http.MethodHead {
			p.redirectToLogin(w, r)
			return
		}

		http.Error(
			w,
			"authentication required",
			http.StatusUnauthorized,
		)
		return
	}

	allowed, status, err := p.checkAccess(r, token)

	if err != nil {
		http.Error(
			w,
			"authentication service unavailable",
			http.StatusServiceUnavailable,
		)
		return
	}

	if status == http.StatusUnauthorized {
		http.Error(
			w,
			"invalid or expired token",
			http.StatusUnauthorized,
		)
		return
	}

	if !allowed {
		http.Error(
			w,
			"access denied",
			http.StatusForbidden,
		)
		return
	}

	// Lấy credential của website đích sau khi đã qua Auth và RBAC.
	credentials, credentialStatus, err := p.fetchCredential(r, token)

	if err != nil {
		http.Error(
			w,
			"credential service unavailable",
			http.StatusServiceUnavailable,
		)
		return
	}

	// Luôn loại bỏ JWT/Cookie xác thực riêng của Proxy
	// trước khi request được chuyển tới website đích.
	p.stripProxyCredentials(r)

	// HTTP 404 ở đây có nghĩa Site chưa cấu hình credential.
	// Request vẫn được phép đi tiếp sau khi Auth/RBAC thành công.
	if credentialStatus == http.StatusOK {

		for _, credential := range credentials {
			if err := p.injectCredential(r, credential); err != nil {
				http.Error(
					w,
					"could not inject destination credential",
					http.StatusInternalServerError,
				)
				return
			}
		}

	} else if credentialStatus != http.StatusNotFound {

		http.Error(
			w,
			"unexpected credential service response",
			http.StatusServiceUnavailable,
		)
		return
	}

	// Chỉ lúc này request mới được chuyển tới website đích.
	p.next.ServeHTTP(w, r)
}
