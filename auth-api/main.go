package main

import (
	"encoding/json"
	"html/template"
	"log"
	"net/http"
	"net/url"
	"os"
	"strings"
	"time"
)

type HealthResponse struct {
	Status  string `json:"status"`
	Service string `json:"service"`
}

type LoginRequest struct {
	Username string `json:"username"`
	Password string `json:"password"`
}

type LoginResponse struct {
	AccessToken string `json:"access_token"`
	TokenType   string `json:"token_type"`
	ExpiresIn   int    `json:"expires_in"`
}

type VerifyResponse struct {
	Valid    bool   `json:"valid"`
	UserID   string `json:"user_id,omitempty"`
	Username string `json:"username,omitempty"`
	Role     string `json:"role,omitempty"`
}

type AccessCheckResponse struct {
	Allowed bool   `json:"allowed"`
	SiteID  string `json:"site_id"`
	Path    string `json:"path,omitempty"`
	Method  string `json:"method,omitempty"`
}

const (
	authCookieName = "proxy_token"
	tokenLifetime  = time.Hour
	maxRequestBody = 1 << 20
)

type LoginPageData struct {
	ReturnTo  string
	Error     string
	CSRFToken string
}

const loginPageHTML = `<!DOCTYPE html>
<html lang="vi">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1">
    <title>Module 3 Security - Login</title>
    <style>
        * { box-sizing: border-box; }
        body {
            margin: 0;
            min-height: 100vh;
            display: grid;
            place-items: center;
            padding: 24px;
            background: #f3f5f9;
            font-family: Arial, sans-serif;
        }
        .card {
            width: 100%;
            max-width: 400px;
            padding: 32px;
            background: white;
            border-radius: 16px;
            box-shadow: 0 12px 35px rgba(0,0,0,.08);
        }
        .brand {
            color: #2563eb;
            font-weight: bold;
            font-size: 13px;
            margin-bottom: 15px;
        }
        h1 { margin: 0 0 8px; color: #172033; }
        p { color: #64748b; margin-bottom: 25px; }
        label {
            display: block;
            font-weight: 600;
            margin: 16px 0 7px;
        }
        input {
            width: 100%;
            padding: 12px;
            border: 1px solid #cbd5e1;
            border-radius: 8px;
            font-size: 15px;
        }
        button {
            width: 100%;
            margin-top: 24px;
            padding: 13px;
            border: 0;
            border-radius: 8px;
            background: #2563eb;
            color: white;
            font-weight: bold;
            cursor: pointer;
        }
        button:hover { background: #1d4ed8; }
        .error {
            color: #b91c1c;
            background: #fef2f2;
            padding: 12px;
            border-radius: 8px;
            margin-bottom: 15px;
        }
		.oauth-login {
    		display: block;
    		margin-top: 14px;
    		padding: 13px;
    		border: 1px solid #cbd5e1;
    		border-radius: 8px;
    		color: #172033;
    		text-align: center;
    		text-decoration: none;
    		font-weight: bold;
		}

		.oauth-login:hover {
   			 background: #f1f5f9;
		}
    </style>
</head>
<body>
    <main class="card">
        <div class="brand">MODULE 3 SECURITY</div>
        <h1>Đăng nhập</h1>
        <p>Đăng nhập để tiếp tục truy cập Proxy.</p>

        {{if .Error}}
        <div class="error">{{.Error}}</div>
        {{end}}

        <form method="POST" action="/login">
            <label for="username">Username</label>
            <input id="username" name="username"
                autocomplete="username" required autofocus>

            <label for="password">Password</label>
            <input id="password" name="password"
                type="password"
                autocomplete="current-password" required>

            <input type="hidden"
                name="return_to"
                value="{{.ReturnTo}}">
            <input type="hidden"
                name="csrf_token"
                value="{{.CSRFToken}}">

            <button type="submit">Đăng nhập</button>
        </form>
		<a class="oauth-login"
   			href="/api/v1/auth/google?return_to={{.ReturnTo}}">
    		Đăng nhập bằng Google
		</a>
		<a class="oauth-login"
			href="/api/v1/auth/github?return_to={{.ReturnTo}}">
		Đăng nhập bằng GitHub
		</a>
    </main>
</body>
</html>`

var loginTemplate = template.Must(
	template.New("login").Parse(loginPageHTML),
)

func writeJSON(w http.ResponseWriter, status int, data interface{}) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	if err := json.NewEncoder(w).Encode(data); err != nil {
		log.Printf("write JSON response: %v", err)
	}
}

func renderLoginPage(
	w http.ResponseWriter,
	status int,
	returnTo string,
	errorMessage string,
) {
	csrfToken, err := newCSRFToken()
	if err != nil {
		log.Printf("create login CSRF token: %v", err)
		http.Error(w, "could not initialize secure login form", http.StatusInternalServerError)
		return
	}
	setCSRFTokenCookie(w, csrfToken)

	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Pragma", "no-cache")
	w.WriteHeader(status)

	err = loginTemplate.Execute(w, LoginPageData{
		ReturnTo:  returnTo,
		Error:     errorMessage,
		CSRFToken: csrfToken,
	})

	if err != nil {
		log.Printf("render login page: %v", err)
	}
}

// Chỉ chấp nhận đường dẫn nội bộ, không cho redirect tới website bên ngoài.
func safeReturnPath(value string) string {
	value = strings.TrimSpace(value)

	if value == "" ||
		strings.HasPrefix(value, "//") ||
		strings.ContainsAny(value, "\\\r\n") {
		return "/"
	}

	parsed, err := url.Parse(value)

	if err != nil ||
		parsed.IsAbs() ||
		parsed.Host != "" ||
		!strings.HasPrefix(parsed.Path, "/") ||
		strings.HasPrefix(parsed.Path, "//") {
		return "/"
	}

	return value
}

func proxyBaseURL() string {
	base := strings.TrimSpace(os.Getenv("PROXY_BASE_URL"))

	if base == "" {
		return "http://localhost:8080"
	}

	parsed, err := url.Parse(base)

	if err != nil ||
		(parsed.Scheme != "http" && parsed.Scheme != "https") ||
		parsed.Host == "" {
		return "http://localhost:8080"
	}

	return strings.TrimRight(base, "/")
}

// Đưa JWT vào Cookie thay vì yêu cầu JavaScript tự lưu token.
func setAuthCookie(w http.ResponseWriter, token string) {
	secure := cookieSecureEnabled()

	http.SetCookie(w, &http.Cookie{
		Name:     authCookieName,
		Value:    token,
		Path:     "/",
		Expires:  time.Now().Add(tokenLifetime),
		MaxAge:   int(tokenLifetime.Seconds()),
		HttpOnly: true,
		Secure:   secure,
		SameSite: http.SameSiteLaxMode,
	})
}

// GET /login: hiển thị trang đăng nhập.
// POST /login: xác thực và cấp Cookie.
func loginUIHandler(w http.ResponseWriter, r *http.Request) {
	switch r.Method {

	case http.MethodGet:
		returnTo := safeReturnPath(
			r.URL.Query().Get("return_to"),
		)

		renderLoginPage(
			w,
			http.StatusOK,
			returnTo,
			"",
		)

	case http.MethodPost:
		r.Body = http.MaxBytesReader(
			w,
			r.Body,
			maxRequestBody,
		)
		defer r.Body.Close()

		if err := r.ParseForm(); err != nil {
			renderLoginPage(
				w,
				http.StatusBadRequest,
				"/",
				"Form không hợp lệ.",
			)
			return
		}
		if !validCSRFRequest(r, r.FormValue("csrf_token")) {
			renderLoginPage(
				w,
				http.StatusForbidden,
				safeReturnPath(r.FormValue("return_to")),
				"Yêu cầu không hợp lệ hoặc đã hết hạn. Vui lòng tải lại trang đăng nhập.",
			)
			return
		}

		username := strings.TrimSpace(
			r.FormValue("username"),
		)
		password := r.FormValue("password")

		returnTo := safeReturnPath(
			r.FormValue("return_to"),
		)

		clientIP := loginClientIP(r)
		if retryAfter := loginRateLimitRetry(clientIP, username); retryAfter > 0 {
			setLoginRetryAfter(w, retryAfter)
			renderLoginPage(
				w,
				http.StatusTooManyRequests,
				returnTo,
				"Bạn đã đăng nhập sai quá nhiều lần. Vui lòng thử lại sau.",
			)
			return
		}

		user, ok := authenticateUser(username, password)

		if !ok {
			recordLoginFailure(clientIP, username)
			renderLoginPage(
				w,
				http.StatusUnauthorized,
				returnTo,
				"Tên đăng nhập hoặc mật khẩu không đúng.",
			)
			return
		}
		clearLoginFailures(clientIP, username)

		token, err := generateJWT(*user)

		if err != nil {
			log.Printf("generate browser JWT: %v", err)

			renderLoginPage(
				w,
				http.StatusInternalServerError,
				returnTo,
				"Không thể tạo phiên đăng nhập.",
			)
			return
		}

		setAuthCookie(w, token)

		// Sau khi đăng nhập, quay lại website ban đầu qua Proxy.
		http.Redirect(
			w,
			r,
			proxyBaseURL()+returnTo,
			http.StatusSeeOther,
		)

	default:
		w.Header().Set("Allow", "GET, POST")
		http.Error(
			w,
			"method not allowed",
			http.StatusMethodNotAllowed,
		)
	}
}

func healthHandler(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	writeJSON(w, http.StatusOK, HealthResponse{
		Status:  "ok",
		Service: "module3-auth-api",
	})
}

func loginHandler(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, 16*1024)
	defer r.Body.Close()

	var req LoginRequest
	decoder := json.NewDecoder(r.Body)
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&req); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{
			"error": "invalid JSON",
		})
		return
	}

	clientIP := loginClientIP(r)
	if retryAfter := loginRateLimitRetry(clientIP, req.Username); retryAfter > 0 {
		setLoginRetryAfter(w, retryAfter)
		writeJSON(w, http.StatusTooManyRequests, map[string]string{
			"error": "too many login attempts; try again later",
		})
		return
	}

	user, ok := authenticateUser(req.Username, req.Password)
	if !ok {
		recordLoginFailure(clientIP, req.Username)
		writeJSON(w, http.StatusUnauthorized, map[string]string{
			"error": "invalid username or password",
		})
		return
	}
	clearLoginFailures(clientIP, req.Username)
	token, err := generateJWT(*user)
	if err != nil {
		log.Printf("generate JWT: %v", err)
		writeJSON(w, http.StatusInternalServerError, map[string]string{
			"error": "could not create access token",
		})
		return
	}
	writeJSON(w, http.StatusOK, LoginResponse{
		AccessToken: token,
		TokenType:   "Bearer",
		ExpiresIn:   3600,
	})
}

func bearerToken(r *http.Request) string {
	const prefix = "Bearer "
	header := r.Header.Get("Authorization")
	if !strings.HasPrefix(header, prefix) {
		return ""
	}
	token := strings.TrimSpace(strings.TrimPrefix(header, prefix))
	if token == "" || strings.ContainsAny(token, " \t\r\n") {
		return ""
	}
	return token
}

func getRequestToken(r *http.Request) string {
	// Ưu tiên Authorization Header.
	token := bearerToken(r)
	if token != "" {
		return token
	}

	// Nếu không có Header thì lấy từ Cookie.
	cookie, err := r.Cookie(authCookieName)
	if err != nil {
		return ""
	}

	return strings.TrimSpace(cookie.Value)
}

func clearAuthCookie(w http.ResponseWriter) {
	secure := cookieSecureEnabled()

	http.SetCookie(w, &http.Cookie{
		Name:     authCookieName,
		Value:    "",
		Path:     "/",
		Expires:  time.Unix(0, 0),
		MaxAge:   -1,
		HttpOnly: true,
		Secure:   secure,
		SameSite: http.SameSiteLaxMode,
	})
}

func logoutCurrentSession(r *http.Request) {
	token := getRequestToken(r)
	if token == "" {
		return
	}

	claims, err := validateJWT(token)
	if err != nil {
		// Token đã không hợp lệ hoặc đã bị thu hồi.
		return
	}

	revokeSession(claims.ID, claims.Subject)
}

func logoutAPIHandler(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(
			w,
			"method not allowed",
			http.StatusMethodNotAllowed,
		)
		return
	}

	// Bearer-token clients are not using ambient browser credentials.
	// Cookie-authenticated browser requests must present the CSRF header.
	if bearerToken(r) == "" {
		if _, err := r.Cookie(authCookieName); err == nil &&
			!validCSRFRequest(r, r.Header.Get("X-CSRF-Token")) {
			http.Error(w, "CSRF validation failed", http.StatusForbidden)
			return
		}
	}

	logoutCurrentSession(r)
	clearAuthCookie(w)
	clearCSRFTokenCookie(w)

	writeJSON(w, http.StatusOK, map[string]interface{}{
		"logged_out": true,
		"message":    "logout successful",
	})
}

func logoutUIHandler(w http.ResponseWriter, r *http.Request) {
	switch r.Method {
	case http.MethodGet:
		csrfToken, err := newCSRFToken()
		if err != nil {
			http.Error(w, "could not initialize secure logout form", http.StatusInternalServerError)
			return
		}
		setCSRFTokenCookie(w, csrfToken)
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		w.Header().Set("Cache-Control", "no-store")

		w.Write([]byte(`<!DOCTYPE html>
<html lang="vi">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Đăng xuất</title>
<style>
body {
	font-family: Arial, sans-serif;
	background: #f3f5f9;
	display: grid;
	place-items: center;
	min-height: 100vh;
	margin: 0;
}
.card {
	background: white;
	padding: 32px;
	border-radius: 14px;
	text-align: center;
	width: 320px;
}
button {
	background: #dc2626;
	color: white;
	border: 0;
	padding: 12px 24px;
	border-radius: 8px;
	cursor: pointer;
	font-weight: bold;
}
</style>
</head>
<body>
<div class="card">
	<h2>Đăng xuất</h2>
	<p>Bạn có chắc chắn muốn đăng xuất?</p>
	<form method="POST" action="/logout">
		<input type="hidden" name="csrf_token" value="` + template.HTMLEscapeString(csrfToken) + `">
		<button type="submit">Đăng xuất</button>
	</form>
</div>
</body>
</html>`))

	case http.MethodPost:
		r.Body = http.MaxBytesReader(w, r.Body, 16*1024)
		defer r.Body.Close()
		if err := r.ParseForm(); err != nil ||
			!validCSRFRequest(r, r.FormValue("csrf_token")) {
			http.Error(w, "CSRF validation failed", http.StatusForbidden)
			return
		}
		logoutCurrentSession(r)
		clearAuthCookie(w)
		clearCSRFTokenCookie(w)

		http.Redirect(
			w,
			r,
			"/login",
			http.StatusSeeOther,
		)

	default:
		w.Header().Set("Allow", "GET, POST")
		http.Error(
			w,
			"method not allowed",
			http.StatusMethodNotAllowed,
		)
	}
}

func verifyHandler(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	tokenString := bearerToken(r)
	if tokenString == "" {
		writeJSON(w, http.StatusUnauthorized, map[string]string{
			"error": "missing or invalid bearer token",
		})
		return
	}
	claims, err := validateJWT(tokenString)
	if err != nil {
		writeJSON(w, http.StatusUnauthorized, map[string]string{
			"error": "invalid or expired token",
		})
		return
	}
	writeJSON(w, http.StatusOK, VerifyResponse{
		Valid:    true,
		UserID:   claims.Subject,
		Username: claims.Username,
		Role:     claims.Role,
	})
}

func checkAccessHandler(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}

	tokenString := bearerToken(r)
	if tokenString == "" {
		writeJSON(w, http.StatusUnauthorized, map[string]string{
			"error": "missing or invalid bearer token",
		})
		return
	}

	claims, err := validateJWT(tokenString)
	if err != nil {
		writeJSON(w, http.StatusUnauthorized, map[string]string{
			"error": "invalid or expired token",
		})
		return
	}

	query := r.URL.Query()

	siteID := query.Get("site_id")
	requestPath := query.Get("path")
	requestMethod := strings.ToUpper(query.Get("method"))

	if siteID == "" {
		writeJSON(w, http.StatusBadRequest, map[string]string{
			"error": "missing site_id",
		})
		return
	}

	// Nếu truyền path thì bắt buộc phải truyền method và ngược lại.
	if (requestPath == "") != (requestMethod == "") {
		writeJSON(w, http.StatusBadRequest, map[string]string{
			"error": "path and method must be provided together",
		})
		return
	}

	var allowed bool

	// Không truyền path/method: kiểm tra theo Site-level.
	if requestPath == "" {
		allowed = checkSiteAccess(claims.Subject, siteID)
	} else {
		// Kiểm tra đường dẫn hợp lệ.
		if !strings.HasPrefix(requestPath, "/") ||
			strings.ContainsAny(requestPath, "\\\r\n") {
			writeJSON(w, http.StatusBadRequest, map[string]string{
				"error": "invalid request path",
			})
			return
		}

		allowed = checkEndpointAccess(
			claims.Subject,
			siteID,
			requestPath,
			requestMethod,
		)
	}

	result := AccessCheckResponse{
		Allowed: allowed,
		SiteID:  siteID,
		Path:    requestPath,
		Method:  requestMethod,
	}

	if !allowed {
		writeJSON(w, http.StatusForbidden, result)
		return
	}

	writeJSON(w, http.StatusOK, result)
}

func main() {
	initUsers()
	initRoles()
	initSitePermissions()
	initEndpointPermissions()
	if err := initCredentialDatabase(); err != nil {
		log.Fatalf("initialize credential database: %v", err)
	}
	log.Println("Credential database initialized successfully")

	loadedOAuthUsers, err := loadOAuthUsers()
	if err != nil {
		log.Fatalf("load OAuth users: %v", err)
	}
	log.Printf("Restored %d OAuth user(s) from SQLite", loadedOAuthUsers)

	migratedCredentials, err := migrateLegacyCredentialAAD()
	if err != nil {
		log.Fatalf("migrate legacy credential AAD: %v", err)
	}
	if migratedCredentials > 0 {
		log.Printf(
			"Successfully migrated %d legacy credential(s) to credential-bound AES-GCM AAD",
			migratedCredentials,
		)
	}
	http.HandleFunc("/health", healthHandler)
	http.HandleFunc("/login", loginUIHandler)
	http.HandleFunc("/logout", logoutUIHandler)
	http.HandleFunc("/api/v1/auth/login", loginHandler)
	http.HandleFunc("/api/v1/auth/logout", logoutAPIHandler)
	http.HandleFunc("/api/v1/auth/verify", verifyHandler)
	http.HandleFunc("/api/v1/auth/check-access", checkAccessHandler)
	http.HandleFunc(
		"/api/v1/auth/google",
		googleLoginHandler,
	)
	http.HandleFunc(
		"/api/v1/auth/google/callback",
		googleCallbackHandler,
	)
	http.HandleFunc(
		"/api/v1/auth/github",
		githubLoginHandler,
	)
	http.HandleFunc(
		"/api/v1/auth/github/callback",
		githubCallbackHandler,
	)
	http.HandleFunc(
		"/api/v1/admin/credentials",
		adminCredentialHandler,
	)
	http.HandleFunc(
		"/api/v1/internal/credentials/inject",
		internalCredentialHandler,
	)
	log.Println("Auth API running on http://localhost:8081")
	log.Fatal(http.ListenAndServe(":8081", nil))
}
