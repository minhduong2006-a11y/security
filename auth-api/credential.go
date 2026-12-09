package main

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"crypto/subtle"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"log"
	"net/http"
	"os"
	"strings"
	"time"
)

type CredentialInput struct {
	SiteID     string `json:"site_id"`
	Type       string `json:"credential_type"`
	HeaderName string `json:"header_name,omitempty"`
	Username   string `json:"username,omitempty"`
	Password   string `json:"password,omitempty"`
	Value      string `json:"value,omitempty"`
}

type credentialSecret struct {
	Type       string `json:"type"`
	HeaderName string `json:"header_name,omitempty"`
	Username   string `json:"username,omitempty"`
	Password   string `json:"password,omitempty"`
	Value      string `json:"value,omitempty"`
}

// Một credential mà Traefik Plugin nhận được.
type CredentialInjectItem struct {
	CredentialID   string `json:"credential_id"`
	CredentialType string `json:"credential_type"`
	HeaderName     string `json:"header_name"`
	Value          string `json:"value"`
}

// API trả về danh sách credential của một site.
type CredentialInjectResponse struct {
	SiteID      string                 `json:"site_id"`
	Credentials []CredentialInjectItem `json:"credentials"`
}

type CredentialMetadata struct {
	CredentialID   string `json:"credential_id"`
	SiteID         string `json:"site_id"`
	CredentialType string `json:"credential_type"`
	HeaderName     string `json:"header_name"`
	CreatedAt      string `json:"created_at"`
	UpdatedAt      string `json:"updated_at"`
}

type CredentialListResponse struct {
	SiteID      string               `json:"site_id"`
	Credentials []CredentialMetadata `json:"credentials"`
}

// Sinh ID riêng cho từng credential.
func generateCredentialID() (string, error) {
	randomBytes := make([]byte, 16)

	if _, err := rand.Read(randomBytes); err != nil {
		return "", err
	}

	return "cred_" + hex.EncodeToString(randomBytes), nil
}

func credentialEncryptionKey() ([]byte, error) {
	encoded := os.Getenv("CREDENTIAL_ENCRYPTION_KEY")

	key, err := base64.StdEncoding.DecodeString(encoded)
	if err != nil || len(key) != 32 {
		return nil, fmt.Errorf(
			"CREDENTIAL_ENCRYPTION_KEY must be base64 encoded 32 bytes",
		)
	}

	return key, nil
}

// Ràng buộc ciphertext với cả credential ID và site ID.
func credentialAAD(credentialID, siteID string) []byte {
	return []byte(credentialID + "\x00" + siteID)
}

func encryptCredential(
	credentialID string,
	siteID string,
	secret credentialSecret,
) (string, error) {

	key, err := credentialEncryptionKey()
	if err != nil {
		return "", err
	}

	plaintext, err := json.Marshal(secret)
	if err != nil {
		return "", err
	}

	block, err := aes.NewCipher(key)
	if err != nil {
		return "", err
	}

	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return "", err
	}

	nonce := make([]byte, gcm.NonceSize())

	if _, err := rand.Read(nonce); err != nil {
		return "", err
	}

	ciphertext := gcm.Seal(
		nil,
		nonce,
		plaintext,
		credentialAAD(credentialID, siteID),
	)

	combined := append(nonce, ciphertext...)

	return base64.StdEncoding.EncodeToString(combined), nil
}

// decryptCredentialWithAAD giải mã ciphertext bằng đúng AAD được truyền vào.
// Hàm này được dùng cho định dạng hiện tại và định dạng legacy.
func decryptCredentialWithAAD(
	encoded string,
	aad []byte,
) (credentialSecret, error) {
	var secret credentialSecret

	key, err := credentialEncryptionKey()
	if err != nil {
		return secret, err
	}

	combined, err := base64.StdEncoding.DecodeString(encoded)
	if err != nil {
		return secret, fmt.Errorf("decode encrypted credential: %w", err)
	}

	block, err := aes.NewCipher(key)
	if err != nil {
		return secret, fmt.Errorf("create AES cipher: %w", err)
	}

	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return secret, fmt.Errorf("create AES-GCM: %w", err)
	}

	if len(combined) < gcm.NonceSize()+gcm.Overhead() {
		return secret, fmt.Errorf("invalid encrypted credential: payload is too short")
	}

	nonce := combined[:gcm.NonceSize()]
	ciphertext := combined[gcm.NonceSize():]

	plaintext, err := gcm.Open(nil, nonce, ciphertext, aad)
	if err != nil {
		return secret, fmt.Errorf("AES-GCM authentication failed: %w", err)
	}

	if err := json.Unmarshal(plaintext, &secret); err != nil {
		return secret, fmt.Errorf("decode credential plaintext: %w", err)
	}

	return secret, nil
}

// Định dạng hiện tại ràng buộc ciphertext với cả credential ID và site ID.
func decryptCredential(
	credentialID string,
	siteID string,
	encoded string,
) (credentialSecret, error) {
	return decryptCredentialWithAAD(
		encoded,
		credentialAAD(credentialID, siteID),
	)
}

// Định dạng legacy trong phiên bản trước chỉ dùng siteID làm AAD.
// Hàm này chỉ được dùng trong migration, không dùng để tạo credential mới.
func decryptLegacySiteAADCredential(
	siteID string,
	encoded string,
) (credentialSecret, error) {
	return decryptCredentialWithAAD(encoded, []byte(siteID))
}

// migrateLegacyCredentialAAD chuyển các credential được mã hóa bởi phiên bản
// cũ (AAD = siteID) sang định dạng hiện tại (AAD = credentialID + NUL + siteID).
// Hàm idempotent: credential đã ở định dạng hiện tại sẽ được bỏ qua.
func migrateLegacyCredentialAAD() (int, error) {
	if credentialDB == nil {
		return 0, fmt.Errorf("credential database is not initialized")
	}

	type storedCredential struct {
		credentialID  string
		siteID        string
		encryptedData string
	}
	type credentialUpdate struct {
		storedCredential
		newEncryptedData string
	}

	rows, err := credentialDB.Query(`
		SELECT credential_id, site_id, encrypted_value
		FROM credentials
		ORDER BY created_at, credential_id
	`)
	if err != nil {
		return 0, fmt.Errorf("read credentials for AAD migration: %w", err)
	}

	stored := make([]storedCredential, 0)
	for rows.Next() {
		var item storedCredential
		if err := rows.Scan(&item.credentialID, &item.siteID, &item.encryptedData); err != nil {
			rows.Close()
			return 0, fmt.Errorf("scan credential for AAD migration: %w", err)
		}
		stored = append(stored, item)
	}
	if err := rows.Err(); err != nil {
		rows.Close()
		return 0, fmt.Errorf("iterate credentials for AAD migration: %w", err)
	}
	if err := rows.Close(); err != nil {
		return 0, fmt.Errorf("close credential migration query: %w", err)
	}

	updates := make([]credentialUpdate, 0)
	for _, item := range stored {
		// Credential dùng AAD hiện tại không cần thay đổi.
		if _, currentErr := decryptCredential(
			item.credentialID,
			item.siteID,
			item.encryptedData,
		); currentErr == nil {
			continue
		} else {
			// Thử đúng định dạng legacy đã được dùng ở phiên bản trước.
			legacySecret, legacyErr := decryptLegacySiteAADCredential(
				item.siteID,
				item.encryptedData,
			)
			if legacyErr != nil {
				// Không ghi plaintext/ciphertext vào log và không sửa bản ghi này.
				log.Printf(
					"Credential AAD migration skipped: site_id=%q credential_id=%q legacy_error=%v",
					item.siteID,
					item.credentialID,
					legacyErr,
				)
				continue
			}

			newEncrypted, encryptErr := encryptCredential(
				item.credentialID,
				item.siteID,
				legacySecret,
			)
			if encryptErr != nil {
				return 0, fmt.Errorf(
					"re-encrypt legacy credential %q: %w",
					item.credentialID,
					encryptErr,
				)
			}

			updates = append(updates, credentialUpdate{
				storedCredential: item,
				newEncryptedData: newEncrypted,
			})
		}
	}

	if len(updates) == 0 {
		return 0, nil
	}

	tx, err := credentialDB.Begin()
	if err != nil {
		return 0, fmt.Errorf("begin credential AAD migration: %w", err)
	}
	defer tx.Rollback()

	updatedAt := time.Now().UTC().Format(time.RFC3339Nano)
	for _, item := range updates {
		result, err := tx.Exec(`
			UPDATE credentials
			SET encrypted_value = ?, updated_at = ?
			WHERE credential_id = ?
			  AND site_id = ?
			  AND encrypted_value = ?
		`,
			item.newEncryptedData,
			updatedAt,
			item.credentialID,
			item.siteID,
			item.encryptedData,
		)
		if err != nil {
			return 0, fmt.Errorf(
				"update legacy credential %q: %w",
				item.credentialID,
				err,
			)
		}

		rowsAffected, err := result.RowsAffected()
		if err != nil {
			return 0, fmt.Errorf(
				"check migrated credential %q: %w",
				item.credentialID,
				err,
			)
		}
		if rowsAffected != 1 {
			return 0, fmt.Errorf(
				"credential %q changed during AAD migration; no migration was committed",
				item.credentialID,
			)
		}
	}

	if err := tx.Commit(); err != nil {
		return 0, fmt.Errorf("commit credential AAD migration: %w", err)
	}

	for _, item := range updates {
		log.Printf(
			"Migrated legacy credential AAD: site_id=%q credential_id=%q",
			item.siteID,
			item.credentialID,
		)
	}

	return len(updates), nil
}

func siteExists(siteID string) bool {
	for _, permission := range sitePermissions {
		if permission.SiteID == siteID {
			return true
		}
	}

	return false
}

func isAdminRequest(r *http.Request) bool {
	tokenString := bearerToken(r)
	if tokenString == "" {
		return false
	}

	claims, err := validateJWT(tokenString)
	if err != nil {
		return false
	}

	user, exists := findUserByID(claims.Subject)
	if !exists || user.Status != "active" {
		return false
	}

	role, exists := roles[user.RoleID]
	if !exists {
		return false
	}

	return role.RoleName == "admin"
}

func validCredentialValue(value string) bool {
	return value != "" &&
		len(value) <= 4096 &&
		!strings.ContainsAny(value, "\r\n\x00")
}

func validCookieValue(value string) bool {
	if !validCredentialValue(value) {
		return false
	}

	parts := strings.Split(value, ";")

	for _, part := range parts {
		pair := strings.SplitN(strings.TrimSpace(part), "=", 2)

		if len(pair) != 2 || strings.TrimSpace(pair[0]) == "" {
			return false
		}
	}

	return true
}

func validCredentialHeader(name string) bool {
	name = strings.TrimSpace(name)

	if !strings.HasPrefix(strings.ToLower(name), "x-") {
		return false
	}

	if len(name) > 128 {
		return false
	}

	// Chỉ cho phép ký tự hợp lệ trong HTTP field-name.
	for i := 0; i < len(name); i++ {
		c := name[i]

		isLetterOrDigit :=
			(c >= 'a' && c <= 'z') ||
				(c >= 'A' && c <= 'Z') ||
				(c >= '0' && c <= '9')

		isAllowedSymbol := strings.ContainsRune(
			"!#$%&'*+-.^_`|~",
			rune(c),
		)

		if !isLetterOrDigit && !isAllowedSymbol {
			return false
		}
	}

	canonical := http.CanonicalHeaderKey(name)

	switch canonical {
	case "X-Internal-Service-Token",
		"X-Forwarded-For",
		"X-Forwarded-Host",
		"X-Forwarded-Proto",
		"X-Real-Ip":
		return false
	}

	if strings.HasPrefix(canonical, "X-Forwarded-") {
		return false
	}

	return true
}

func validateCredentialInput(input CredentialInput) error {
	if !siteExists(input.SiteID) {
		return fmt.Errorf("unknown site_id")
	}

	switch input.Type {
	case "basic_auth":
		if !validCredentialValue(input.Username) ||
			!validCredentialValue(input.Password) {
			return fmt.Errorf("invalid username or password")
		}

		if strings.Contains(input.Username, ":") {
			return fmt.Errorf("Basic Auth username cannot contain colon")
		}

	case "api_key":
		if !validCredentialHeader(input.HeaderName) {
			return fmt.Errorf("invalid or reserved API key header")
		}

		if !validCredentialValue(input.Value) {
			return fmt.Errorf("invalid API key value")
		}

	case "cookie":
		if !validCookieValue(input.Value) {
			return fmt.Errorf("invalid Cookie value")
		}

	default:
		return fmt.Errorf(
			"credential_type must be basic_auth, api_key or cookie",
		)
	}

	return nil
}

// Chuẩn hóa header dựa trên loại credential.
func credentialHeaderName(input CredentialInput) string {
	switch input.Type {
	case "basic_auth":
		return "Authorization"

	case "cookie":
		return "Cookie"

	case "api_key":
		return http.CanonicalHeaderKey(input.HeaderName)

	default:
		return ""
	}
}

// Lưu credential vào SQLite.
// Nếu trùng site + type + header thì thay thế credential cũ.
// Các loại credential khác nhau vẫn được giữ lại.
func saveCredential(
	input CredentialInput,
) (string, error) {

	if credentialDB == nil {
		return "", fmt.Errorf("credential database is not initialized")
	}

	credentialID, err := generateCredentialID()
	if err != nil {
		return "", err
	}

	headerName := credentialHeaderName(input)

	secret := credentialSecret{
		Type:       input.Type,
		HeaderName: headerName,
		Username:   input.Username,
		Password:   input.Password,
		Value:      input.Value,
	}

	encrypted, err := encryptCredential(
		credentialID,
		input.SiteID,
		secret,
	)
	if err != nil {
		return "", err
	}

	tx, err := credentialDB.Begin()
	if err != nil {
		return "", err
	}
	defer tx.Rollback()

	// Xóa bản ghi cùng loại và cùng header trước khi thay thế.
	_, err = tx.Exec(`
		DELETE FROM credentials
		WHERE site_id = ?
		  AND credential_type = ?
		  AND header_name = ?
	`,
		input.SiteID,
		input.Type,
		headerName,
	)
	if err != nil {
		return "", err
	}

	now := time.Now().UTC().Format(time.RFC3339Nano)

	_, err = tx.Exec(`
		INSERT INTO credentials (
			credential_id,
			site_id,
			credential_type,
			header_name,
			encrypted_value,
			created_at,
			updated_at
		)
		VALUES (?, ?, ?, ?, ?, ?, ?)
	`,
		credentialID,
		input.SiteID,
		input.Type,
		headerName,
		encrypted,
		now,
		now,
	)
	if err != nil {
		return "", err
	}

	if err := tx.Commit(); err != nil {
		return "", err
	}

	return credentialID, nil
}

// Xóa một credential cụ thể bằng ID.
func deleteCredential(
	credentialID string,
	siteID string,
) (bool, error) {

	if credentialDB == nil {
		return false, fmt.Errorf("credential database is not initialized")
	}

	var (
		result sqlResult
		err    error
	)

	if siteID == "" {
		result, err = credentialDB.Exec(
			"DELETE FROM credentials WHERE credential_id = ?",
			credentialID,
		)
	} else {
		result, err = credentialDB.Exec(
			"DELETE FROM credentials WHERE credential_id = ? AND site_id = ?",
			credentialID,
			siteID,
		)
	}

	if err != nil {
		return false, err
	}

	rowsAffected, err := result.RowsAffected()
	if err != nil {
		return false, err
	}

	return rowsAffected > 0, nil
}

// sql.Result được dùng để kiểm tra số bản ghi đã xóa.
type sqlResult interface {
	RowsAffected() (int64, error)
}

// POST: Admin tạo/thay thế credential.
// DELETE: Admin xóa riêng credential bằng credential_id.
func adminCredentialHandler(
	w http.ResponseWriter,
	r *http.Request,
) {

	if r.Method != http.MethodGet &&
		r.Method != http.MethodPost &&
		r.Method != http.MethodDelete {

		w.Header().Set("Allow", "GET, POST, DELETE")
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}

	if !isAdminRequest(r) {
		writeJSON(w, http.StatusForbidden, map[string]string{
			"error": "admin permission required",
		})
		return
	}

	if r.Method == http.MethodGet {

		siteID := strings.TrimSpace(
			r.URL.Query().Get("site_id"),
		)

		if siteID == "" {
			writeJSON(w, http.StatusBadRequest, map[string]string{
				"error": "missing site_id",
			})
			return
		}

		if !siteExists(siteID) {
			writeJSON(w, http.StatusBadRequest, map[string]string{
				"error": "unknown site_id",
			})
			return
		}

		if credentialDB == nil {
			writeJSON(w, http.StatusInternalServerError, map[string]string{
				"error": "credential database unavailable",
			})
			return
		}

		rows, err := credentialDB.Query(`
        	SELECT
            	credential_id,
            	site_id,
            	credential_type,
            	header_name,
            	created_at,
            	updated_at
        	FROM credentials
        	WHERE site_id = ?
        	ORDER BY created_at, credential_id
    	`, siteID)

		if err != nil {
			writeJSON(w, http.StatusInternalServerError, map[string]string{
				"error": "could not query credentials",
			})
			return
		}
		defer rows.Close()

		result := CredentialListResponse{
			SiteID:      siteID,
			Credentials: make([]CredentialMetadata, 0),
		}

		for rows.Next() {
			var item CredentialMetadata

			if err := rows.Scan(
				&item.CredentialID,
				&item.SiteID,
				&item.CredentialType,
				&item.HeaderName,
				&item.CreatedAt,
				&item.UpdatedAt,
			); err != nil {
				writeJSON(w, http.StatusInternalServerError, map[string]string{
					"error": "could not read credential metadata",
				})
				return
			}

			result.Credentials = append(
				result.Credentials,
				item,
			)
		}

		if err := rows.Err(); err != nil {
			writeJSON(w, http.StatusInternalServerError, map[string]string{
				"error": "credential query failed",
			})
			return
		}

		w.Header().Set("Cache-Control", "no-store")

		writeJSON(w, http.StatusOK, result)
		return
	}

	if r.Method == http.MethodDelete {
		credentialID := strings.TrimSpace(
			r.URL.Query().Get("credential_id"),
		)

		siteID := strings.TrimSpace(
			r.URL.Query().Get("site_id"),
		)

		if credentialID == "" {
			writeJSON(w, http.StatusBadRequest, map[string]string{
				"error": "missing credential_id",
			})
			return
		}

		deleted, err := deleteCredential(credentialID, siteID)
		if err != nil {
			writeJSON(w, http.StatusInternalServerError, map[string]string{
				"error": "could not delete credential",
			})
			return
		}

		if !deleted {
			writeJSON(w, http.StatusNotFound, map[string]string{
				"error": "credential not found",
			})
			return
		}

		writeJSON(w, http.StatusOK, map[string]interface{}{
			"deleted":       true,
			"credential_id": credentialID,
		})
		return
	}

	r.Body = http.MaxBytesReader(w, r.Body, 16*1024)
	defer r.Body.Close()

	var input CredentialInput

	decoder := json.NewDecoder(r.Body)
	decoder.DisallowUnknownFields()

	if err := decoder.Decode(&input); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{
			"error": "invalid credential JSON",
		})
		return
	}

	// Từ chối nếu request có thêm JSON hoặc dữ liệu thừa.
	if err := decoder.Decode(&struct{}{}); err != io.EOF {
		writeJSON(w, http.StatusBadRequest, map[string]string{
			"error": "unexpected trailing JSON data",
		})
		return
	}

	input.SiteID = strings.TrimSpace(input.SiteID)
	input.Type = strings.TrimSpace(input.Type)
	input.HeaderName = strings.TrimSpace(input.HeaderName)

	if err := validateCredentialInput(input); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{
			"error": err.Error(),
		})
		return
	}

	credentialID, err := saveCredential(input)
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{
			"error": "could not save credential",
		})
		return
	}

	// Không trả plaintext hoặc ciphertext về client.
	writeJSON(w, http.StatusCreated, map[string]interface{}{
		"saved":           true,
		"credential_id":   credentialID,
		"site_id":         input.SiteID,
		"credential_type": input.Type,
		"header_name":     credentialHeaderName(input),
	})
}

// Internal API dành riêng cho Traefik Plugin.
// Trả về tất cả credential thuộc site được yêu cầu.
func internalCredentialHandler(
	w http.ResponseWriter,
	r *http.Request,
) {

	if r.Method != http.MethodGet {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}

	expectedToken := os.Getenv("INTERNAL_SERVICE_TOKEN")
	providedToken := r.Header.Get("X-Internal-Service-Token")

	if expectedToken == "" ||
		subtle.ConstantTimeCompare(
			[]byte(expectedToken),
			[]byte(providedToken),
		) != 1 {

		http.Error(w, "forbidden", http.StatusForbidden)
		return
	}

	tokenString := bearerToken(r)
	if tokenString == "" {
		http.Error(w, "unauthorized", http.StatusUnauthorized)
		return
	}

	claims, err := validateJWT(tokenString)
	if err != nil {
		http.Error(w, "invalid or expired token", http.StatusUnauthorized)
		return
	}

	siteID := strings.TrimSpace(r.URL.Query().Get("site_id"))
	if siteID == "" {
		http.Error(w, "missing site_id", http.StatusBadRequest)
		return
	}

	if !checkSiteAccess(claims.Subject, siteID) {
		http.Error(w, "access denied", http.StatusForbidden)
		return
	}

	if credentialDB == nil {
		http.Error(w, "credential database unavailable", http.StatusInternalServerError)
		return
	}

	rows, err := credentialDB.Query(`
		SELECT
			credential_id,
			credential_type,
			header_name,
			encrypted_value
		FROM credentials
		WHERE site_id = ?
		ORDER BY created_at, credential_id
	`, siteID)

	if err != nil {
		http.Error(w, "could not read credentials", http.StatusInternalServerError)
		return
	}
	defer rows.Close()

	result := CredentialInjectResponse{
		SiteID:      siteID,
		Credentials: make([]CredentialInjectItem, 0),
	}
	decryptionFailed := false

	for rows.Next() {
		var (
			credentialID   string
			credentialType string
			headerName     string
			encrypted      string
		)

		if err := rows.Scan(
			&credentialID,
			&credentialType,
			&headerName,
			&encrypted,
		); err != nil {
			http.Error(w, "could not read credential record", http.StatusInternalServerError)
			return
		}

		secret, err := decryptCredential(
			credentialID,
			siteID,
			encrypted,
		)

		if err != nil {
			// Chỉ ghi lỗi kỹ thuật, không ghi plaintext hoặc ciphertext.
			log.Printf(
				"Credential decryption failed: site_id=%q credential_id=%q error=%v",
				siteID,
				credentialID,
				err,
			)

			// Tiếp tục kiểm tra các bản ghi còn lại để chẩn đoán đầy đủ.
			// Credential lỗi không được thêm vào response.
			decryptionFailed = true
			continue
		}

		log.Printf(
			"Credential decryption successful: site_id=%q credential_id=%q",
			siteID,
			credentialID,
		)

		item := CredentialInjectItem{
			CredentialID:   credentialID,
			CredentialType: credentialType,
			HeaderName:     headerName,
		}

		switch secret.Type {
		case "basic_auth":
			item.HeaderName = "Authorization"

			plain := secret.Username + ":" + secret.Password
			item.Value = "Basic " +
				base64.StdEncoding.EncodeToString([]byte(plain))

		case "api_key":
			item.HeaderName = secret.HeaderName
			item.Value = secret.Value

		case "cookie":
			item.HeaderName = "Cookie"
			item.Value = secret.Value

		default:
			http.Error(w, "unsupported credential type", http.StatusInternalServerError)
			return
		}

		result.Credentials = append(
			result.Credentials,
			item,
		)
	}

	if err := rows.Err(); err != nil {
		http.Error(w, "credential query failed", http.StatusInternalServerError)
		return
	}

	// Fail closed: nếu bất kỳ credential nào lỗi, không trả các credential
	// đã giải mã thành công trước đó về cho caller.
	if decryptionFailed {
		http.Error(
			w,
			"credential unavailable",
			http.StatusInternalServerError,
		)
		return
	}

	if len(result.Credentials) == 0 {
		http.Error(w, "credential not configured", http.StatusNotFound)
		return
	}

	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Pragma", "no-cache")

	writeJSON(w, http.StatusOK, result)
}
