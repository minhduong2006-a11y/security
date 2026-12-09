package main

import "strings"

// Tìm user theo ID.
func findUserByID(userID string) (*User, bool) {
	usersMutex.RLock()
	defer usersMutex.RUnlock()

	for _, user := range users {
		if user.UserID == userID {
			u := user
			return &u, true
		}
	}

	return nil, false
}

// Kiểm tra quyền truy cập website.
func checkSiteAccess(userID, siteID string) bool {
	user, exists := findUserByID(userID)

	if !exists || user.Status != "active" {
		return false
	}

	role, exists := roles[user.RoleID]
	if !exists {
		return false
	}

	for _, permission := range sitePermissions {
		if permission.RoleID == role.RoleID &&
			permission.SiteID == siteID {
			return permission.CanAccess
		}
	}

	return false
}

// Kiểm tra đường dẫn có khớp với PathPattern hay không.
func endpointPathMatches(pattern, requestPath string) bool {
	if pattern == "*" {
		return true
	}

	// Ví dụ /google/* khớp /google/test và /google/profile.
	// Ví dụ /* khớp mọi đường dẫn bắt đầu bằng /.
	if strings.HasSuffix(pattern, "/*") {
		prefix := strings.TrimSuffix(pattern, "*")
		return strings.HasPrefix(requestPath, prefix)
	}

	// Trường hợp đường dẫn chính xác.
	return pattern == requestPath
}

// Kiểm tra quyền theo website + endpoint + HTTP method.
func checkEndpointAccess(
	userID string,
	siteID string,
	requestPath string,
	method string,
) bool {

	// Trước tiên phải có quyền truy cập website.
	if !checkSiteAccess(userID, siteID) {
		return false
	}

	user, exists := findUserByID(userID)
	if !exists {
		return false
	}

	role, exists := roles[user.RoleID]
	if !exists {
		return false
	}

	method = strings.ToUpper(method)

	hasEndpointPolicy := false
	matchedAllow := false

	for _, permission := range endpointPermissions {
		if permission.RoleID != role.RoleID ||
			permission.SiteID != siteID {
			continue
		}

		hasEndpointPolicy = true

		methodMatches :=
			permission.HTTPMethod == "*" ||
				strings.EqualFold(permission.HTTPMethod, method)

		pathMatches := endpointPathMatches(
			permission.PathPattern,
			requestPath,
		)

		if !methodMatches || !pathMatches {
			continue
		}

		// Nếu có rule từ chối khớp request,
		// quyền từ chối được ưu tiên.
		if !permission.CanAccess {
			return false
		}

		matchedAllow = true
	}

	// Nếu role/site chưa có rule endpoint,
	// kế thừa quyền site-level để tương thích dữ liệu cũ.
	if !hasEndpointPolicy {
		return true
	}

	// Có rule endpoint nhưng không khớp rule cho phép:
	// mặc định từ chối.
	return matchedAllow
}
