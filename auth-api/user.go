package main

import (
	"sync"

	"golang.org/x/crypto/bcrypt"
)

type User struct {
	UserID       string
	Username     string
	PasswordHash string
	RoleID       string
	Status       string
}

type Role struct {
	RoleID      string
	RoleName    string
	Permissions []string
}

type SitePermission struct {
	PermissionID string
	RoleID       string
	SiteID       string
	CanAccess    bool
}

type EndpointPermission struct {
	PermissionID string
	RoleID       string
	SiteID       string
	PathPattern  string
	HTTPMethod   string
	CanAccess    bool
}

var users map[string]User
var roles map[string]Role
var sitePermissions []SitePermission
var endpointPermissions []EndpointPermission
var usersMutex sync.RWMutex

func initUsers() {
	passwordHash, err := bcrypt.GenerateFromPassword(
		[]byte("123456"),
		bcrypt.DefaultCost,
	)
	if err != nil {
		panic(err)
	}
	users = map[string]User{
		"minh": {
			UserID:       "user_001",
			Username:     "minh",
			PasswordHash: string(passwordHash),
			RoleID:       "role_user",
			Status:       "active",
		},
		"admin": {
			UserID:       "user_002",
			Username:     "admin",
			PasswordHash: string(passwordHash),
			RoleID:       "role_admin",
			Status:       "active",
		},
	}
}

func initRoles() {
	roles = map[string]Role{
		"role_user": {
			RoleID:   "role_user",
			RoleName: "user",
			Permissions: []string{
				"site:read",
				"traffic:read",
			},
		},
		"role_admin": {
			RoleID:   "role_admin",
			RoleName: "admin",
			Permissions: []string{
				"site:read",
				"site:write",
				"script:read",
				"script:write",
				"traffic:read",
				"user:read",
				"user:write",
			},
		},
	}
}

func initSitePermissions() {
	sitePermissions = []SitePermission{
		{
			PermissionID: "perm_001",
			RoleID:       "role_user",
			SiteID:       "site_google",
			CanAccess:    true,
		},
		{
			PermissionID: "perm_002",
			RoleID:       "role_user",
			SiteID:       "site_youtube",
			CanAccess:    false,
		},
		{
			PermissionID: "perm_003",
			RoleID:       "role_admin",
			SiteID:       "site_google",
			CanAccess:    true,
		},
		{
			PermissionID: "perm_004",
			RoleID:       "role_admin",
			SiteID:       "site_youtube",
			CanAccess:    true,
		},
	}
}

func initEndpointPermissions() {
	endpointPermissions = []EndpointPermission{
		// User: chỉ được GET một số endpoint của Google.
		{
			PermissionID: "endpoint_001",
			RoleID:       "role_user",
			SiteID:       "site_google",
			PathPattern:  "/google/test",
			HTTPMethod:   "GET",
			CanAccess:    true,
		},
		{
			PermissionID: "endpoint_002",
			RoleID:       "role_user",
			SiteID:       "site_google",
			PathPattern:  "/google/profile",
			HTTPMethod:   "GET",
			CanAccess:    true,
		},

		// Admin: được truy cập mọi endpoint của Google.
		{
			PermissionID: "endpoint_003",
			RoleID:       "role_admin",
			SiteID:       "site_google",
			PathPattern:  "/*",
			HTTPMethod:   "*",
			CanAccess:    true,
		},

		// Admin: được truy cập mọi endpoint của YouTube.
		{
			PermissionID: "endpoint_004",
			RoleID:       "role_admin",
			SiteID:       "site_youtube",
			PathPattern:  "/*",
			HTTPMethod:   "*",
			CanAccess:    true,
		},
	}
}

func authenticateUser(username, password string) (*User, bool) {
	usersMutex.RLock()
	user, exists := users[username]
	usersMutex.RUnlock()

	if !exists || user.Status != "active" {
		return nil, false
	}

	err := bcrypt.CompareHashAndPassword(
		[]byte(user.PasswordHash),
		[]byte(password),
	)

	if err != nil {
		return nil, false
	}

	return &user, true
}
