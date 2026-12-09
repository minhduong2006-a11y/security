package main

import "testing"

func TestEndpointAccess(t *testing.T) {
	initUsers()
	initRoles()
	initSitePermissions()
	initEndpointPermissions()

	tests := []struct {
		name     string
		userID   string
		siteID   string
		path     string
		method   string
		expected bool
	}{
		{
			name:     "minh can GET google test",
			userID:   "user_001",
			siteID:   "site_google",
			path:     "/google/test",
			method:   "GET",
			expected: true,
		},
		{
			name:     "minh can GET google profile",
			userID:   "user_001",
			siteID:   "site_google",
			path:     "/google/profile",
			method:   "GET",
			expected: true,
		},
		{
			name:     "minh cannot POST google test",
			userID:   "user_001",
			siteID:   "site_google",
			path:     "/google/test",
			method:   "POST",
			expected: false,
		},
		{
			name:     "minh cannot access google admin",
			userID:   "user_001",
			siteID:   "site_google",
			path:     "/google/admin",
			method:   "GET",
			expected: false,
		},
		{
			name:     "minh cannot access youtube",
			userID:   "user_001",
			siteID:   "site_youtube",
			path:     "/youtube/test",
			method:   "GET",
			expected: false,
		},
		{
			name:     "admin can GET youtube",
			userID:   "user_002",
			siteID:   "site_youtube",
			path:     "/youtube/test",
			method:   "GET",
			expected: true,
		},
		{
			name:     "admin can POST youtube",
			userID:   "user_002",
			siteID:   "site_youtube",
			path:     "/youtube/test",
			method:   "POST",
			expected: true,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			result := checkEndpointAccess(
				tt.userID,
				tt.siteID,
				tt.path,
				tt.method,
			)

			if result != tt.expected {
				t.Errorf(
					"expected %v, got %v",
					tt.expected,
					result,
				)
			}
		})
	}
}
