package main

import (
	"os"
	"strings"
)

// cookieSecureEnabled returns true only when COOKIE_SECURE is explicitly set
// to true. Keep false for local HTTP development; production must use HTTPS
// and set COOKIE_SECURE=true.
func cookieSecureEnabled() bool {
	return strings.EqualFold(strings.TrimSpace(os.Getenv("COOKIE_SECURE")), "true")
}
