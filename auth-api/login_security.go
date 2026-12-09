package main

import (
	"net"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"time"
)

const (
	loginFailureWindow      = 15 * time.Minute
	maxLoginFailuresPerUser = 5
	maxLoginFailuresPerIP   = 20
	maxLoginBuckets         = 50000
)

type loginFailureBucket struct {
	Failures  int
	ExpiresAt time.Time
}

var loginFailureLimiter = struct {
	sync.Mutex
	buckets map[string]loginFailureBucket
}{buckets: make(map[string]loginFailureBucket)}

// Only RemoteAddr is trusted. X-Forwarded-For is intentionally ignored because
// the Auth API is directly reachable on localhost and must not trust spoofable headers.
func loginClientIP(r *http.Request) string {
	if r == nil {
		return "unknown"
	}

	remote := strings.TrimSpace(r.RemoteAddr)
	if host, _, err := net.SplitHostPort(remote); err == nil {
		remote = host
	}
	if ip := net.ParseIP(strings.Trim(remote, "[]")); ip != nil {
		return ip.String()
	}
	if remote == "" {
		return "unknown"
	}
	return remote
}

func loginRateKeys(ip, username string) (string, string) {
	ip = strings.TrimSpace(ip)
	if ip == "" {
		ip = "unknown"
	}
	identity := strings.ToLower(strings.TrimSpace(username))
	return "ip:" + ip, "identity:" + ip + "\x00" + identity
}

func cleanupLoginBucketsLocked(now time.Time) {
	for key, bucket := range loginFailureLimiter.buckets {
		if !now.Before(bucket.ExpiresAt) {
			delete(loginFailureLimiter.buckets, key)
		}
	}
}

func retryForBucket(bucket loginFailureBucket, maxFailures int, now time.Time) time.Duration {
	if bucket.Failures < maxFailures || !now.Before(bucket.ExpiresAt) {
		return 0
	}
	return bucket.ExpiresAt.Sub(now)
}

func loginRateLimitRetry(ip, username string) time.Duration {
	return loginRateLimitRetryAt(ip, username, time.Now())
}

func loginRateLimitRetryAt(ip, username string, now time.Time) time.Duration {
	ipKey, identityKey := loginRateKeys(ip, username)

	loginFailureLimiter.Lock()
	defer loginFailureLimiter.Unlock()

	cleanupLoginBucketsLocked(now)

	ipRetry := retryForBucket(loginFailureLimiter.buckets[ipKey], maxLoginFailuresPerIP, now)
	identityRetry := retryForBucket(loginFailureLimiter.buckets[identityKey], maxLoginFailuresPerUser, now)
	if identityRetry > ipRetry {
		return identityRetry
	}
	if ipRetry > 0 {
		return ipRetry
	}

	// Fail closed when the in-memory limiter reaches its safety cap.
	if len(loginFailureLimiter.buckets) >= maxLoginBuckets {
		if _, exists := loginFailureLimiter.buckets[ipKey]; !exists {
			return loginFailureWindow
		}
		if username != "" {
			if _, exists := loginFailureLimiter.buckets[identityKey]; !exists {
				return loginFailureWindow
			}
		}
	}
	return 0
}

func recordLoginFailure(ip, username string) {
	recordLoginFailureAt(ip, username, time.Now())
}

func recordLoginFailureAt(ip, username string, now time.Time) {
	ipKey, identityKey := loginRateKeys(ip, username)

	loginFailureLimiter.Lock()
	defer loginFailureLimiter.Unlock()

	cleanupLoginBucketsLocked(now)
	for _, key := range []string{ipKey, identityKey} {
		if len(loginFailureLimiter.buckets) >= maxLoginBuckets {
			if _, exists := loginFailureLimiter.buckets[key]; !exists {
				continue
			}
		}

		bucket, exists := loginFailureLimiter.buckets[key]
		if !exists || !now.Before(bucket.ExpiresAt) {
			bucket = loginFailureBucket{ExpiresAt: now.Add(loginFailureWindow)}
		}
		bucket.Failures++
		loginFailureLimiter.buckets[key] = bucket
	}
}

func clearLoginFailures(ip, username string) {
	ipKey, identityKey := loginRateKeys(ip, username)

	loginFailureLimiter.Lock()
	defer loginFailureLimiter.Unlock()
	delete(loginFailureLimiter.buckets, ipKey)
	delete(loginFailureLimiter.buckets, identityKey)
}

func setLoginRetryAfter(w http.ResponseWriter, retry time.Duration) {
	seconds := int((retry + time.Second - 1) / time.Second)
	if seconds < 1 {
		seconds = 1
	}
	w.Header().Set("Retry-After", strconv.Itoa(seconds))
}
