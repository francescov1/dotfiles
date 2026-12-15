package main

import (
	"regexp"
	"strconv"
	"strings"
	"time"
)

const (
	shortQuotaInlineMaxSec   = 12
	quotaMaxAcceptedResetSec = 14 * 24 * 3600 // 14 days sanity cap
)

var (
	resetsInRe = regexp.MustCompile(`(?i)\bresets?\s+in\s+((?:\d+\s*[dhms]\s*)+)`)
	durPartRe  = regexp.MustCompile(`(?i)(\d+)\s*([dhms])`)
)

// ParseResetDuration parses phrases like "Resets in 2h51m6s", "Resets in 42m7s",
// "Resets in 122h22m52s", or "Resets in 1d 2h 3m" from an upstream error string.
func ParseResetDuration(errStr string) (time.Duration, bool) {
	m := resetsInRe.FindStringSubmatch(errStr)
	if len(m) < 2 {
		return 0, false
	}
	parts := durPartRe.FindAllStringSubmatch(m[1], -1)
	if len(parts) == 0 {
		return 0, false
	}
	var totalSec int64
	for _, p := range parts {
		n, err := strconv.ParseInt(p[1], 10, 64)
		if err != nil || n < 0 {
			return 0, false
		}
		switch strings.ToLower(p[2]) {
		case "d":
			totalSec += n * 86400
		case "h":
			totalSec += n * 3600
		case "m":
			totalSec += n * 60
		case "s":
			totalSec += n
		}
		if totalSec > quotaMaxAcceptedResetSec {
			return 0, false
		}
	}
	if totalSec <= 0 {
		return 0, false
	}
	return time.Duration(totalSec) * time.Second, true
}

func inferQuotaGroup(errLower, modelName string) string {
	if strings.Contains(errLower, "third-party quota") || strings.Contains(errLower, "third party quota") {
		return "3p"
	}
	m := strings.ToLower(strings.TrimSpace(modelName))
	if strings.Contains(m, "claude") || strings.Contains(m, "gpt") || strings.Contains(m, "openai") || strings.Contains(m, "anthropic") {
		return "3p"
	}
	if strings.Contains(m, "gemini") || strings.Contains(errLower, "individual quota") {
		return "gemini"
	}
	return ""
}

// ClassifyAgyQuotaError detects quota / rate-limit errors. Short resets
// (<=12s) retry inline in the Stop hook; longer resets allow stop so
// subhop auto can fail over accounts cleanly.
func ClassifyAgyQuotaError(terminationReason, errStr, modelName string) (isQuota bool, kind string, group string, resetDur time.Duration, hasReset bool) {
	if !strings.EqualFold(strings.TrimSpace(terminationReason), "ERROR") {
		return false, "", "", 0, false
	}
	lower := strings.ToLower(strings.TrimSpace(errStr))
	if lower == "" {
		return false, "", "", 0, false
	}

	// Non-recoverable errors that never self-resolve on a quota reset timer.
	for _, fatal := range []string{
		"prepaid balance is insufficient",
		"prepaid wallet is empty",
		"unauthenticated",
		"http 401",
		"code 401",
		"not logged in",
		"invalid_grant",
		"permission_denied",
		"permissiondenied",
		"http 403",
		"code 403",
		"invalid_argument",
		"invalidargument",
		"http 400",
		"code 400",
		"context length",
		"maximum context",
		"context canceled",
		"user canceled",
		"user_canceled",
		"cancelled",
	} {
		if strings.Contains(lower, fatal) {
			return false, "", "", 0, false
		}
	}

	switch {
	case strings.Contains(lower, "third-party quota") || strings.Contains(lower, "third party quota"):
		kind = "quota_429_third_party"
	case strings.Contains(lower, "individual quota reached"):
		kind = "quota_429_individual"
	case strings.Contains(lower, "model_capacity_exhausted"):
		kind = "capacity_exhausted"
	case strings.Contains(lower, "resource_exhausted") ||
		strings.Contains(lower, "resourceexhausted") ||
		strings.Contains(lower, "http 429") ||
		strings.Contains(lower, "code 429") ||
		strings.Contains(lower, "exhausted your quota") ||
		strings.Contains(lower, "quota reached") ||
		strings.Contains(lower, "rate limit") ||
		strings.Contains(lower, "too many requests") ||
		strings.Contains(lower, "hard_throttle"):
		kind = "quota_429"
	default:
		return false, "", "", 0, false
	}

	group = inferQuotaGroup(lower, modelName)
	resetDur, hasReset = ParseResetDuration(errStr)
	return true, kind, group, resetDur, hasReset
}
