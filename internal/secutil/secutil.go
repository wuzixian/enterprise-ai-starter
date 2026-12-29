package secutil

import (
	"crypto/subtle"
	"errors"
	"fmt"
	"io"
	"math"
	"net/url"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"
)

const redactedPlaceholder = "[REDACTED]"

// ErrBodyTooLarge indicates a bounded read exceeded the configured byte limit.
var ErrBodyTooLarge = errors.New("body exceeds maximum allowed size")

// sensitiveKeySubstrings matches query parameter names that may carry secrets or auth material.
var sensitiveKeySubstrings = []string{
	"secret",
	"token",
	"key",
	"sig",
	"pass",
	"auth",
	"echostr",
	"encrypt",
}

// ConstantTimeEqual compares two strings in constant time when their lengths match.
func ConstantTimeEqual(a, b string) bool {
	if len(a) != len(b) {
		return false
	}
	return subtle.ConstantTimeCompare([]byte(a), []byte(b)) == 1
}

// ValidateTimestamp checks that tsStr is a valid Unix timestamp in seconds within maxSkew of now.
func ValidateTimestamp(tsStr string, now time.Time, maxSkew time.Duration) error {
	trimmed := strings.TrimSpace(tsStr)
	if trimmed == "" {
		return errors.New("missing timestamp")
	}
	sec, err := strconv.ParseInt(trimmed, 10, 64)
	if err != nil {
		return errors.New("invalid timestamp format")
	}
	if maxSkew <= 0 {
		return nil
	}
	skewSec := int64(maxSkew / time.Second)
	nowSec := now.Unix()
	minSec := int64(math.MinInt64)
	if nowSec >= math.MinInt64+skewSec {
		minSec = nowSec - skewSec
	}
	maxSec := int64(math.MaxInt64)
	if nowSec <= math.MaxInt64-skewSec {
		maxSec = nowSec + skewSec
	}
	if sec < minSec || sec > maxSec {
		return fmt.Errorf("timestamp outside allowed replay window (%s)", maxSkew)
	}
	return nil
}

// PKCS7Pad appends PKCS#7 padding to data for the given blockSize (1..255).
func PKCS7Pad(data []byte, blockSize int) ([]byte, error) {
	if blockSize <= 0 || blockSize > 255 {
		return nil, errors.New("invalid pkcs7 block size")
	}
	padLen := blockSize - (len(data) % blockSize)
	out := make([]byte, len(data)+padLen)
	copy(out, data)
	for i := len(data); i < len(out); i++ {
		out[i] = byte(padLen)
	}
	return out, nil
}

// PKCS7Unpad validates and strips PKCS#7 padding in constant time to avoid padding oracle leaks.
func PKCS7Unpad(data []byte, blockSize int) ([]byte, error) {
	if blockSize <= 0 || blockSize > 255 {
		return nil, errors.New("invalid pkcs7 block size")
	}
	if len(data) == 0 || len(data)%blockSize != 0 {
		return nil, errors.New("invalid padded payload length")
	}
	padLen := int(data[len(data)-1])
	validLen := subtle.ConstantTimeLessOrEq(1, padLen) & subtle.ConstantTimeLessOrEq(padLen, blockSize)

	// Scan the full trailing block regardless of padLen to keep timing uniform.
	badBytes := 0
	start := len(data) - blockSize
	for i := 0; i < blockSize; i++ {
		inPad := subtle.ConstantTimeLessOrEq(blockSize-padLen, i)
		eq := subtle.ConstantTimeByteEq(data[start+i], byte(padLen))
		badBytes |= inPad & (1 - eq)
	}
	if validLen != 1 || badBytes != 0 {
		return nil, errors.New("invalid pkcs7 padding")
	}
	return data[:len(data)-padLen], nil
}

// ReadLimited reads up to maxBytes from r and returns ErrBodyTooLarge if more data exists.
func ReadLimited(r io.Reader, maxBytes int64) ([]byte, error) {
	if r == nil {
		return nil, nil
	}
	if maxBytes <= 0 {
		return nil, errors.New("maxBytes must be positive")
	}
	data, err := io.ReadAll(io.LimitReader(r, maxBytes+1))
	if err != nil {
		return nil, err
	}
	if int64(len(data)) > maxBytes {
		return nil, ErrBodyTooLarge
	}
	return data, nil
}

// TruncateSnippet trims whitespace and truncates s to at most maxBytes on a valid UTF-8 boundary.
func TruncateSnippet(s string, maxBytes int) string {
	s = strings.TrimSpace(s)
	if maxBytes <= 0 || len(s) <= maxBytes {
		return s
	}
	end := maxBytes
	for end > 0 && !utf8.RuneStart(s[end]) {
		end--
	}
	return s[:end] + "..."
}

// RedactQuery masks values of sensitive query parameters for safe logging.
func RedactQuery(rawQuery string) string {
	if rawQuery == "" {
		return ""
	}
	vals, err := url.ParseQuery(rawQuery)
	if err != nil {
		return "[REDACTED_INVALID_QUERY]"
	}
	for k := range vals {
		if isSensitiveKey(k) {
			vals[k] = []string{redactedPlaceholder}
		}
	}
	return vals.Encode()
}

// SanitizeURL strips userinfo credentials and redacts sensitive query parameters from a URL string.
func SanitizeURL(rawURL string) string {
	trimmed := strings.TrimSpace(rawURL)
	if trimmed == "" {
		return ""
	}
	u, err := url.Parse(trimmed)
	if err != nil {
		return "[REDACTED_INVALID_URL]"
	}
	if u.User != nil {
		u.User = url.User(redactedPlaceholder)
	}
	if u.RawQuery != "" {
		u.RawQuery = RedactQuery(u.RawQuery)
	}
	if u.Fragment != "" {
		u.Fragment = redactedPlaceholder
	}
	return u.String()
}

// SanitizeError scrubs credentials embedded inside *url.Error chains before logging or returning.
func SanitizeError(err error) error {
	if err == nil {
		return nil
	}
	var urlErr *url.Error
	if errors.As(err, &urlErr) && urlErr != nil {
		return &url.Error{
			Op:  urlErr.Op,
			URL: SanitizeURL(urlErr.URL),
			Err: SanitizeError(urlErr.Err),
		}
	}
	return err
}

// FormatPanic safely renders a recovered panic value without triggering a secondary panic.
func FormatPanic(v any) (out string) {
	defer func() {
		if recover() != nil {
			out = fmt.Sprintf("<unprintable panic of type %T>", v)
		}
	}()
	return fmt.Sprintf("%v", v)
}

// ComputeTokenCacheTTL derives a safe cache duration from an upstream token expiry in seconds,
// leaving a safety margin before expiration and avoiding caching non-positive expiries.
func ComputeTokenCacheTTL(expireSeconds int) time.Duration {
	if expireSeconds <= 0 {
		return 0
	}
	d := time.Duration(expireSeconds) * time.Second
	if d > 2*time.Minute {
		return d - 2*time.Minute
	}
	return d / 2
}

func isSensitiveKey(k string) bool {
	lower := strings.ToLower(strings.TrimSpace(k))
	for _, sub := range sensitiveKeySubstrings {
		if strings.Contains(lower, sub) {
			return true
		}
	}
	return false
}
