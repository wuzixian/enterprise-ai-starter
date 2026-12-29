package secutil

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"math"
	"net/url"
	"strconv"
	"strings"
	"testing"
	"time"
	"unicode/utf8"
)

func TestConstantTimeEqual(t *testing.T) {
	if !ConstantTimeEqual("abc", "abc") {
		t.Fatal("expected equal strings to match")
	}
	if ConstantTimeEqual("abc", "abd") {
		t.Fatal("expected differing strings not to match")
	}
	if ConstantTimeEqual("abc", "ab") {
		t.Fatal("expected differing lengths not to match")
	}
}

func TestValidateTimestamp(t *testing.T) {
	now := time.Unix(1750000000, 0)
	skew := 5 * time.Minute

	cases := []struct {
		name    string
		ts      string
		wantErr bool
	}{
		{"exact", "1750000000", false},
		{"past within skew", "1749999700", false},
		{"future within skew", "1750000300", false},
		{"past expired", "1749999699", true},
		{"future expired", "1750000301", true},
		{"far future 11 digits", "99999999999", true},
		{"far future 13 digits", "9999999999999", true},
		{"far future max int64", strconv.FormatInt(math.MaxInt64, 10), true},
		{"far past negative", "-99999999999", true},
		{"far past min int64", strconv.FormatInt(math.MinInt64, 10), true},
		{"empty", "", true},
		{"non-numeric", "not-a-ts", true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			err := ValidateTimestamp(tc.ts, now, skew)
			if (err != nil) != tc.wantErr {
				t.Fatalf("ValidateTimestamp(%q) err=%v, wantErr=%v", tc.ts, err, tc.wantErr)
			}
		})
	}
}

func TestPKCS7RoundTripAndTamperRejection(t *testing.T) {
	for _, blockSize := range []int{16, 32} {
		for _, n := range []int{0, 1, 15, 16, 31, 32, 65} {
			plain := bytes.Repeat([]byte("x"), n)
			padded, err := PKCS7Pad(plain, blockSize)
			if err != nil {
				t.Fatalf("PKCS7Pad(n=%d, bs=%d): %v", n, blockSize, err)
			}
			if len(padded)%blockSize != 0 {
				t.Fatalf("padded len %d not multiple of %d", len(padded), blockSize)
			}
			unpadded, err := PKCS7Unpad(padded, blockSize)
			if err != nil {
				t.Fatalf("PKCS7Unpad(n=%d, bs=%d): %v", n, blockSize, err)
			}
			if !bytes.Equal(unpadded, plain) {
				t.Fatalf("round-trip mismatch for n=%d bs=%d", n, blockSize)
			}
		}

		// Tamper padding byte.
		padded, _ := PKCS7Pad([]byte("hello"), blockSize)
		padded[len(padded)-2] ^= 0x01
		if _, err := PKCS7Unpad(padded, blockSize); err == nil {
			t.Fatalf("expected error on tampered padding for bs=%d", blockSize)
		}

		// Zero pad byte.
		zeroPad := make([]byte, blockSize)
		if _, err := PKCS7Unpad(zeroPad, blockSize); err == nil {
			t.Fatalf("expected error on zero pad byte for bs=%d", blockSize)
		}

		// Pad length > blockSize.
		oversized := bytes.Repeat([]byte{byte(blockSize + 1)}, blockSize)
		if _, err := PKCS7Unpad(oversized, blockSize); err == nil {
			t.Fatalf("expected error on padLen > blockSize for bs=%d", blockSize)
		}

		// Misaligned length.
		if _, err := PKCS7Unpad([]byte("short"), blockSize); err == nil {
			t.Fatalf("expected error on misaligned payload for bs=%d", blockSize)
		}
	}
}

func TestReadLimitedAndTruncateSnippet(t *testing.T) {
	data, err := ReadLimited(strings.NewReader("12345"), 5)
	if err != nil || string(data) != "12345" {
		t.Fatalf("exact limit failed: data=%q err=%v", data, err)
	}
	if _, err := ReadLimited(strings.NewReader("123456"), 5); !errors.Is(err, ErrBodyTooLarge) {
		t.Fatalf("expected ErrBodyTooLarge, got %v", err)
	}

	// Ensure UTF-8 Chinese characters are never split mid-rune.
	cn := "你好世界测试文本"
	trunc := TruncateSnippet(cn, 7)
	if !utf8.ValidString(trunc) || !strings.HasSuffix(trunc, "...") {
		t.Fatalf("invalid UTF-8 truncation: %q", trunc)
	}
}

func TestSanitizeURLAndError(t *testing.T) {
	raw := "https://alice:TOPSECRET_PASS@api.example.com/v1/send?access_token=TOPSECRET_TOK&corpsecret=TOPSECRET_CORP&safe=1#TOPSECRET_FRAG"
	sanitized := SanitizeURL(raw)
	for _, secret := range []string{"TOPSECRET_PASS", "TOPSECRET_TOK", "TOPSECRET_CORP", "TOPSECRET_FRAG"} {
		if strings.Contains(sanitized, secret) {
			t.Fatalf("secret %q leaked in SanitizeURL: %s", secret, sanitized)
		}
	}
	if !strings.Contains(sanitized, "safe=1") {
		t.Fatalf("expected safe param preserved: %s", sanitized)
	}

	urlErr := &url.Error{Op: "Get", URL: raw, Err: context.DeadlineExceeded}
	scrubbed := SanitizeError(urlErr)
	if strings.Contains(scrubbed.Error(), "TOPSECRET_") {
		t.Fatalf("secret leaked in SanitizeError: %s", scrubbed.Error())
	}
	if !errors.Is(scrubbed, context.DeadlineExceeded) {
		t.Fatalf("SanitizeError broke errors.Is chain: %v", scrubbed)
	}

	// Malformed query fails closed.
	if got := RedactQuery("a=1;secret=leak"); strings.Contains(got, "leak") {
		t.Fatalf("malformed query leaked secret: %s", got)
	}
}

type panickingStringer struct{}

func (panickingStringer) String() string {
	panic("nested stringer panic")
}

func TestFormatPanicAndComputeTokenCacheTTL(t *testing.T) {
	if got := FormatPanic("boom"); got != "boom" {
		t.Fatalf("FormatPanic(string) = %q", got)
	}
	// Must not panic even when String() panics.
	got := FormatPanic(panickingStringer{})
	if got == "" {
		t.Fatal("expected non-empty formatted panic output")
	}

	var typedNilErr *url.Error
	if s := FormatPanic(typedNilErr); s == "" {
		t.Fatal("expected non-empty output for typed-nil")
	}

	if ttl := ComputeTokenCacheTTL(7200); ttl != 7080*time.Second {
		t.Fatalf("ttl(7200) = %v, want 7080s", ttl)
	}
	if ttl := ComputeTokenCacheTTL(60); ttl != 30*time.Second {
		t.Fatalf("ttl(60) = %v, want 30s", ttl)
	}
	if ttl := ComputeTokenCacheTTL(0); ttl != 0 {
		t.Fatalf("ttl(0) = %v, want 0", ttl)
	}
	if ttl := ComputeTokenCacheTTL(-5); ttl != 0 {
		t.Fatalf("ttl(-5) = %v, want 0", ttl)
	}
	_ = fmt.Sprint(got)
}
