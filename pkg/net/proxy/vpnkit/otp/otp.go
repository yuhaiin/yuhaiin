// Package otp computes the time-based one-time passwords (RFC 6238) that answer
// a VPN gateway's second factor.
package otp

import (
	"crypto/hmac"
	"crypto/sha1" //nolint:gosec // HMAC-SHA1 is what authenticator apps assume
	"encoding/base32"
	"encoding/binary"
	"fmt"
	"strings"
	"time"
)

// TOTP returns the 6-digit code of the 30-second step that contains t.
func TOTP(secret []byte, t time.Time) string {
	mac := hmac.New(sha1.New, secret)
	mac.Write(binary.BigEndian.AppendUint64(nil, uint64(t.Unix()/30)))
	sum := mac.Sum(nil)
	// RFC 4226 section 5.3: the low nibble of the last octet selects four
	// octets, whose top bit is cleared.
	offset := sum[len(sum)-1] & 0x0f
	return fmt.Sprintf("%06d", binary.BigEndian.Uint32(sum[offset:])&0x7fffffff%1_000_000)
}

// DecodeSecret decodes a base32 shared secret as authenticator apps present it:
// case-insensitive, with padding optional and spaces ignored, since users paste
// these out of QR-code screens that group them for readability.
func DecodeSecret(s string) ([]byte, error) {
	s = strings.ToUpper(strings.NewReplacer(" ", "", "-", "").Replace(s))
	enc := base32.StdEncoding.WithPadding(base32.NoPadding)
	key, err := enc.DecodeString(strings.TrimRight(s, "="))
	if err != nil {
		return nil, fmt.Errorf("otp: %q is not a base32 secret: %w", s, err)
	}
	if len(key) == 0 {
		return nil, fmt.Errorf("otp: secret is empty")
	}
	return key, nil
}
