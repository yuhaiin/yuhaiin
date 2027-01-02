package otp

import (
	"testing"
	"time"
)

// RFC 6238 appendix B, truncated to 6 digits.
func TestTOTP(t *testing.T) {
	for at, want := range map[int64]string{59: "287082", 1111111109: "081804", 20000000000: "353130"} {
		if got := TOTP([]byte("12345678901234567890"), time.Unix(at, 0)); got != want {
			t.Errorf("code at %d is %s, want %s", at, got, want)
		}
	}
}
