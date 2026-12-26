package main

import (
	"crypto/hmac"
	"crypto/sha1"
	"crypto/sha256"
	"crypto/sha512"
	"encoding/base32"
	"encoding/binary"
	"fmt"
	"hash"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"time"
)

func b32Decode(secret string) ([]byte, error) {
	s := strings.ToUpper(strings.ReplaceAll(strings.ReplaceAll(secret, " ", ""), "=", ""))
	s = regexp.MustCompile(`[^A-Z2-7]`).ReplaceAllString(s, "")
	if s == "" {
		return nil, fmt.Errorf("secret TOTP kosong")
	}
	if m := len(s) % 8; m != 0 {
		s += strings.Repeat("=", 8-m)
	}
	return base32.StdEncoding.DecodeString(s)
}

func hotp(secret []byte, counter uint64, digits int, algo string) string {
	var h func() hash.Hash
	switch strings.ToLower(algo) {
	case "sha256":
		h = sha256.New
	case "sha512":
		h = sha512.New
	default:
		h = sha1.New
	}
	mac := hmac.New(h, secret)
	var buf [8]byte
	binary.BigEndian.PutUint64(buf[:], counter)
	mac.Write(buf[:])
	sum := mac.Sum(nil)
	off := sum[len(sum)-1] & 0x0f
	code := (binary.BigEndian.Uint32(sum[off:off+4]) & 0x7fffffff) % uint32(pow10(digits))
	return fmt.Sprintf("%0*d", digits, code)
}

func pow10(n int) int {
	r := 1
	for i := 0; i < n; i++ {
		r *= 10
	}
	return r
}

func totpCode(secret string, at time.Time, step, digits int, algo string) (string, error) {
	b, err := b32Decode(secret)
	if err != nil {
		return "", err
	}
	if step <= 0 {
		step = 30
	}
	if digits <= 0 {
		digits = 6
	}
	counter := uint64(at.Unix() / int64(step))
	return hotp(b, counter, digits, algo), nil
}

type totpParams struct {
	Secret string
	Digits int
	Period int
	Algo   string
}

func parseOTPAuth(uri string) totpParams {
	out := totpParams{Digits: 6, Period: 30, Algo: "sha1"}
	s := strings.TrimSpace(uri)
	if !strings.HasPrefix(s, "otpauth://") {
		out.Secret = regexp.MustCompile(`\s+`).ReplaceAllString(s, "")
		return out
	}
	u, err := url.Parse(s)
	if err != nil {
		return out
	}
	q := u.Query()
	out.Secret = strings.TrimSpace(q.Get("secret"))
	if v, err := strconv.Atoi(q.Get("digits")); err == nil && v > 0 {
		out.Digits = v
	}
	if v, err := strconv.Atoi(q.Get("period")); err == nil && v > 0 {
		out.Period = v
	}
	if a := q.Get("algorithm"); a != "" {
		out.Algo = strings.ToLower(a)
	}
	return out
}

func secretFromInput(v string) string {
	s := strings.TrimSpace(v)
	if strings.HasPrefix(s, "otpauth://") {
		return parseOTPAuth(s).Secret
	}
	return regexp.MustCompile(`\s+`).ReplaceAllString(s, "")
}

// generateTOTPCodes returns current code followed by +1/-1 step codes.
func generateTOTPCodes(secret string, now time.Time, skew int) []string {
	p := totpParams{Secret: secretFromInput(secret), Digits: 6, Period: 30, Algo: "sha1"}
	if strings.HasPrefix(strings.TrimSpace(secret), "otpauth://") {
		p = parseOTPAuth(secret)
	}
	b, err := b32Decode(p.Secret)
	if err != nil {
		return nil
	}
	baseCounter := now.Unix() / int64(p.Period)
	out := []string{}
	seen := map[string]bool{}
	add := func(c uint64) {
		code := hotp(b, c, p.Digits, p.Algo)
		if !seen[code] {
			seen[code] = true
			out = append(out, code)
		}
	}
	add(uint64(baseCounter))
	for k := 1; k <= skew; k++ {
		add(uint64(baseCounter + int64(k)))
		add(uint64(baseCounter - int64(k)))
	}
	return out
}
