package main

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"sync/atomic"
	"testing"
	"time"
)

func TestSafeEvalMath(t *testing.T) {
	cases := map[string]int{
		"3 + 4 =":    7,
		"12 × 2":     24,
		"9 − 4 =":    5,
		"(2+3)*4":    20,
		"10 / 2":     5,
		"2^3 + 1":    9,
		"7 % 4":      3,
		"what is 5?": 5,
	}
	for expr, want := range cases {
		got, ok := safeEvalMath(expr)
		if !ok || got != want {
			t.Errorf("safeEvalMath(%q) = %d,%v want %d,true", expr, got, ok, want)
		}
	}
	if _, ok := safeEvalMath("hapus"); ok {
		t.Error("expected failure on non math")
	}
}

func TestTOTPRFCVectors(t *testing.T) {
	const secret = "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ" // "12345678901234567890" base32
	at := time.Unix(59, 0)
	code, err := totpCode(secret, at, 30, 8, "sha1")
	if err != nil || code != "94287082" {
		t.Fatalf("8-digit TOTP = %q err=%v, want 94287082", code, err)
	}
	code, err = totpCode(secret, at, 30, 6, "sha1")
	if err != nil || code != "287082" {
		t.Fatalf("6-digit TOTP = %q err=%v, want 287082", code, err)
	}
	codes := generateTOTPCodes("JBSWY3DPEHPK3PXP", time.Unix(1700000000, 0), 1)
	if len(codes) == 0 {
		t.Fatal("no codes generated")
	}
	uri := parseOTPAuth("otpauth://totp/Site:admin?secret=JBSWY3DPEHPK3PXP&digits=6&period=30&algorithm=SHA1")
	if uri.Secret != "JBSWY3DPEHPK3PXP" || uri.Digits != 6 || uri.Period != 30 {
		t.Fatalf("otpauth parse: %+v", uri)
	}
}

func TestProxyParsing(t *testing.T) {
	cases := []struct{ raw, typ, want string }{
		{"1.2.3.4:8080", "0", "http://1.2.3.4:8080"},
		{"1.2.3.4:1080", "2", "socks5://1.2.3.4:1080"},
		{"1.2.3.4:1080", "1", "socks4://1.2.3.4:1080"},
		{"user:pass@1.2.3.4:8080", "0", "http://user:pass@1.2.3.4:8080"},
		{"1.2.3.4:8080;user;pass", "0", "http://user:pass@1.2.3.4:8080"},
		{"socks5://u:p@1.2.3.4:1080", "0", "socks5://u:p@1.2.3.4:1080"},
		{"# comment", "0", ""},
	}
	for _, c := range cases {
		if got := parseProxyLine(c.raw, c.typ); got != c.want {
			t.Errorf("parseProxyLine(%q,%q) = %q want %q", c.raw, c.typ, got, c.want)
		}
	}
}

func TestParseLoginFormStrict(t *testing.T) {
	wp := `<form action="/wp-login.php" method="post"><input name="log"><input type="password" name="pwd"><input type="hidden" name="testcookie" value="1"></form>`
	f := parseLoginForm(wp, []string{"log", "pwd"})
	if f == nil || f.Action != "/wp-login.php" || len(f.Inputs) != 3 {
		t.Fatalf("WP form: %+v", f)
	}
	if parseLoginForm(wp, []string{"username", "passwd"}) != nil {
		t.Error("required-field mismatch must return nil")
	}
	// OpenCart names must not match a plain Magento form
	mag := `<form method="post"><input name="username"><input type="password" name="password"></form>`
	if parseLoginForm(mag, []string{"login[username]", "login[password]"}) != nil {
		t.Error("opencart must not accept magento form")
	}
	// generic form (ISP) with nil required
	if g := parseLoginForm(mag, nil); g == nil || len(g.Inputs) != 2 {
		t.Errorf("generic form nil-required: %+v", g)
	}
	// checkbox handling
	cb := `<form><input type="text" name="log"><input type="password" name="pwd"><input type="checkbox" name="remember" checked><input type="submit" name="go" value="1"></form>`
	cf := parseLoginForm(cb, []string{"log", "pwd"})
	fields := collectFields(cf.Inputs, map[string]string{"log": "a"}, nil)
	if fields["remember"] != "" {
		t.Error("checked checkbox should be present")
	}
	if _, ok := fields["go"]; ok {
		t.Error("submit must be dropped")
	}
	if fields["log"] != "a" {
		t.Error("override failed")
	}
}

func TestJetpackMathExtraction(t *testing.T) {
	html := `<label for="jetpack_protect_answer">Prove your humanity</label><span class="jetpack-protect-math">3 + 4 =</span><input type="hidden" name="jetpack_protect_answer" value="">`
	expr := extractJetpackExpr(html)
	if expr == "" {
		t.Fatal("no expr extracted")
	}
	if ans, ok := safeEvalMath(expr); !ok || ans != 7 {
		t.Fatalf("ans=%d ok=%v expr=%q", ans, ok, expr)
	}
}

func TestTargetsOptsAndMacros(t *testing.T) {
	u, logins, opts := parseTargetLine("http://x.test/wp-login.php admin editor totp=JBSWY3DPEHPK3PXP cms=wordpress otp=123456")
	if u != "http://x.test/wp-login.php" || len(logins) != 2 || opts["totp"] != "JBSWY3DPEHPK3PXP" ||
		opts["cms"] != "wordpress" || opts["otp"] != "123456" {
		t.Fatalf("parse target: %s %v %v", u, logins, opts)
	}
	ctx := map[string]string{"sitename": "example", "login": "bob"}
	if got := expandMacros("{UPPERALL}{sitename}{/UPPERALL}123", ctx); got != "EXAMPLE123" {
		t.Errorf("macro upperall: %q", got)
	}
	if got := expandMacros("{LOWERONE}{sitename}{/LOWERONE}", ctx); got != "example" {
		t.Errorf("macro lowerone: %q", got)
	}
	if got := expandMacros("pass-{login}-{UPPERONE}{sitename}{/UPPERONE}", ctx); got != "pass-bob-Example" {
		t.Errorf("macro login: %q", got)
	}
}

func TestCredentialStreamOrder(t *testing.T) {
	dir := t.TempDir()
	pf := filepath.Join(dir, "pw.txt")
	if err := os.WriteFile(pf, []byte("p1\np2\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	logins := []string{"a", "b"}
	// login-major
	next := credentialStream(logins, pf, map[string]string{}, 0, 1)
	got := []string{}
	for {
		l, p, ok := next()
		if !ok {
			break
		}
		got = append(got, l+":"+p)
	}
	want := []string{"a:p1", "a:p2", "b:p1", "b:p2"}
	if len(got) != len(want) {
		t.Fatalf("len=%d %v", len(got), got)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Errorf("idx %d = %s want %s", i, got[i], want[i])
		}
	}
	// password-major
	next = credentialStream(logins, pf, map[string]string{}, 1, 1)
	got = got[:0]
	for {
		l, p, ok := next()
		if !ok {
			break
		}
		got = append(got, l+":"+p)
	}
	want = []string{"a:p1", "b:p1", "a:p2", "b:p2"}
	for i := range want {
		if got[i] != want[i] {
			t.Errorf("pw-major idx %d = %s want %s", i, got[i], want[i])
		}
	}
	// readFrom line 2
	next = credentialStream([]string{"a"}, pf, map[string]string{}, 0, 2)
	l, p, ok := next()
	if !ok || l != "a" || p != "p2" {
		t.Errorf("readFrom: %s %s %v", l, p, ok)
	}
}

func TestDetectOTPForm(t *testing.T) {
	login := `<form method="post"><input name="log"><input type="password" name="pwd"></form>`
	if detectOTPForm(login) != nil {
		t.Error("login form must not be detected as OTP")
	}
	otpHTML := `<html><body><h2>Two-factor authentication</h2><form action="/verify" method="post"><input type="hidden" name="nonce" value="n1"><input type="text" name="otp_code" autocomplete="one-time-code"><button type="submit">Verify</button></form></body></html>`
	o := detectOTPForm(otpHTML)
	if o == nil || o.OTPField != "otp_code" || o.Action != "/verify" {
		t.Fatalf("otp form: %+v", o)
	}
}

func TestTwoCaptchaSolverMock(t *testing.T) {
	var polls int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/in.php":
			_ = r.ParseForm()
			if r.Form.Get("key") != "k" || r.Form.Get("method") != "userrecaptcha" ||
				r.Form.Get("googlekey") != "sitekey123" || r.Form.Get("pageurl") != "http://t.test/" {
				t.Errorf("unexpected in.php form: %v", r.Form)
			}
			_ = json.NewEncoder(w).Encode(map[string]any{"status": 1, "request": "task-1"})
		case "/res.php":
			if atomic.AddInt32(&polls, 1) == 1 {
				_ = json.NewEncoder(w).Encode(map[string]any{"status": 0, "request": "CAPCHA_NOT_READY"})
				return
			}
			_ = json.NewEncoder(w).Encode(map[string]any{"status": 1, "request": "TOKEN-XYZ"})
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()
	s := &TwoCaptchaSolver{Key: "k", BaseURL: srv.URL, Poll: 10 * time.Millisecond, Timeout: 2 * time.Second}
	tok, err := s.SolveRecaptcha(context.Background(), "sitekey123", "http://t.test/", "recaptcha")
	if err != nil || tok != "TOKEN-XYZ" {
		t.Fatalf("token=%q err=%v", tok, err)
	}
	if atomic.LoadInt32(&polls) < 2 {
		t.Error("expected polling")
	}
}

func TestAntiCaptchaSolverMock(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var body map[string]any
		_ = json.NewDecoder(r.Body).Decode(&body)
		switch r.URL.Path {
		case "/createTask":
			task, _ := body["task"].(map[string]any)
			if body["clientKey"] != "ck" || task["type"] != "HCaptchaTaskProxyless" {
				t.Errorf("unexpected createTask: %v", body)
			}
			_ = json.NewEncoder(w).Encode(map[string]any{"errorId": 0, "taskId": 77})
		case "/getTaskResult":
			_ = json.NewEncoder(w).Encode(map[string]any{"errorId": 0, "status": "ready",
				"solution": map[string]any{"gRecaptchaResponse": "AC-TOKEN"}})
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()
	s := &AntiCaptchaSolver{Key: "ck", BaseURL: srv.URL, Poll: 10 * time.Millisecond, Timeout: 2 * time.Second}
	tok, err := s.SolveRecaptcha(context.Background(), "sk", "http://t.test/", "hcaptcha")
	if err != nil || tok != "AC-TOKEN" {
		t.Fatalf("token=%q err=%v", tok, err)
	}
}

func TestClassifyBlock(t *testing.T) {
	r := &Response{StatusCode: 429, Header: http.Header{"Retry-After": []string{"2.5"}}}
	o := classifyBlock(r, "")
	if o == nil || o.Kind != KindBlocked || o.RetryAfter != 2.5 {
		t.Fatalf("429: %+v", o)
	}
	r = &Response{StatusCode: 403}
	if o := classifyBlock(r, "<title>Just a moment...</title>"); o == nil || o.Kind != KindBlocked {
		t.Fatalf("403 waf: %+v", o)
	}
	r = &Response{StatusCode: 200}
	if o := classifyBlock(r, "ok"); o != nil {
		t.Fatalf("200: %+v", o)
	}
}
