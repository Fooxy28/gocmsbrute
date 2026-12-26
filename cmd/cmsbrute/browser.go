package main

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"time"

	"github.com/gorilla/websocket"
)

type BrowserSession struct {
	cmd     *exec.Cmd
	ws      *websocket.Conn
	tempDir string
	writeMu sync.Mutex
	mu      sync.Mutex
	pending map[int]chan cdpReply
	nextID  int
	closed  bool
	timeout time.Duration
	curURL  string
}

type cdpReply struct {
	Result map[string]any
	Err    error
}

func findBrowser() string {
	if p := os.Getenv("CMSBRUTE_BROWSER"); p != "" {
		if _, err := os.Stat(p); err == nil {
			return p
		}
	}
	cands := []string{}
	if runtime.GOOS == "windows" {
		prog := os.Getenv("ProgramFiles")
		prog86 := os.Getenv("ProgramFiles(x86)")
		local := os.Getenv("LOCALAPPDATA")
		cands = append(cands,
			filepath.Join(prog, "Google", "Chrome", "Application", "chrome.exe"),
			filepath.Join(prog86, "Google", "Chrome", "Application", "chrome.exe"),
			filepath.Join(local, "Google", "Chrome", "Application", "chrome.exe"),
			filepath.Join(prog86, "Microsoft", "Edge", "Application", "msedge.exe"),
			filepath.Join(prog, "Microsoft", "Edge", "Application", "msedge.exe"),
		)
		// Playwright cache (jika ada)
		if local != "" {
			for _, pat := range []string{
				filepath.Join(local, "ms-playwright", "chromium-*", "chrome-win", "chrome.exe"),
				filepath.Join(local, "ms-playwright", "chromium-*", "chrome-win64", "chrome.exe"),
				filepath.Join(local, "ms-playwright", "chromium_headless_shell-*", "chrome-win", "headless_shell.exe"),
			} {
				if m, _ := filepath.Glob(pat); len(m) > 0 {
					cands = append(cands, m...)
				}
			}
		}
	}
	for _, c := range cands {
		if st, err := os.Stat(c); err == nil && !st.IsDir() {
			return c
		}
	}
	for _, name := range []string{"google-chrome", "chromium", "chromium-browser", "chrome", "msedge"} {
		if p, err := exec.LookPath(name); err == nil {
			return p
		}
	}
	if runtime.GOOS == "darwin" {
		for _, c := range []string{
			"/Applications/Google Chrome.app/Contents/MacOS/Google Chrome",
			"/Applications/Microsoft Edge.app/Contents/MacOS/Microsoft Edge",
		} {
			if _, err := os.Stat(c); err == nil {
				return c
			}
		}
	}
	return ""
}

func newBrowserSession(headless, verifyTLS bool, timeout time.Duration) (*BrowserSession, error) {
	bin := findBrowser()
	if bin == "" {
		return nil, fmt.Errorf("Chrome/Edge/Chromium tidak ditemukan (set CMSBRUTE_BROWSER)")
	}
	if timeout <= 0 {
		timeout = 25 * time.Second
	}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return nil, err
	}
	port := ln.Addr().(*net.TCPAddr).Port
	_ = ln.Close()
	tmp, err := os.MkdirTemp("", "cmsbrute-chrome-")
	if err != nil {
		return nil, err
	}
	args := []string{
		fmt.Sprintf("--remote-debugging-port=%d", port),
		"--user-data-dir=" + tmp,
		"--no-first-run", "--no-default-browser-check",
		"--disable-blink-features=AutomationControlled",
		"--disable-gpu", "--window-size=1366,768",
		"--disable-dev-shm-usage",
	}
	if headless {
		args = append(args, "--headless=new")
	}
	if !verifyTLS {
		args = append(args, "--ignore-certificate-errors")
	}
	args = append(args, "about:blank")
	cmd := exec.Command(bin, args...)
	hideWindow(cmd)
	if err := cmd.Start(); err != nil {
		_ = os.RemoveAll(tmp)
		return nil, fmt.Errorf("gagal menjalankan browser: %v", err)
	}
	s := &BrowserSession{cmd: cmd, tempDir: tmp, pending: map[int]chan cdpReply{}, timeout: timeout}
	wsURL := ""
	deadline := time.Now().Add(15 * time.Second)
	for time.Now().Before(deadline) {
		resp, err := http.Get(fmt.Sprintf("http://127.0.0.1:%d/json/list", port))
		if err == nil {
			var list []struct {
				Type                 string `json:"type"`
				WebSocketDebuggerURL string `json:"webSocketDebuggerUrl"`
			}
			_ = json.NewDecoder(resp.Body).Decode(&list)
			resp.Body.Close()
			for _, t := range list {
				if t.Type == "page" && t.WebSocketDebuggerURL != "" {
					wsURL = t.WebSocketDebuggerURL
					break
				}
			}
			if wsURL != "" {
				break
			}
		}
		time.Sleep(200 * time.Millisecond)
	}
	if wsURL == "" {
		s.Close()
		return nil, fmt.Errorf("DevTools browser tidak merespons")
	}
	ws, _, err := websocket.DefaultDialer.Dial(wsURL, nil)
	if err != nil {
		s.Close()
		return nil, fmt.Errorf("websocket DevTools: %v", err)
	}
	s.ws = ws
	go s.readLoop()
	if _, err := s.Call("Page.enable", nil); err != nil {
		s.Close()
		return nil, err
	}
	if _, err := s.Call("Runtime.enable", nil); err != nil {
		s.Close()
		return nil, err
	}
	return s, nil
}

func (s *BrowserSession) readLoop() {
	for {
		_, data, err := s.ws.ReadMessage()
		if err != nil {
			return
		}
		var msg struct {
			ID     int            `json:"id"`
			Method string         `json:"method"`
			Result map[string]any `json:"result"`
			Error  *struct {
				Message string `json:"message"`
			} `json:"error"`
		}
		if json.Unmarshal(data, &msg) != nil {
			continue
		}
		if msg.ID > 0 {
			s.mu.Lock()
			ch := s.pending[msg.ID]
			delete(s.pending, msg.ID)
			s.mu.Unlock()
			if ch != nil {
				if msg.Error != nil {
					ch <- cdpReply{Err: fmt.Errorf("%s", msg.Error.Message)}
				} else {
					ch <- cdpReply{Result: msg.Result}
				}
			}
		} else if msg.Method == "Page.javascriptDialogOpening" {
			go func() { _, _ = s.Call("Page.handleJavaScriptDialog", map[string]any{"accept": true}) }()
		}
	}
}

func (s *BrowserSession) Call(method string, params map[string]any) (map[string]any, error) {
	s.mu.Lock()
	if s.closed {
		s.mu.Unlock()
		return nil, fmt.Errorf("browser sudah ditutup")
	}
	s.nextID++
	id := s.nextID
	ch := make(chan cdpReply, 1)
	s.pending[id] = ch
	s.mu.Unlock()

	payload := map[string]any{"id": id, "method": method}
	if params != nil {
		payload["params"] = params
	}
	b, _ := json.Marshal(payload)
	s.writeMu.Lock()
	err := s.ws.WriteMessage(websocket.TextMessage, b)
	s.writeMu.Unlock()
	if err != nil {
		return nil, err
	}
	select {
	case rep := <-ch:
		return rep.Result, rep.Err
	case <-time.After(s.timeout + 10*time.Second):
		s.mu.Lock()
		delete(s.pending, id)
		s.mu.Unlock()
		return nil, fmt.Errorf("CDP timeout: %s", method)
	}
}

func (s *BrowserSession) eval(expr string, await bool) (any, error) {
	res, err := s.Call("Runtime.evaluate", map[string]any{
		"expression": expr, "returnByValue": true, "awaitPromise": await,
	})
	if err != nil {
		return nil, err
	}
	if ex, ok := res["exceptionDetails"]; ok && ex != nil {
		return nil, fmt.Errorf("js error: %v", ex)
	}
	if r, ok := res["result"].(map[string]any); ok {
		return r["value"], nil
	}
	return nil, nil
}

func (s *BrowserSession) evalStr(expr string) string {
	v, err := s.eval(expr, false)
	if err != nil || v == nil {
		return ""
	}
	switch x := v.(type) {
	case string:
		return x
	default:
		return fmt.Sprint(x)
	}
}

func (s *BrowserSession) evalFloat(expr string) float64 {
	v, err := s.eval(expr, false)
	if err != nil || v == nil {
		return 0
	}
	if f, ok := v.(float64); ok {
		return f
	}
	return 0
}

func (s *BrowserSession) Navigate(url string, timeout time.Duration) error {
	if timeout <= 0 {
		timeout = s.timeout
	}
	if _, err := s.Call("Page.navigate", map[string]any{"url": url}); err != nil {
		return err
	}
	s.curURL = url
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		state := s.evalStr("document.readyState")
		if state == "complete" || state == "interactive" {
			break
		}
		time.Sleep(150 * time.Millisecond)
	}
	time.Sleep(250 * time.Millisecond)
	return nil
}

func (s *BrowserSession) URL() string {
	if v := s.evalStr("location.href"); v != "" {
		return v
	}
	return s.curURL
}

func (s *BrowserSession) Content() string {
	return s.evalStr("document.documentElement ? document.documentElement.outerHTML : ''")
}

func (s *BrowserSession) sleep(ms int) { time.Sleep(time.Duration(ms) * time.Millisecond) }

func (s *BrowserSession) waitReady(timeout time.Duration) {
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		st := s.evalStr("document.readyState")
		if st == "complete" || st == "interactive" {
			return
		}
		time.Sleep(120 * time.Millisecond)
	}
}

func (s *BrowserSession) Close() {
	s.mu.Lock()
	if s.closed {
		s.mu.Unlock()
		return
	}
	s.closed = true
	s.mu.Unlock()
	if s.ws != nil {
		_ = s.ws.Close()
	}
	if s.cmd != nil && s.cmd.Process != nil {
		_ = s.cmd.Process.Kill()
		_, _ = s.cmd.Process.Wait()
	}
	if s.tempDir != "" {
		_ = os.RemoveAll(s.tempDir)
	}
}

// ------------------------------------------------------------------ JS snippets

const detectCaptchaJS = `(() => {
  const out = []; const seen = new Set();
  const add = (kind, sitekey) => {
    if (!sitekey) return; const k = kind + ':' + sitekey;
    if (seen.has(k)) return; seen.add(k); out.push({kind, sitekey});
  };
  document.querySelectorAll('.g-recaptcha, .h-captcha, .cf-turnstile, [data-sitekey]').forEach(el => {
    const k = el.getAttribute('data-sitekey');
    if (el.classList.contains('g-recaptcha')) add('recaptcha', k);
    else if (el.classList.contains('h-captcha')) add('hcaptcha', k);
    else if (el.classList.contains('cf-turnstile')) add('turnstile', k);
  });
  document.querySelectorAll('iframe').forEach(f => {
    const s = f.src || '';
    try {
      if (s.includes('recaptcha/api2/anchor') || s.includes('recaptcha/enterprise/anchor')) add('recaptcha', new URL(s).searchParams.get('k'));
      if (s.includes('hcaptcha.com')) { const p = f.closest('[data-sitekey]'); add('hcaptcha', p ? p.getAttribute('data-sitekey') : new URL(s).searchParams.get('sitekey')); }
      if (s.includes('challenges.cloudflare.com')) { const h = f.closest('.cf-turnstile, [data-sitekey]') || document.querySelector('.cf-turnstile'); add('turnstile', h ? h.getAttribute('data-sitekey') : null); }
    } catch (e) {}
  });
  return JSON.stringify(out);
})()`

const injectCaptchaJS = `(() => {
  const names = kind === 'recaptcha' ? ['g-recaptcha-response']
    : kind === 'hcaptcha' ? ['h-captcha-response','g-recaptcha-response']
    : ['cf-turnstile-response'];
  for (const n of names) {
    let els = document.querySelectorAll('textarea[name="'+n+'"], input[name="'+n+'"]');
    if (!els.length) {
      const ta = document.createElement('textarea'); ta.name = n; ta.id = n;
      ta.style.display = 'none'; ta.value = token; document.body.appendChild(ta); els = [ta];
    }
    els.forEach(el => { el.value = token; el.style.display = 'block'; });
  }
  return true;
})()`

const detectImageCaptchaJS = `(() => {
  const imgs = Array.from(document.querySelectorAll('img')).filter(img => {
    const s = ((img.src||'') + ' ' + (img.id||'') + ' ' + (img.className||'') + ' ' + (img.alt||'') + ' ' + (img.name||'')).toLowerCase();
    const r = img.getBoundingClientRect();
    return r.width > 20 && r.height > 15 && /captcha|securimage|kcaptcha|verify|security.?code|code\.php|imgcode/.test(s);
  });
  if (!imgs.length) return '';
  const img = imgs[0]; let input = null, score = 0;
  document.querySelectorAll('input[type="text"], input:not([type])').forEach(el => {
    const s = ((el.name||'') + ' ' + (el.id||'') + ' ' + (el.placeholder||'')).toLowerCase();
    let sc = 0; if (/captcha|code|verify|security|kode/.test(s)) sc += 2;
    const form = el.closest('form'); if (form && form.contains(img)) sc += 3;
    if (sc > score) { score = sc; input = el; }
  });
  return JSON.stringify({src: img.src, inputName: input ? input.name : ''});
})()`

const findPasswordCountJS = `Array.from(document.querySelectorAll('input[type="password"]')).filter(el => { const r = el.getBoundingClientRect(); return r.width > 5 && r.height > 5; }).length`

const findOtpInputJS = `(() => {
  const re = /(otp|2fa|two[-_ ]?factor|twofactor|auth[-_]?code|verification|verify[-_]?code|security[-_]?code|mfa|authenticator|one[-_]?time|^code$|[-_\\[.]code$|^token$|authcode|login[-_]?code)/i;
  for (const el of document.querySelectorAll('input')) {
    const r = el.getBoundingClientRect(); if (r.width < 5 || r.height < 5) continue;
    const t = (el.type || 'text').toLowerCase();
    if (['password','hidden','submit','button','checkbox','radio','file'].includes(t)) continue;
    const s = (el.name||'') + ' ' + (el.id||'') + ' ' + (el.autocomplete||'') + ' ' + (el.placeholder||'');
    if (re.test(s)) return el.name || el.id || '__otp__';
  }
  return '';
})()`

const fillLoginJS = `(() => {
  const visible = el => { const r = el.getBoundingClientRect(); return r.width > 5 && r.height > 5; };
  const setVal = (el, v) => { el.focus(); el.value = v; el.dispatchEvent(new Event('input', {bubbles:true})); el.dispatchEvent(new Event('change', {bubbles:true})); };
  const pw = Array.from(document.querySelectorAll('input[type="password"]')).find(visible);
  if (!pw) return 'no-password';
  setVal(pw, password);
  let filled = false;
  const scope = pw.closest('form') || document;
  const cands = Array.from(scope.querySelectorAll('input[type="email"], input[type="text"], input:not([type])')).filter(visible);
  for (const el of cands) {
    const s = ((el.name||'') + ' ' + (el.id||'') + ' ' + (el.autocomplete||'')).toLowerCase();
    if (/username|user|login|email|name/.test(s) || cands.length === 1) { setVal(el, login); filled = true; break; }
  }
  if (!filled && cands.length) { setVal(cands[0], login); filled = true; }
  return filled ? 'ok' : 'no-user';
})()`

const submitFormJS = `(() => {
  const visible = el => { const r = el.getBoundingClientRect(); return r.width > 5 && r.height > 5; };
  let form = null;
  const pw = Array.from(document.querySelectorAll('input[type="password"]')).find(visible);
  if (pw) form = pw.closest('form');
  if (!form) {
    for (const el of document.querySelectorAll('input')) {
      const s = ((el.name||'') + ' ' + (el.id||'')).toLowerCase();
      if (/otp|2fa|code|token|verify/.test(s) && visible(el)) { form = el.closest('form'); if (form) break; }
    }
  }
  if (!form) return false;
  const btn = Array.from(form.querySelectorAll('button[type="submit"], input[type="submit"], button:not([type])')).find(visible)
    || form.querySelector('button[type="submit"], input[type="submit"], button:not([type])');
  if (btn) { btn.click(); return true; }
  if (typeof form.requestSubmit === 'function') { form.requestSubmit(); return true; }
  form.submit(); return true;
})()`

func fillOtpJS(field, code string) string {
	return fmt.Sprintf(`(() => {
	  const visible = el => { const r = el.getBoundingClientRect(); return r.width > 5; };
	  for (const el of document.querySelectorAll('input')) {
	    const key = el.name || el.id || '__otp__';
	    if (key === %q && visible(el)) {
	      el.focus(); el.value = %q;
	      el.dispatchEvent(new Event('input', {bubbles:true}));
	      el.dispatchEvent(new Event('change', {bubbles:true}));
	      return true;
	    }
	  }
	  return false;
	})()`, field, code)
}

func fillInputByNameJS(name, value string) string {
	return fmt.Sprintf(`(() => {
	  const el = document.querySelector('input[name=%q]');
	  if (!el) return false;
	  el.focus(); el.value = %q;
	  el.dispatchEvent(new Event('input', {bubbles:true}));
	  el.dispatchEvent(new Event('change', {bubbles:true}));
	  return true;
	})()`, name, value)
}

// ------------------------------------------------------------------ BrowserModule

type BrowserModule struct {
	BaseModule
	session  *BrowserSession
	solver   captchaSolver
	timeout  time.Duration
	loginURL string
}

func newBrowserModule(s *BrowserSession, solver captchaSolver, cfg *Config) *BrowserModule {
	to := time.Duration(cfg.BrowserTimeout * float64(time.Second))
	if to <= 0 {
		to = 25 * time.Second
	}
	return &BrowserModule{session: s, solver: solver, timeout: to}
}

func (m *BrowserModule) Name() string        { return "browser" }
func (m *BrowserModule) DefaultPath() string { return "" }
func (m *BrowserModule) Close()              {}

func (m *BrowserModule) waitLoginReady(maxWait time.Duration) string {
	deadline := time.Now().Add(maxWait)
	marker := ""
	for time.Now().Before(deadline) {
		body := m.session.Content()
		marker = jsChallengeMarker(body)
		if marker == "" {
			if m.session.evalFloat(findPasswordCountJS) > 0 || m.session.evalStr(findOtpInputJS) != "" {
				return ""
			}
		}
		m.session.sleep(600)
	}
	return marker
}

func (m *BrowserModule) Prepare(ctx context.Context, c *Client, rawURL string) (*Prepared, error) {
	if err := m.session.Navigate(rawURL, m.timeout); err != nil {
		return nil, &ModuleUnsupported{Detail: "browser goto gagal: " + err.Error()}
	}
	if marker := m.waitLoginReady(8 * time.Second); marker != "" {
		return nil, &ModuleBlocked{RetryAfter: 5, Detail: "js challenge: " + marker}
	}
	if m.session.evalFloat(findPasswordCountJS) == 0 && m.session.evalStr(findOtpInputJS) == "" {
		return nil, &ModuleUnsupported{Detail: "browser: form login tidak ditemukan di " + m.session.URL()}
	}
	m.loginURL = m.session.URL()
	return &Prepared{ActionURL: m.loginURL, PageURL: m.loginURL, FieldUser: "username",
		FieldPass: "password", Meta: map[string]string{"login_url": m.loginURL}}, nil
}

func (m *BrowserModule) Attempt(ctx context.Context, c *Client, prep *Prepared, login, password string) Outcome {
	s := m.session
	if s.evalFloat(findPasswordCountJS) == 0 && s.evalStr(findOtpInputJS) == "" {
		if err := s.Navigate(prep.Meta["login_url"], m.timeout); err != nil {
			return Err("browser: " + err.Error())
		}
		if marker := m.waitLoginReady(8 * time.Second); marker != "" {
			return Blocked("js challenge: "+marker, 5)
		}
	}
	// CAPTCHA widget
	if capsRaw := s.evalStr(detectCaptchaJS); capsRaw != "" && capsRaw != "[]" {
		var caps []struct {
			Kind    string `json:"kind"`
			Sitekey string `json:"sitekey"`
		}
		_ = json.Unmarshal([]byte(capsRaw), &caps)
		if len(caps) > 0 {
			if m.solver == nil {
				return Blocked("captcha:"+caps[0].Kind+" (atur --captcha-provider & --captcha-api-key)", 30)
			}
			sctx, cancel := context.WithTimeout(ctx, 130*time.Second)
			token, err := m.solver.SolveRecaptcha(sctx, caps[0].Sitekey, s.URL(), caps[0].Kind)
			cancel()
			if err != nil {
				return Err("captcha solver: " + err.Error())
			}
			expr := fmt.Sprintf("const kind=%q; const token=%q;\n%s", caps[0].Kind, token, injectCaptchaJS)
			if _, err := s.eval(expr, false); err != nil {
				return Err("captcha inject: " + err.Error())
			}
		}
	}
	// image captcha
	if imgRaw := s.evalStr(detectImageCaptchaJS); imgRaw != "" {
		var img struct {
			Src       string `json:"src"`
			InputName string `json:"inputName"`
		}
		_ = json.Unmarshal([]byte(imgRaw), &img)
		if img.Src != "" {
			if m.solver == nil {
				return Blocked("image captcha (atur --captcha-provider)", 30)
			}
			b64 := s.evalStr(fmt.Sprintf(`(async () => {
			  try { const r = await fetch(%q, {credentials:'include'}); const b = await r.blob();
			    return await new Promise(res => { const fr = new FileReader(); fr.onload = () => res(String(fr.result).split(',')[1] || ''); fr.onerror = () => res(''); fr.readAsDataURL(b); });
			  } catch (e) { return ''; }
			})()`, img.Src))
			if b64 == "" {
				// fallback synchronous fetch via evaluate awaitPromise
				if v, err := s.eval(fmt.Sprintf(`(async () => {
				  try { const r = await fetch(%q, {credentials:'include'}); const b = await r.blob();
				    return await new Promise(res => { const fr = new FileReader(); fr.onload = () => res(String(fr.result).split(',')[1] || ''); fr.onerror = () => res(''); fr.readAsDataURL(b); });
				  } catch (e) { return ''; }
				})()`, img.Src), true); err == nil {
					b64, _ = v.(string)
				}
			}
			if b64 == "" {
				return Err("gagal mengambil gambar captcha")
			}
			sctx, cancel := context.WithTimeout(ctx, 130*time.Second)
			ans, err := m.solver.SolveImage(sctx, b64)
			cancel()
			if err != nil {
				return Err("captcha image: " + err.Error())
			}
			if ans != "" && img.InputName != "" {
				_, _ = s.eval(fillInputByNameJS(img.InputName, ans), false)
			}
		}
	}
	// fill & submit
	fillExpr := fmt.Sprintf("const login=%q; const password=%q;\n%s", login, password, fillLoginJS)
	if res := s.evalStr(fillExpr); res == "no-password" {
		return Bad("browser: input password hilang")
	}
	if _, err := s.eval(submitFormJS, false); err != nil {
		return Err("browser submit: " + err.Error())
	}
	s.waitReady(m.timeout)
	s.sleep(500)

	body := s.Content()
	final := strings.ToLower(s.URL())
	if marker := jsChallengeMarker(body); marker != "" {
		return Blocked("js challenge: "+marker, 5)
	}
	// OTP step
	if otpField := s.evalStr(findOtpInputJS); otpField != "" {
		codes := m.OTPCodes()
		if len(codes) == 0 {
			return OTPRequired("2FA required (set --totp-secret / --otp-code)")
		}
		for _, code := range codes {
			if ok, _ := s.eval(fillOtpJS(otpField, code), false); ok == nil || ok == false {
				continue
			}
			_, _ = s.eval(submitFormJS, false)
			s.waitReady(m.timeout)
			s.sleep(500)
			body2 := s.Content()
			otp2 := s.evalStr(findOtpInputJS)
			if otp2 != "" && containsAny(body2, otpBadMarkers) != "" {
				continue
			}
			if otp2 != "" {
				continue
			}
			if s.evalFloat(findPasswordCountJS) > 0 {
				return Bad("2FA ditolak / kembali ke login")
			}
			return Good("2FA ok (browser)")
		}
		return Bad("2fa code rejected (browser)")
	}
	// captcha still visible without solver
	if capsRaw := s.evalStr(detectCaptchaJS); capsRaw != "" && capsRaw != "[]" && m.solver == nil {
		return Blocked("captcha masih tampil", 30)
	}
	hasPw := s.evalFloat(findPasswordCountJS) > 0
	badHints := []string{"incorrect", "invalid", "wrong password", "wrong username", "login failed",
		"login-error", "authentication failed", "access denied", "not match", "salah", "tidak valid",
		"gagal login"}
	goodHints := []string{"wpadminbar", "wp-admin-bar", "logout", "log out", "dashboard", "admin panel",
		"adm-workarea", "my account", "sign out", "keluar", "dasbor"}
	goodURLs := []string{"/wp-admin", "/administrator", "/admin/dashboard", "/manager", "/bitrix/admin",
		"/ispmgr", "/admin.php", "/cpanel", "/dashboard"}
	if hasPw {
		if t := containsAny(body, badHints); t != "" {
			return Bad("browser error marker")
		}
		return Bad("browser form still present")
	}
	if t := containsAny(body, goodHints); t != "" {
		return Good("browser dashboard")
	}
	for _, h := range goodURLs {
		if strings.Contains(final, h) {
			return Good("browser dashboard")
		}
	}
	if t := containsAny(body, badHints); t != "" {
		return Bad("browser error marker")
	}
	loginURL := strings.ToLower(prep.PageURL)
	if final != loginURL && !strings.Contains(final, "login") {
		return Good("browser redirected")
	}
	return Bad("browser unknown")
}

func (m *BrowserModule) waitReady(timeout time.Duration) {
	m.session.waitReady(timeout)
}

// keep base64 import used for data URL decode helper (reserved for future use)
var _ = base64.StdEncoding
