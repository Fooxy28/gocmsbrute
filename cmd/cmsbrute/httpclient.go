package main

import (
	"context"
	"crypto/tls"
	"fmt"
	"html"
	"io"
	"net"
	"net/http"
	"net/http/cookiejar"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"
	"unicode"

	"golang.org/x/net/proxy"
)

const userAgent = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36"

type Response struct {
	StatusCode int
	Body       string
	URL        string
	Header     http.Header
}

func (r *Response) RetryAfter() float64 {
	if r == nil {
		return 0
	}
	return retryAfterSeconds(r.Header.Get("Retry-After"))
}

type HTTPError struct{ Msg string }

func (e *HTTPError) Error() string { return e.Msg }

type Client struct {
	hc       *http.Client
	proxyURL string
}

func buildTransport(cfg *Config, proxyURL string) (*http.Transport, error) {
	tr := &http.Transport{
		ForceAttemptHTTP2:     true,
		MaxIdleConns:          100,
		MaxIdleConnsPerHost:   16,
		IdleConnTimeout:       30 * time.Second,
		TLSHandshakeTimeout:   time.Duration(cfg.ConnectTimeout) * time.Second,
		ResponseHeaderTimeout: time.Duration(cfg.ReadTimeout) * time.Second,
		ExpectContinueTimeout: time.Second,
		TLSClientConfig:       &tls.Config{InsecureSkipVerify: !cfg.VerifyTLS},
	}
	dialer := &net.Dialer{Timeout: time.Duration(cfg.ConnectTimeout) * time.Second, KeepAlive: 30 * time.Second}
	tr.DialContext = dialer.DialContext
	if proxyURL != "" {
		u, err := url.Parse(proxyURL)
		if err != nil {
			return nil, err
		}
		switch strings.ToLower(u.Scheme) {
		case "socks5", "socks5h", "socks4", "socks4a":
			host := u.Host
			var auth *proxy.Auth
			if u.User != nil {
				pw, _ := u.User.Password()
				auth = &proxy.Auth{User: u.User.Username(), Password: pw}
			}
			baseDialer := &net.Dialer{Timeout: time.Duration(cfg.ConnectTimeout) * time.Second, KeepAlive: 30 * time.Second}
			// x/net/proxy hanya mendukung SOCKS5; socks4 diarahkan ke SOCKS5.
			d, err := proxy.SOCKS5("tcp", host, auth, baseDialer)
			if err != nil {
				return nil, err
			}
			tr.Proxy = nil
			tr.DialContext = func(ctx context.Context, network, addr string) (net.Conn, error) {
				return d.Dial(network, addr)
			}
		default:
			tr.Proxy = http.ProxyURL(u)
		}
	}
	return tr, nil
}

func newHTTPClient(cfg *Config, proxyURL string) (*Client, error) {
	tr, err := buildTransport(cfg, proxyURL)
	if err != nil {
		return nil, err
	}
	jar, _ := cookiejar.New(nil)
	timeout := time.Duration(cfg.ConnectTimeout+cfg.ReadTimeout) * time.Second
	if timeout <= 0 {
		timeout = 20 * time.Second
	}
	hc := &http.Client{Transport: tr, Jar: jar, Timeout: timeout}
	return &Client{hc: hc, proxyURL: proxyURL}, nil
}

func (c *Client) do(ctx context.Context, req *http.Request) (*Response, error) {
	req = req.WithContext(ctx)
	req.Header.Set("User-Agent", userAgent)
	req.Header.Set("Accept", "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8")
	req.Header.Set("Accept-Language", "en-US,en;q=0.9")
	resp, err := c.hc.Do(req)
	if err != nil {
		return nil, &HTTPError{Msg: err.Error()}
	}
	defer resp.Body.Close()
	// read max 8 MB
	data, err := io.ReadAll(io.LimitReader(resp.Body, 8*1024*1024))
	if err != nil {
		return nil, &HTTPError{Msg: err.Error()}
	}
	return &Response{StatusCode: resp.StatusCode, Body: string(data), URL: resp.Request.URL.String(), Header: resp.Header}, nil
}

func (c *Client) Get(ctx context.Context, rawURL string, headers map[string]string) (*Response, error) {
	req, err := http.NewRequest("GET", rawURL, nil)
	if err != nil {
		return nil, &HTTPError{Msg: err.Error()}
	}
	for k, v := range headers {
		req.Header.Set(k, v)
	}
	return c.do(ctx, req)
}

func (c *Client) PostForm(ctx context.Context, rawURL string, data map[string]string, headers map[string]string) (*Response, error) {
	vals := url.Values{}
	for k, v := range data {
		vals.Set(k, v)
	}
	req, err := http.NewRequest("POST", rawURL, strings.NewReader(vals.Encode()))
	if err != nil {
		return nil, &HTTPError{Msg: err.Error()}
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	for k, v := range headers {
		req.Header.Set(k, v)
	}
	return c.do(ctx, req)
}

func (c *Client) PostJSON(ctx context.Context, rawURL, body string, headers map[string]string) (*Response, error) {
	req, err := http.NewRequest("POST", rawURL, strings.NewReader(body))
	if err != nil {
		return nil, &HTTPError{Msg: err.Error()}
	}
	req.Header.Set("Content-Type", "application/json")
	for k, v := range headers {
		req.Header.Set(k, v)
	}
	return c.do(ctx, req)
}

// ----------------------------------------------------------------- form parsing

var (
	attrRe         = regexp.MustCompile(`([a-zA-Z_:][-a-zA-Z0-9_:.]*)\s*=\s*(?:"([^"]*)"|'([^']*)'|([^\s"'>]+))`)
	inputRe        = regexp.MustCompile(`(?is)<input\b([^>]*)>`)
	formRe         = regexp.MustCompile(`(?is)<form\b([^>]*)>(.*?)</form>`)
	checkedRe      = regexp.MustCompile(`(?i)(?:^|\s)checked(?:\s|=|$)`)
	fieldNameCache sync.Map
)

type FormInfo struct {
	Action string
	Method string
	Inputs []Input
}

func parseAttrs(s string) map[string]string {
	out := map[string]string{}
	for _, m := range attrRe.FindAllStringSubmatch(s, -1) {
		name := strings.ToLower(m[1])
		val := m[2]
		if val == "" && m[3] != "" {
			val = m[3]
		}
		if val == "" && m[4] != "" {
			val = m[4]
		}
		out[name] = html.UnescapeString(val)
	}
	return out
}

func parseInputs(doc string) []Input {
	out := []Input{}
	for _, m := range inputRe.FindAllStringSubmatch(doc, -1) {
		raw := m[1]
		a := parseAttrs(raw)
		name := a["name"]
		if name == "" {
			continue
		}
		t := strings.ToLower(a["type"])
		if t == "" {
			t = "text"
		}
		out = append(out, Input{
			Name:    name,
			Type:    t,
			Value:   a["value"],
			Checked: checkedRe.MatchString(raw),
			ID:      a["id"],
		})
	}
	return out
}

func parseLoginForm(doc string, required []string) *FormInfo {
	forms := []*FormInfo{}
	for _, m := range formRe.FindAllStringSubmatch(doc, -1) {
		fa := parseAttrs(m[1])
		inputs := parseInputs(m[2])
		method := strings.ToLower(fa["method"])
		if method == "" {
			method = "post"
		}
		fi := &FormInfo{Action: fa["action"], Method: method, Inputs: inputs}
		forms = append(forms, fi)
		if len(required) > 0 {
			ok := true
			for _, req := range required {
				found := false
				for _, in := range inputs {
					if in.Name == req {
						found = true
						break
					}
				}
				if !found {
					ok = false
					break
				}
			}
			if ok {
				return fi
			}
		}
	}
	if len(required) > 0 {
		return nil
	}
	if len(forms) > 0 {
		best := forms[0]
		bestN := -1
		for _, f := range forms {
			n := 0
			for _, in := range f.Inputs {
				if in.Type == "password" {
					n++
				}
			}
			if n > bestN {
				bestN = n
				best = f
			}
		}
		return best
	}
	inputs := parseInputs(doc)
	if len(inputs) > 0 {
		return &FormInfo{Action: "", Method: "post", Inputs: inputs}
	}
	return nil
}

func collectFields(inputs []Input, overrides map[string]string, drop map[string]bool) map[string]string {
	out := map[string]string{}
	for _, in := range inputs {
		if drop != nil && drop[in.Name] {
			continue
		}
		switch in.Type {
		case "submit", "button", "image", "reset", "file":
			continue
		case "checkbox", "radio":
			if !in.Checked {
				continue
			}
		}
		out[in.Name] = in.Value
	}
	for k, v := range overrides {
		out[k] = v
	}
	return out
}

func isLoginFormPresent(doc string, fields []string) bool {
	for _, f := range fields {
		var re *regexp.Regexp
		if v, ok := fieldNameCache.Load(f); ok {
			re = v.(*regexp.Regexp)
		} else {
			re = regexp.MustCompile(`(?i)name\s*=\s*["']` + regexp.QuoteMeta(f) + `["']`)
			fieldNameCache.Store(f, re)
		}
		if !re.MatchString(doc) {
			return false
		}
	}
	return true
}

func containsAny(text string, markers []string) string {
	low := strings.ToLower(text)
	for _, m := range markers {
		if strings.Contains(low, strings.ToLower(m)) {
			return m
		}
	}
	return ""
}

func retryAfterSeconds(v string) float64 {
	v = strings.TrimSpace(v)
	if v == "" {
		return 0
	}
	if f, err := strconv.ParseFloat(v, 64); err == nil {
		if f < 0 {
			return 0
		}
		return f
	}
	return 0
}

// --------------------------------------------------------------- math evaluator

func safeEvalMath(expr string) (int, bool) {
	s := strings.TrimSpace(expr)
	s = strings.NewReplacer("×", "*", "÷", "/", "−", "-", "–", "-", "=", " ", "?", " ").Replace(s)
	var sb strings.Builder
	for _, r := range s {
		if unicode.IsDigit(r) || strings.ContainsRune("+-*/%()^ ", r) {
			sb.WriteRune(r)
		}
	}
	p := &mathParser{toks: tokenizeMath(sb.String())}
	if len(p.toks) == 0 {
		return 0, false
	}
	v, ok := p.expr()
	if !ok || p.pos != len(p.toks) {
		return 0, false
	}
	return int(v), true
}

type mathParser struct {
	toks []string
	pos  int
}

func tokenizeMath(s string) []string {
	out := []string{}
	i := 0
	for i < len(s) {
		c := s[i]
		if c == ' ' {
			i++
			continue
		}
		if c >= '0' && c <= '9' {
			j := i
			for j < len(s) && s[j] >= '0' && s[j] <= '9' {
				j++
			}
			out = append(out, s[i:j])
			i = j
			continue
		}
		out = append(out, string(c))
		i++
	}
	return out
}

func (p *mathParser) peek() string {
	if p.pos < len(p.toks) {
		return p.toks[p.pos]
	}
	return ""
}

func (p *mathParser) expr() (float64, bool) {
	v, ok := p.term()
	if !ok {
		return 0, false
	}
	for {
		op := p.peek()
		if op != "+" && op != "-" {
			break
		}
		p.pos++
		r, ok := p.term()
		if !ok {
			return 0, false
		}
		if op == "+" {
			v += r
		} else {
			v -= r
		}
	}
	return v, true
}

func (p *mathParser) term() (float64, bool) {
	v, ok := p.power()
	if !ok {
		return 0, false
	}
	for {
		op := p.peek()
		if op != "*" && op != "/" && op != "%" {
			break
		}
		p.pos++
		r, ok := p.power()
		if !ok {
			return 0, false
		}
		switch op {
		case "*":
			v *= r
		case "/":
			if r == 0 {
				return 0, false
			}
			v /= r
		case "%":
			if r == 0 {
				return 0, false
			}
			v = float64(int64(v) % int64(r))
		}
	}
	return v, true
}

func (p *mathParser) power() (float64, bool) {
	v, ok := p.atom()
	if !ok {
		return 0, false
	}
	if p.peek() == "^" {
		p.pos++
		r, ok := p.power()
		if !ok {
			return 0, false
		}
		res := 1.0
		for i := 0; i < int(r); i++ {
			res *= v
		}
		return res, true
	}
	return v, true
}

func (p *mathParser) atom() (float64, bool) {
	t := p.peek()
	if t == "" {
		return 0, false
	}
	if t == "(" {
		p.pos++
		v, ok := p.expr()
		if !ok || p.peek() != ")" {
			return 0, false
		}
		p.pos++
		return v, true
	}
	if t == "-" {
		p.pos++
		v, ok := p.atom()
		return -v, ok
	}
	f, err := strconv.ParseFloat(t, 64)
	if err != nil {
		return 0, false
	}
	p.pos++
	return f, true
}

func extractJetpackExpr(doc string) string {
	if !strings.Contains(doc, "jetpack_protect_answer") {
		return ""
	}
	idx := strings.Index(doc, `for="jetpack_protect_answer"`)
	if idx < 0 {
		idx = strings.Index(doc, `for='jetpack_protect_answer'`)
	}
	if idx < 0 {
		idx = strings.Index(doc, "jetpack_protect_answer")
	}
	if idx < 0 {
		return ""
	}
	end := idx + 1200
	if end > len(doc) {
		end = len(doc)
	}
	window := doc[idx:end]
	if m := regexp.MustCompile(`(?is)<span[^>]*>(.*?)</span>`).FindStringSubmatch(window); len(m) > 1 {
		text := regexp.MustCompile(`<[^>]+>`).ReplaceAllString(m[1], " ")
		return strings.TrimSpace(text)
	}
	if m := regexp.MustCompile(`([0-9\s+\-*/().]+\s*=\s*)`).FindStringSubmatch(window); len(m) > 1 {
		return m[1]
	}
	return ""
}

func postHeaders(prep *Prepared) map[string]string {
	origin := ""
	if u, err := url.Parse(prep.PageURL); err == nil && u.Scheme != "" {
		origin = u.Scheme + "://" + u.Host
	}
	return map[string]string{
		"Referer":        prep.PageURL,
		"Origin":         origin,
		"Content-Type":   "application/x-www-form-urlencoded",
		"Sec-Fetch-Site": "same-origin",
		"Sec-Fetch-Mode": "navigate",
		"Sec-Fetch-Dest": "document",
		"Sec-Fetch-User": "?1",
	}
}

func joinURL(base, ref string) string {
	if ref == "" {
		return base
	}
	b, err := url.Parse(base)
	if err != nil {
		return ref
	}
	r, err := url.Parse(ref)
	if err != nil {
		return base
	}
	return b.ResolveReference(r).String()
}

func fmtErr(e error) string {
	if e == nil {
		return ""
	}
	return fmt.Sprintf("%T: %v", e, e)
}
