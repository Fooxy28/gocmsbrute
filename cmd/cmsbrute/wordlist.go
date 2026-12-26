package main

import (
	"bufio"
	"fmt"
	"os"
	"regexp"
	"strings"
	"time"
)

var blockOpenRe = regexp.MustCompile(`(?i)\{(UPPERALL|LOWERALL|UPPERONE|LOWERONE)\}`)

func applyCaseMacro(mode, body string) string {
	switch strings.ToUpper(mode) {
	case "UPPERALL":
		return strings.ToUpper(body)
	case "LOWERALL":
		return strings.ToLower(body)
	case "UPPERONE":
		if body == "" {
			return body
		}
		return strings.ToUpper(body[:1]) + body[1:]
	case "LOWERONE":
		if body == "" {
			return body
		}
		return strings.ToLower(body[:1]) + body[1:]
	}
	return body
}

// hostCtx builds macro context from a URL or hostname.
func hostCtx(raw string) map[string]string {
	s := strings.TrimSpace(raw)
	host := ""
	if i := strings.Index(s, "://"); i >= 0 {
		rest := s[i+3:]
		if j := strings.IndexAny(rest, "/?#"); j >= 0 {
			rest = rest[:j]
		}
		if at := strings.LastIndex(rest, "@"); at >= 0 {
			rest = rest[at+1:]
		}
		host = rest
		if k := strings.LastIndex(host, ":"); k >= 0 && !strings.Contains(host[k:], "]") {
			host = host[:k]
		}
	} else {
		host = strings.SplitN(s, "/", 2)[0]
	}
	host = strings.ToLower(host)
	host = strings.TrimPrefix(host, "www.")
	labels := []string{}
	for _, x := range strings.Split(host, ".") {
		if x != "" {
			labels = append(labels, x)
		}
	}
	site := host
	if len(labels) > 0 {
		site = labels[0]
	}
	tld := ""
	if len(labels) > 1 {
		tld = labels[len(labels)-1]
	}
	now := time.Now()
	return map[string]string{
		"domain":   host,
		"sitename": site,
		"domain1":  site,
		"tld":      tld,
		"login":    "admin",
		"year":     fmt.Sprintf("%d", now.Year()),
		"year2":    fmt.Sprintf("%02d", now.Year()%100),
		"month":    fmt.Sprintf("%02d", int(now.Month())),
		"day":      fmt.Sprintf("%02d", now.Day()),
	}
}

func expandInline(s string, ctx map[string]string) string {
	for k, v := range ctx {
		s = strings.ReplaceAll(s, "{"+k+"}", v)
	}
	return s
}

func applyBlockOnce(s string) (string, bool) {
	locs := blockOpenRe.FindAllStringSubmatchIndex(s, -1)
	for _, loc := range locs {
		mode := strings.ToUpper(s[loc[2]:loc[3]])
		openEnd := loc[1]
		closeTag := "{/" + mode + "}"
		rest := s[openEnd:]
		idx := strings.Index(strings.ToUpper(rest), closeTag)
		if idx < 0 {
			continue
		}
		body := rest[:idx]
		out := applyCaseMacro(mode, body)
		s = s[:loc[0]] + out + rest[idx+len(closeTag):]
		return s, true
	}
	return s, false
}

func expandMacros(tpl string, ctx map[string]string) string {
	s := expandInline(tpl, ctx)
	for i := 0; i < 32; i++ {
		var changed bool
		s, changed = applyBlockOnce(s)
		if !changed {
			break
		}
		s = expandInline(s, ctx)
	}
	return s
}

func readLines(path string) []string {
	out := []string{}
	f, err := os.Open(path)
	if err != nil {
		return out
	}
	defer f.Close()
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 1024*1024), 1024*1024)
	for sc.Scan() {
		s := strings.TrimSpace(strings.TrimPrefix(sc.Text(), "\ufeff"))
		if s == "" || strings.HasPrefix(s, "#") {
			continue
		}
		out = append(out, s)
	}
	return out
}

func readLinesFrom(path string, from int) []string {
	all := readLines(path)
	if from < 1 {
		from = 1
	}
	if from-1 >= len(all) {
		return nil
	}
	return all[from-1:]
}

func iterLogins(loginFile string, ctx map[string]string, override []string) []string {
	src := override
	if len(src) == 0 {
		src = readLines(loginFile)
	}
	seen := map[string]bool{}
	out := []string{}
	for _, raw := range src {
		v := expandMacros(raw, ctx)
		if v == "" || seen[v] {
			continue
		}
		seen[v] = true
		out = append(out, v)
	}
	return out
}

// credentialStream returns a closure that yields (login, password, ok).
// method 0/2: login-major, method 1: password-major.
func credentialStream(logins []string, passwordFile string, ctx map[string]string, method int, readFrom int) func() (string, string, bool) {
	rawPw := readLinesFrom(passwordFile, readFrom)
	if method == 1 {
		li, pi := 0, 0
		return func() (string, string, bool) {
			for pi < len(rawPw) {
				if li >= len(logins) {
					li = 0
					pi++
					continue
				}
				login := logins[li]
				li++
				c := cloneCtx(ctx)
				c["login"] = login
				return login, expandMacros(rawPw[pi], c), true
			}
			return "", "", false
		}
	}
	li, pi := 0, 0
	return func() (string, string, bool) {
		for li < len(logins) {
			if pi >= len(rawPw) {
				pi = 0
				li++
				continue
			}
			login := logins[li]
			raw := rawPw[pi]
			pi++
			c := cloneCtx(ctx)
			c["login"] = login
			return login, expandMacros(raw, c), true
		}
		return "", "", false
	}
}

func cloneCtx(m map[string]string) map[string]string {
	o := make(map[string]string, len(m))
	for k, v := range m {
		o[k] = v
	}
	return o
}

var targetOptKeys = map[string]bool{"totp": true, "otp": true, "cms": true}

func parseTargetLine(line string) (string, []string, map[string]string) {
	s := strings.TrimSpace(line)
	if s == "" {
		return "", nil, map[string]string{}
	}
	parts := strings.Fields(s)
	if len(parts) == 1 && strings.Contains(parts[0], ";") {
		parts = strings.Split(parts[0], ";")
	}
	url := parts[0]
	if !strings.Contains(url, "://") {
		url = "http://" + url
	}
	logins := []string{}
	opts := map[string]string{}
	for _, tok := range parts[1:] {
		tok = strings.TrimSpace(tok)
		if tok == "" {
			continue
		}
		if i := strings.Index(tok, "="); i > 0 && targetOptKeys[strings.ToLower(tok[:i])] {
			opts[strings.ToLower(tok[:i])] = tok[i+1:]
		} else {
			logins = append(logins, tok)
		}
	}
	return url, logins, opts
}

func loadTargetsExt(path string) []Target {
	lines := readLines(path)
	out := []Target{}
	for _, ln := range lines {
		u, l, o := parseTargetLine(ln)
		if u != "" {
			out = append(out, Target{URL: u, Logins: l, Raw: u, Opts: o})
		}
	}
	return out
}
