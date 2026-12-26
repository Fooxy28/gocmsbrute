package main

import (
	"bufio"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"
)

type Store struct {
	cfg   *Config
	mu    sync.Mutex
	files map[string]*bufio.Writer
	fhs   map[string]*os.File
}

func openStore(cfg *Config) (*Store, error) {
	s := &Store{cfg: cfg, files: map[string]*bufio.Writer{}, fhs: map[string]*os.File{}}
	type item struct{ kind, path string }
	items := []item{{"goods", cfg.GoodsFile}, {"bads", cfg.BadsFile}, {"jsonl", cfg.JSONLFile},
		{"wp", cfg.WPLoginsFile}, {"log", cfg.LogFile}}
	for _, it := range items {
		if it.path == "" {
			continue
		}
		if it.kind == "bads" && !cfg.WriteBads {
			continue
		}
		if it.kind == "log" && !cfg.LogEnabled {
			continue
		}
		if it.kind == "wp" && !cfg.WPAuthor {
			continue
		}
		dir := filepath.Dir(it.path)
		if dir != "" && dir != "." {
			_ = os.MkdirAll(dir, 0o755)
		}
		f, err := os.OpenFile(it.path, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o644)
		if err != nil {
			return nil, err
		}
		s.fhs[it.kind] = f
		s.files[it.kind] = bufio.NewWriter(f)
	}
	return s, nil
}

func (s *Store) write(kind, line string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if w, ok := s.files[kind]; ok {
		_, _ = w.WriteString(line + "\n")
	}
}

func (s *Store) flush() {
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, w := range s.files {
		_ = w.Flush()
	}
}

func (s *Store) close() {
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, w := range s.files {
		_ = w.Flush()
	}
	for _, f := range s.fhs {
		_ = f.Close()
	}
	s.files = map[string]*bufio.Writer{}
	s.fhs = map[string]*os.File{}
}

func nowStr() string { return time.Now().Format("2006-01-02 15:04:05") }

func (s *Store) logLine(msg string) string {
	line := fmt.Sprintf("[%s] %s", nowStr(), msg)
	s.write("log", line)
	return line
}

func (s *Store) Good(url, login, password, cms, detail string) {
	ts := nowStr()
	s.write("goods", fmt.Sprintf("%s\t%s\t%s\t%s\t%s", url, login, password, cms, ts))
	rec := map[string]string{"event": "good", "url": url, "login": login, "password": password, "cms": cms, "detail": detail, "time": ts}
	b, _ := json.Marshal(rec)
	s.write("jsonl", string(b))
	s.logLine(fmt.Sprintf("GOOD %s %s:%s [%s] %s", url, login, password, cms, detail))
}

func (s *Store) Bad(url, login, password, cms, detail string) {
	ts := nowStr()
	s.write("bads", fmt.Sprintf("%s\t%s\t%s\t%s\t%s\t%s", url, login, password, cms, detail, ts))
	rec := map[string]string{"event": "bad", "url": url, "login": login, "password": password, "cms": cms, "detail": detail, "time": ts}
	b, _ := json.Marshal(rec)
	s.write("jsonl", string(b))
}

func (s *Store) Error(url, login, password, cms, detail string) {
	ts := nowStr()
	rec := map[string]string{"event": "error", "url": url, "login": login, "password": password, "cms": cms, "detail": detail, "time": ts}
	b, _ := json.Marshal(rec)
	s.write("jsonl", string(b))
	s.write("log", fmt.Sprintf("[%s] ERROR %s %s:%s [%s] %s", ts, url, login, password, cms, detail))
}

func (s *Store) Blocked(url, login, password, cms, detail string) {
	ts := nowStr()
	rec := map[string]string{"event": "blocked", "url": url, "login": login, "password": password, "cms": cms, "detail": detail, "time": ts}
	b, _ := json.Marshal(rec)
	s.write("jsonl", string(b))
	s.write("log", fmt.Sprintf("[%s] BLOCKED %s %s:%s [%s] %s", ts, url, login, password, cms, detail))
}

func (s *Store) WPLogin(url, login string) {
	s.write("wp", url+"\t"+login)
	s.logLine(fmt.Sprintf("WP-AUTHOR %s -> %s", url, login))
}

func (s *Store) writeRawLog(msg string) {
	s.write("log", cleanLogMsg(msg))
}

func cleanLogMsg(msg string) string { return strings.TrimRight(msg, "\r\n") }

// ------------------------------------------------------------------ resume state

type resumeState struct {
	Completed []string `json:"completed_hosts"`
	Updated   int64    `json:"updated"`
}

func loadResume(path string) map[string]bool {
	out := map[string]bool{}
	if path == "" {
		return out
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return out
	}
	var rs resumeState
	if json.Unmarshal(data, &rs) == nil {
		for _, u := range rs.Completed {
			out[u] = true
		}
	}
	return out
}

func saveResume(path string, done map[string]bool) {
	if path == "" {
		return
	}
	rs := resumeState{Updated: time.Now().Unix()}
	for k := range done {
		rs.Completed = append(rs.Completed, k)
	}
	data, _ := json.Marshal(rs)
	tmp := path + ".tmp"
	if os.WriteFile(tmp, data, 0o644) == nil {
		_ = os.Rename(tmp, path)
	}
}
