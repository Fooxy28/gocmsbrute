package main

import (
	"bufio"
	"context"
	"crypto/tls"
	"fmt"
	"net"
	"net/url"
	"strconv"
	"strings"
	"time"
)

type FtpModule struct {
	BaseModule
	TLS       bool
	Timeout   time.Duration
	VerifyTLS bool
}

func (m *FtpModule) Name() string        { return "ftp" }
func (m *FtpModule) DefaultPath() string { return "" }

func (m *FtpModule) Prepare(ctx context.Context, c *Client, rawURL string) (*Prepared, error) {
	s := rawURL
	low := strings.ToLower(s)
	if strings.HasPrefix(low, "http://") || strings.HasPrefix(low, "https://") {
		return nil, &ModuleUnsupported{Detail: "bukan URL FTP"}
	}
	if !strings.Contains(s, "://") {
		s = "ftp://" + s
	}
	u, err := url.Parse(s)
	if err != nil || u.Hostname() == "" {
		return nil, &ModuleUnsupported{Detail: "host FTP tidak valid"}
	}
	port := 21
	if p := u.Port(); p != "" {
		if n, err := strconv.Atoi(p); err == nil && n > 0 {
			port = n
		}
	}
	return &Prepared{ActionURL: rawURL, PageURL: rawURL, Meta: map[string]string{
		"host": u.Hostname(), "port": strconv.Itoa(port)}}, nil
}

func (m *FtpModule) Attempt(ctx context.Context, c *Client, prep *Prepared, login, password string) Outcome {
	host := prep.Meta["host"]
	port, _ := strconv.Atoi(prep.Meta["port"])
	if port <= 0 {
		port = 21
	}
	timeout := m.Timeout
	if timeout <= 0 {
		timeout = 10 * time.Second
	}
	return ftpLogin(host, port, login, password, m.TLS, timeout, m.VerifyTLS)
}

type ftpConn struct {
	conn net.Conn
	r    *bufio.Reader
	w    *bufio.Writer
}

func (f *ftpConn) readReply() (int, string, error) {
	line, err := f.r.ReadString('\n')
	if err != nil {
		return 0, "", err
	}
	line = strings.TrimRight(line, "\r\n")
	if len(line) < 3 {
		return 0, line, fmt.Errorf("balasan FTP pendek")
	}
	code, err := strconv.Atoi(line[:3])
	if err != nil {
		return 0, line, err
	}
	full := line
	if len(line) > 3 && line[3] == '-' {
		prefix := line[:3] + " "
		for {
			l2, err := f.r.ReadString('\n')
			if err != nil {
				return code, full, err
			}
			l2 = strings.TrimRight(l2, "\r\n")
			full += "\n" + l2
			if strings.HasPrefix(l2, prefix) {
				break
			}
		}
	}
	return code, full, nil
}

func (f *ftpConn) cmd(c string) (int, string, error) {
	if _, err := f.w.WriteString(c + "\r\n"); err != nil {
		return 0, "", err
	}
	if err := f.w.Flush(); err != nil {
		return 0, "", err
	}
	return f.readReply()
}

func ftpLogin(host string, port int, user, password string, useTLS bool, timeout time.Duration, verifyTLS bool) Outcome {
	addr := net.JoinHostPort(host, strconv.Itoa(port))
	conn, err := net.DialTimeout("tcp", addr, timeout)
	if err != nil {
		return Err("ftp conn: " + err.Error()[:minInt(len(err.Error()), 80)])
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(timeout * 3))
	f := &ftpConn{conn: conn, r: bufio.NewReader(conn), w: bufio.NewWriter(conn)}
	code, msg, err := f.readReply()
	if err != nil {
		return Err("ftp greeting: " + err.Error())
	}
	if code != 220 {
		return Err("ftp greeting: " + firstLine(msg))
	}
	if useTLS {
		code, msg, err = f.cmd("AUTH TLS")
		if err != nil || code != 234 {
			return Err("ftp auth tls gagal: " + firstLine(msg))
		}
		tc := tls.Client(conn, &tls.Config{ServerName: host, InsecureSkipVerify: !verifyTLS})
		if err := tc.Handshake(); err != nil {
			return Err("ftp tls handshake: " + err.Error())
		}
		f.conn = tc
		f.r = bufio.NewReader(tc)
		f.w = bufio.NewWriter(tc)
	}
	code, msg, err = f.cmd("USER " + user)
	if err != nil {
		return Err("ftp user: " + err.Error())
	}
	if code == 230 {
		_, _, _ = f.cmd("QUIT")
		return Good("ftp login ok")
	}
	if code != 331 && code != 332 {
		if code == 530 {
			return Bad("ftp: " + firstLine(msg))
		}
		return Err("ftp user: " + firstLine(msg))
	}
	code, msg, err = f.cmd("PASS " + password)
	if err != nil {
		return Err("ftp pass: " + err.Error())
	}
	if code == 230 || code == 202 {
		_, _, _ = f.cmd("NOOP")
		_, _, _ = f.cmd("QUIT")
		return Good("ftp login ok")
	}
	if code == 530 || code == 430 || code == 431 || code == 500 || code == 501 {
		return Bad("ftp: " + firstLine(msg))
	}
	return Err("ftp: " + firstLine(msg))
}

func firstLine(s string) string {
	if i := strings.IndexByte(s, '\n'); i >= 0 {
		s = s[:i]
	}
	if len(s) > 90 {
		s = s[:90]
	}
	return s
}

func minInt(a, b int) int {
	if a < b {
		return a
	}
	return b
}
