package main

import "time"

// Kind is the classification of a login attempt or module operation.
type Kind int

const (
	KindGood Kind = iota
	KindBad
	KindError
	KindBlocked
	KindToken
	KindOTP
)

type Outcome struct {
	Kind       Kind
	Detail     string
	RetryAfter float64
	Status     int
}

func Good(detail string) Outcome { return Outcome{Kind: KindGood, Detail: detail} }
func Bad(detail string) Outcome  { return Outcome{Kind: KindBad, Detail: detail} }
func Err(detail string) Outcome  { return Outcome{Kind: KindError, Detail: detail} }
func Blocked(detail string, ra float64) Outcome {
	return Outcome{Kind: KindBlocked, Detail: detail, RetryAfter: ra}
}
func TokenRefresh(detail string) Outcome { return Outcome{Kind: KindToken, Detail: detail} }
func OTPRequired(detail string) Outcome  { return Outcome{Kind: KindOTP, Detail: detail} }

type Prepared struct {
	ActionURL string
	PageURL   string
	Hidden    map[string]string
	FieldUser string
	FieldPass string
	Meta      map[string]string
	Inputs    []Input
}

type Input struct {
	Name    string
	Type    string
	Value   string
	Checked bool
	ID      string
}

type Credential struct {
	Login    string
	Password string
}

type Target struct {
	URL    string
	Logins []string
	Raw    string
	Opts   map[string]string
}

type Stats struct {
	Started       time.Time
	Attempts      int64
	Good          int64
	Bad           int64
	Errors        int64
	Blocked       int64
	TokenRefresh  int64
	Requests      int64
	HostsTotal    int
	HostsActive   int
	HostsDone     int
	HostsBlocked  int
	LinksChecked  int
	LinksQueue    int
	CheckCount    int64
	ProxiesCount  int
	ProxyCheckCnt int
	AdminLogins   int
}
