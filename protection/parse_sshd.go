package protection

import (
	"errors"
	"fmt"
	"strings"
	"time"
	"unicode"

	v2 "github.com/nuomiiiii/lite-agent/protocol/v2"
)

var ErrSkip = errors.New("skip")

func IsSkip(err error) bool {
	return errors.Is(err, ErrSkip)
}

func parseSSHD(line string, now time.Time) (Record, error) {
	_, ident, msg, ts, err := splitSSHDLine(line, now)
	if err != nil {
		return Record{}, err
	}
	if !sshdIdent(ident) {
		return Record{}, ErrSkip
	}
	kind, user, ip := sshAuthFailure(msg)
	if kind == "" {
		return Record{}, ErrSkip
	}
	norm, ok := v2.NormalizeProtectionIP(ip)
	if !ok {
		return Record{}, fmt.Errorf("sshd invalid source ip")
	}
	return Record{
		Time:      ts,
		IP:        norm,
		Method:    kind,
		Path:      user,
		Transport: v2.FirewallProtoTCP,
	}, nil
}

func splitSSHDLine(line string, now time.Time) (host, ident, msg string, ts time.Time, err error) {
	line = strings.TrimSpace(line)
	if strings.HasPrefix(line, "<") {
		if end := strings.IndexByte(line, '>'); end > 0 && end < 6 {
			line = strings.TrimSpace(line[end+1:])
		}
	}
	rest := line
	ts, rest, err = parseSSHDTimestamp(rest, now)
	if err != nil {
		return "", "", "", time.Time{}, ErrSkip
	}
	host, rest, err = splitIdent(rest)
	if err != nil {
		return "", "", "", time.Time{}, ErrSkip
	}
	ident, rest, err = splitIdent(rest)
	if err != nil {
		return "", "", "", time.Time{}, ErrSkip
	}
	ident = strings.TrimSuffix(ident, ":")
	if i := strings.IndexByte(ident, '['); i > 0 {
		ident = ident[:i]
	}
	msg = strings.TrimSpace(rest)
	msg = strings.TrimPrefix(msg, ": ")
	msg = strings.TrimPrefix(msg, ":")
	msg = strings.TrimSpace(msg)
	if msg == "" {
		return "", "", "", time.Time{}, ErrSkip
	}
	return host, ident, msg, ts, nil
}

func parseSSHDTimestamp(line string, now time.Time) (time.Time, string, error) {
	line = strings.TrimSpace(line)
	if line == "" {
		return time.Time{}, "", ErrSkip
	}
	if ts, rest, ok := parseSSHDISOTimestamp(line); ok {
		return ts, rest, nil
	}
	fields := strings.Fields(line)
	if len(fields) < 4 {
		return time.Time{}, "", ErrSkip
	}
	raw := fields[0] + " " + fields[1] + " " + fields[2]
	layouts := []string{"Jan _2 15:04:05", "Jan 2 15:04:05"}
	loc := now.Location()
	if loc == nil {
		loc = time.Local
	}
	year := now.Year()
	for _, layout := range layouts {
		ts, err := time.ParseInLocation(layout, raw, loc)
		if err != nil {
			continue
		}
		ts = ts.AddDate(year, 0, 0)
		if ts.After(now.Add(24 * time.Hour)) {
			ts = ts.AddDate(-1, 0, 0)
		}
		return ts, strings.Join(fields[3:], " "), nil
	}
	return time.Time{}, "", ErrSkip
}

func parseSSHDISOTimestamp(line string) (time.Time, string, bool) {
	sp := strings.IndexByte(line, ' ')
	if sp < 1 {
		return time.Time{}, "", false
	}
	raw := line[:sp]
	if !strings.Contains(raw, "T") {
		return time.Time{}, "", false
	}
	layouts := []string{
		time.RFC3339Nano,
		time.RFC3339,
		"2006-01-02T15:04:05.000000-07:00",
		"2006-01-02T15:04:05-0700",
	}
	for _, layout := range layouts {
		if ts, err := time.Parse(layout, raw); err == nil {
			return ts, strings.TrimSpace(line[sp+1:]), true
		}
	}
	return time.Time{}, "", false
}

func sshdIdent(ident string) bool {
	ident = strings.ToLower(strings.TrimSpace(ident))
	return ident == "ssh" || ident == "sshd" || ident == "sshd-session"
}

func sshAuthFailure(msg string) (kind, user, ip string) {
	lower := strings.ToLower(strings.TrimSpace(msg))
	switch {
	case strings.HasPrefix(lower, "failed password for "):
		kind = "password"
	case strings.HasPrefix(lower, "failed keyboard-interactive") && strings.Contains(lower, " for "):
		kind = "keyboard-interactive"
	case strings.HasPrefix(lower, "maximum authentication attempts exceeded for "),
		strings.HasPrefix(lower, "error: maximum authentication attempts exceeded for "):
		kind = "max-attempts"
	default:
		return "", "", ""
	}
	user = sshAuthUser(msg)
	ip = sshAuthIP(msg)
	if ip == "" {
		return "", "", ""
	}
	return kind, user, ip
}

func asciiEqualFold(a, b string) bool {
	if len(a) != len(b) {
		return false
	}
	for i := 0; i < len(a); i++ {
		ca, cb := a[i], b[i]
		if ca >= 'A' && ca <= 'Z' {
			ca += 'a' - 'A'
		}
		if cb >= 'A' && cb <= 'Z' {
			cb += 'a' - 'A'
		}
		if ca != cb {
			return false
		}
	}
	return true
}

func indexFoldASCII(s, sub string) int {
	if len(sub) == 0 {
		return 0
	}
	for i := 0; i+len(sub) <= len(s); i++ {
		if asciiEqualFold(s[i:i+len(sub)], sub) {
			return i
		}
	}
	return -1
}

func lastIndexFoldASCII(s, sub string) int {
	if len(sub) == 0 {
		return len(s)
	}
	for i := len(s) - len(sub); i >= 0; i-- {
		if asciiEqualFold(s[i:i+len(sub)], sub) {
			return i
		}
	}
	return -1
}

func sshAuthUser(msg string) string {
	const invalid = "invalid user "
	if i := indexFoldASCII(msg, invalid); i >= 0 {
		return firstToken(msg[i+len(invalid):])
	}
	const forMark = " for "
	if i := indexFoldASCII(msg, forMark); i >= 0 {
		rest := strings.TrimSpace(msg[i+len(forMark):])
		if len(rest) >= len(invalid) && asciiEqualFold(rest[:len(invalid)], invalid) {
			return firstToken(rest[len(invalid):])
		}
		tok := firstToken(rest)
		if tok != "" && tok != "from" {
			return tok
		}
	}
	return ""
}

func sshAuthIP(msg string) string {
	trimmed := strings.TrimSpace(msg)
	const preauth = " [preauth]"
	if len(trimmed) >= len(preauth) && asciiEqualFold(trimmed[len(trimmed)-len(preauth):], preauth) {
		trimmed = strings.TrimSpace(trimmed[:len(trimmed)-len(preauth)])
	}
	const ssh2 = " ssh2"
	if len(trimmed) < len(ssh2) || !asciiEqualFold(trimmed[len(trimmed)-len(ssh2):], ssh2) {
		return ""
	}
	trimmed = strings.TrimSpace(trimmed[:len(trimmed)-len(ssh2)])
	return sshFromPortIP(trimmed)
}

func sshFromPortIP(msg string) string {
	i := lastIndexFoldASCII(msg, " from ")
	if i < 0 {
		return ""
	}
	after := strings.TrimSpace(msg[i+len(" from "):])
	fields := strings.Fields(after)
	if len(fields) != 3 || !strings.EqualFold(fields[1], "port") || !validSSHPortToken(fields[2]) {
		return ""
	}
	return firstIPToken(fields[0])
}

func validSSHPortToken(s string) bool {
	if s == "" || len(s) > 5 {
		return false
	}
	n := 0
	for i := 0; i < len(s); i++ {
		if s[i] < '0' || s[i] > '9' {
			return false
		}
		n = n*10 + int(s[i]-'0')
	}
	return n >= 1 && n <= 65535
}

func firstToken(raw string) string {
	raw = strings.TrimSpace(raw)
	for i, r := range raw {
		if unicode.IsSpace(r) {
			return raw[:i]
		}
	}
	return raw
}

func firstIPToken(raw string) string {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return ""
	}
	end := len(raw)
	for i, r := range raw {
		if unicode.IsSpace(r) || r == ']' {
			end = i
			break
		}
	}
	return strings.Trim(raw[:end], ",")
}
