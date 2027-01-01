package firewall

import "strings"

func safeNftCommentMark(raw string) string {
	var b strings.Builder
	b.Grow(len(raw))
	for i := 0; i < len(raw); i++ {
		c := raw[i]
		if (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') ||
			c == '.' || c == '_' || c == ':' || c == '-' {
			b.WriteByte(c)
		}
	}
	return b.String()
}

func nftQuotedTokens(tokens []string) []string {
	out := append([]string(nil), tokens...)
	n := len(out)
	if n < 2 || out[n-2] != "comment" {
		return out
	}
	mark := safeNftCommentMark(out[n-1])
	if mark == "" {
		return out[:n-2]
	}
	out[n-1] = `"` + mark + `"`
	return out
}
