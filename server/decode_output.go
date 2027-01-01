package server

import (
	"bytes"
	"unicode/utf8"

	"golang.org/x/text/encoding/simplifiedchinese"
	"golang.org/x/text/encoding/unicode"
)

func decodeCommandOutput(raw []byte) string {
	raw = bytes.TrimPrefix(raw, []byte{0xEF, 0xBB, 0xBF})
	if len(raw) == 0 {
		return ""
	}
	if len(raw) >= 2 && raw[0] == 0xFF && raw[1] == 0xFE {
		body := raw[2:]
		if len(body)%2 == 1 {
			body = body[:len(body)-1]
		}
		if len(body) == 0 {
			return ""
		}
		if decoded, err := unicode.UTF16(unicode.LittleEndian, unicode.IgnoreBOM).NewDecoder().Bytes(body); err == nil && utf8.Valid(decoded) {
			return string(decoded)
		}
	}
	if looksLikeUTF16LE(raw) {
		if decoded, err := unicode.UTF16(unicode.LittleEndian, unicode.IgnoreBOM).NewDecoder().Bytes(raw); err == nil && utf8.Valid(decoded) {
			return string(decoded)
		}
	}
	if utf8.Valid(raw) {
		return string(raw)
	}
	if decoded, err := simplifiedchinese.GB18030.NewDecoder().Bytes(raw); err == nil && utf8.Valid(decoded) {
		return string(decoded)
	}
	return string(raw)
}

func looksLikeUTF16LE(raw []byte) bool {
	if len(raw) < 6 || len(raw)%2 != 0 {
		return false
	}
	pairs := len(raw) / 2
	nulHi := 0
	nulLo := 0
	prevNulHi := false
	hasAdjacentNulHi := false
	pendingHighSurrogate := false
	for i := 0; i < len(raw); i += 2 {
		lo, hi := raw[i], raw[i+1]
		if lo == 0 && hi == 0 {
			return false
		}
		u := uint16(lo) | uint16(hi)<<8
		if u >= 0xD800 && u <= 0xDBFF {
			if pendingHighSurrogate {
				return false
			}
			pendingHighSurrogate = true
			prevNulHi = false
			continue
		}
		if u >= 0xDC00 && u <= 0xDFFF {
			if !pendingHighSurrogate {
				return false
			}
			pendingHighSurrogate = false
			prevNulHi = false
			continue
		}
		if pendingHighSurrogate {
			return false
		}
		if hi == 0 {
			if lo == '\t' || lo == '\n' || lo == '\r' || (lo >= 0x20 && lo <= 0x7E) {
				nulHi++
				if prevNulHi {
					hasAdjacentNulHi = true
				}
				prevNulHi = true
			} else {
				return false
			}
		} else {
			prevNulHi = false
			if lo == 0 {
				nulLo++
			}
		}
	}
	if pendingHighSurrogate {
		return false
	}
	if nulHi < 2 || !hasAdjacentNulHi {
		return false
	}
	if nulHi*2 < pairs {
		return false
	}
	if nulLo > 0 && nulHi < nulLo*4 {
		return false
	}
	return true
}
