package server

import (
	"testing"

	"golang.org/x/text/encoding/simplifiedchinese"
	"golang.org/x/text/encoding/unicode"
)

func TestDecodeCommandOutputKeepsUTF8(t *testing.T) {
	const text = "以太网适配器 Ethernet"
	if got := decodeCommandOutput([]byte(text)); got != text {
		t.Fatalf("utf-8 output = %q, want %q", got, text)
	}
}

func TestDecodeCommandOutputDecodesGB18030(t *testing.T) {
	const text = "以太网适配器"
	encoded, err := simplifiedchinese.GB18030.NewEncoder().Bytes([]byte(text))
	if err != nil {
		t.Fatalf("encode GB18030: %v", err)
	}
	if got := decodeCommandOutput(encoded); got != text {
		t.Fatalf("gb18030 output = %q, want %q", got, text)
	}
}

func TestDecodeCommandOutputStripsUTF8BOM(t *testing.T) {
	raw := append([]byte{0xEF, 0xBB, 0xBF}, []byte("lite-agent-ok")...)
	if got := decodeCommandOutput(raw); got != "lite-agent-ok" {
		t.Fatalf("bom output = %q", got)
	}
}

func TestDecodeCommandOutputDecodesUTF16LEWithBOM(t *testing.T) {
	const text = "以太网适配器 Ethernet\r\n"
	encoded, err := unicode.UTF16(unicode.LittleEndian, unicode.UseBOM).NewEncoder().Bytes([]byte(text))
	if err != nil {
		t.Fatalf("encode UTF-16LE with BOM: %v", err)
	}
	if got := decodeCommandOutput(encoded); got != text {
		t.Fatalf("utf-16le bom output = %q, want %q", got, text)
	}
	// Truncated odd byte tail after BOM still decodes the intact prefix cleanly.
	if got := decodeCommandOutput(encoded[:len(encoded)-1]); got != "以太网适配器 Ethernet\r" {
		t.Fatalf("odd-truncated utf-16le bom output = %q", got)
	}
}

func TestDecodeCommandOutputDecodesASCIIUTF16LEWithoutBOM(t *testing.T) {
	const text = "SERVICE_RUNNING\r\n"
	encoded, err := unicode.UTF16(unicode.LittleEndian, unicode.IgnoreBOM).NewEncoder().Bytes([]byte(text))
	if err != nil {
		t.Fatalf("encode UTF-16LE without BOM: %v", err)
	}
	if got := decodeCommandOutput(encoded); got != text {
		t.Fatalf("utf-16le no-bom output = %q, want %q", got, text)
	}
}

func TestDecodeCommandOutputDecodesMixedUTF16LEWithoutBOM(t *testing.T) {
	const text = "Status: 正常 OK\r\n"
	encoded, err := unicode.UTF16(unicode.LittleEndian, unicode.IgnoreBOM).NewEncoder().Bytes([]byte(text))
	if err != nil {
		t.Fatalf("encode mixed UTF-16LE: %v", err)
	}
	if got := decodeCommandOutput(encoded); got != text {
		t.Fatalf("mixed utf-16le no-bom output = %q, want %q", got, text)
	}
	if looksLikeUTF16LE([]byte{0x00, 0x00, 0x00, 0x00}) {
		t.Fatal("all-NUL buffer must not be classified as UTF-16LE")
	}
}

func TestLooksLikeUTF16LERejectsNulDelimitedASCIIAndUnpairedSurrogates(t *testing.T) {
	notUTF16 := []struct {
		name string
		raw  []byte
	}{
		{name: "proc cmdline", raw: []byte("/bin/sh\x00-c\x00ls\x00")},
		{name: "two nul-terminated words", raw: []byte("foo\x00bar\x00")},
		{name: "short two-char nul-delimited", raw: []byte("a\x00b\x00")},
		{name: "unpaired high surrogate mid-stream", raw: []byte{'O', 0x00, 'K', 0x00, 0x00, 0xD8, '\r', 0x00, '\n', 0x00}},
		{name: "unpaired low surrogate", raw: []byte{'O', 0x00, 'K', 0x00, 0x00, 0xDC, '\r', 0x00, '\n', 0x00}},
		{name: "trailing unpaired high surrogate", raw: []byte{'O', 0x00, 'K', 0x00, 0x00, 0xD8}},
		{name: "double high surrogate", raw: []byte{'O', 0x00, 'K', 0x00, 0x3D, 0xD8, 0x3D, 0xD8, '\n', 0x00}},
	}
	for _, tc := range notUTF16 {
		t.Run(tc.name, func(t *testing.T) {
			if looksLikeUTF16LE(tc.raw) {
				t.Fatalf("looksLikeUTF16LE(%q) = true, want false", tc.raw)
			}
		})
	}

	// Ensure NUL-delimited UTF-8 command output stays intact as UTF-8 instead of garbled UTF-16LE.
	for _, raw := range []string{"/bin/sh\x00-c\x00ls\x00", "foo\x00bar\x00", "a\x00b\x00"} {
		if got := decodeCommandOutput([]byte(raw)); got != raw {
			t.Fatalf("decodeCommandOutput(%q) = %q, want original UTF-8", raw, got)
		}
	}

	// Valid UTF-16LE with a well-formed surrogate pair still decodes cleanly.
	const emojiText = "Status: OK 😀\r\n"
	encoded, err := unicode.UTF16(unicode.LittleEndian, unicode.IgnoreBOM).NewEncoder().Bytes([]byte(emojiText))
	if err != nil {
		t.Fatalf("encode surrogate pair UTF-16LE: %v", err)
	}
	if got := decodeCommandOutput(encoded); got != emojiText {
		t.Fatalf("valid surrogate pair utf-16le output = %q, want %q", got, emojiText)
	}
}
