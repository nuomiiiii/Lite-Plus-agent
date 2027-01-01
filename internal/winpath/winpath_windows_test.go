//go:build windows

package winpath

import (
	"encoding/binary"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"unicode/utf16"

	"golang.org/x/sys/windows"
)

func createTestJunction(t *testing.T, linkDir, targetDir string) {
	t.Helper()
	if err := os.MkdirAll(linkDir, 0o755); err != nil {
		t.Fatalf("mkdir junction dir: %v", err)
	}
	openPath := linkDir
	if len(openPath) >= 248 && !strings.HasPrefix(openPath, `\\?\`) {
		openPath = `\\?\` + openPath
	}
	ptr, err := windows.UTF16PtrFromString(openPath)
	if err != nil {
		t.Fatalf("UTF16PtrFromString: %v", err)
	}
	handle, err := windows.CreateFile(
		ptr,
		windows.GENERIC_WRITE,
		0,
		nil,
		windows.OPEN_EXISTING,
		windows.FILE_FLAG_BACKUP_SEMANTICS|windows.FILE_FLAG_OPEN_REPARSE_POINT,
		0,
	)
	if err != nil {
		t.Fatalf("CreateFile(%q): %v", openPath, err)
	}
	defer windows.CloseHandle(handle)

	substName := `\??\` + filepath.Clean(targetDir)
	printName := filepath.Clean(targetDir)
	substUTF16 := utf16.Encode([]rune(substName))
	printUTF16 := utf16.Encode([]rune(printName))

	substByteLen := len(substUTF16) * 2
	printByteLen := len(printUTF16) * 2
	reparseDataLen := 8 + substByteLen + 2 + printByteLen + 2
	buf := make([]byte, 8+reparseDataLen)

	binary.LittleEndian.PutUint32(buf[0:4], 0xA0000003) // IO_REPARSE_TAG_MOUNT_POINT
	binary.LittleEndian.PutUint16(buf[4:6], uint16(reparseDataLen))
	binary.LittleEndian.PutUint16(buf[6:8], 0)
	binary.LittleEndian.PutUint16(buf[8:10], 0)                       // SubstituteNameOffset
	binary.LittleEndian.PutUint16(buf[10:12], uint16(substByteLen))   // SubstituteNameLength
	binary.LittleEndian.PutUint16(buf[12:14], uint16(substByteLen+2)) // PrintNameOffset
	binary.LittleEndian.PutUint16(buf[14:16], uint16(printByteLen))   // PrintNameLength

	off := 16
	for _, u := range substUTF16 {
		binary.LittleEndian.PutUint16(buf[off:off+2], u)
		off += 2
	}
	off += 2 // NUL terminator
	for _, u := range printUTF16 {
		binary.LittleEndian.PutUint16(buf[off:off+2], u)
		off += 2
	}

	var returned uint32
	if err := windows.DeviceIoControl(
		handle,
		windows.FSCTL_SET_REPARSE_POINT,
		&buf[0],
		uint32(len(buf)),
		nil,
		0,
		&returned,
		nil,
	); err != nil {
		t.Fatalf("FSCTL_SET_REPARSE_POINT(%q): %v", linkDir, err)
	}
	t.Cleanup(func() {
		_ = os.Remove(linkDir)
	})
}

func TestRejectReparsePointsBeyondMaxPath(t *testing.T) {
	base := t.TempDir()
	target := filepath.Join(base, "real-target")
	if err := os.MkdirAll(target, 0o755); err != nil {
		t.Fatal(err)
	}

	// Build a directory hierarchy deep enough that the junction itself sits at >= 260 chars.
	deep := base
	seg := strings.Repeat("d", 40)
	for len(deep) < 255 {
		deep = filepath.Join(deep, seg)
	}
	if err := os.MkdirAll(deep, 0o755); err != nil {
		t.Fatal(err)
	}

	normalLongDir := filepath.Join(deep, "normal-leaf")
	if err := os.MkdirAll(normalLongDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if len(normalLongDir) < 260 {
		t.Fatalf("expected normalLongDir len >= 260, got %d (%q)", len(normalLongDir), normalLongDir)
	}
	normalLongFile := filepath.Join(normalLongDir, "file.txt")
	if err := RejectReparsePoints(normalLongDir, true); err != nil {
		t.Fatalf("normal long directory should be allowed, got: %v", err)
	}
	if err := RejectReparsePoints(normalLongFile, false); err != nil {
		t.Fatalf("file under normal long directory should be allowed, got: %v", err)
	}
	if err := RejectReparsePoints(normalLongFile, true); err != nil {
		t.Fatalf("non-existent file under normal long directory should be allowed, got: %v", err)
	}

	longJunction := filepath.Join(deep, "junction-leaf")
	if len(longJunction) < 260 {
		t.Fatalf("expected longJunction len >= 260, got %d (%q)", len(longJunction), longJunction)
	}
	createTestJunction(t, longJunction, target)

	if err := RejectReparsePoints(longJunction, true); err == nil {
		t.Fatalf("RejectReparsePoints(%q, true) = nil, want reparse-point rejection", longJunction)
	}
	childViaJunction := filepath.Join(longJunction, "nested.txt")
	if err := RejectReparsePoints(childViaJunction, false); err == nil {
		t.Fatalf("RejectReparsePoints(%q, false) = nil, want reparse-point rejection", childViaJunction)
	}
}
