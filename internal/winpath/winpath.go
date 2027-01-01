package winpath

import (
	"errors"
	"strings"
)

var reservedDeviceNames = map[string]struct{}{
	"CON": {}, "PRN": {}, "AUX": {}, "NUL": {},
	"CONIN$": {}, "CONOUT$": {},
	"COM1": {}, "COM2": {}, "COM3": {}, "COM4": {}, "COM5": {},
	"COM6": {}, "COM7": {}, "COM8": {}, "COM9": {},
	"LPT1": {}, "LPT2": {}, "LPT3": {}, "LPT4": {}, "LPT5": {},
	"LPT6": {}, "LPT7": {}, "LPT8": {}, "LPT9": {},
}

var superscriptReplacer = strings.NewReplacer("\u00b9", "1", "\u00b2", "2", "\u00b3", "3")

// ValidatePath rejects Windows UNC/device namespaces, root-relative paths,
// drive-relative paths, NTFS alternate data streams, path segments with
// trailing dots or spaces (which bypass Win32 path normalization when prefixed
// with \\?\), and DOS reserved device names (including superscript variants
// like COM¹) so a SYSTEM-privileged agent cannot be coerced into outbound
// SMB/NTLM auth, junction bypasses, or device opens.
func ValidatePath(value string, requireDriveAbs bool) error {
	if strings.ContainsRune(value, '\x00') {
		return errors.New("path contains NUL byte")
	}
	if strings.HasPrefix(value, `\\`) || strings.HasPrefix(value, "//") ||
		strings.HasPrefix(value, `/\`) || strings.HasPrefix(value, `\/`) {
		return errors.New("UNC and device paths are not allowed")
	}
	if requireDriveAbs {
		if len(value) < 3 ||
			!isASCIILetter(value[0]) ||
			value[1] != ':' || (value[2] != '\\' && value[2] != '/') {
			return errors.New("Windows path must be an absolute drive path")
		}
	} else if strings.HasPrefix(value, `\`) || strings.HasPrefix(value, "/") {
		return errors.New("Windows paths must start with a drive letter")
	}
	rest := value
	if len(value) >= 2 && value[1] == ':' {
		if !isASCIILetter(value[0]) || len(value) < 3 || (value[2] != '\\' && value[2] != '/') {
			return errors.New("Windows drive-relative paths are not allowed")
		}
		rest = value[2:]
	}
	if strings.Contains(rest, ":") {
		return errors.New("Windows alternate data streams are not allowed")
	}
	for _, seg := range strings.FieldsFunc(rest, func(r rune) bool { return r == '\\' || r == '/' }) {
		if seg != "." && seg != ".." && (strings.HasSuffix(seg, ".") || strings.HasSuffix(seg, " ")) {
			return errors.New("Windows path segments with trailing dots or spaces are not allowed")
		}
		trimmed := strings.TrimRight(seg, " .")
		if trimmed == "" {
			continue
		}
		base := trimmed
		if dot := strings.IndexByte(base, '.'); dot >= 0 {
			base = base[:dot]
		}
		base = strings.TrimRight(base, " ")
		base = superscriptReplacer.Replace(base)
		if _, reserved := reservedDeviceNames[strings.ToUpper(base)]; reserved {
			return errors.New("Windows reserved device names are not allowed")
		}
	}
	return nil
}

func isASCIILetter(b byte) bool {
	return (b >= 'a' && b <= 'z') || (b >= 'A' && b <= 'Z')
}
