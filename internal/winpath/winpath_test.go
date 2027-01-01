package winpath

import "testing"

func TestValidatePathRejectsTrailingDotsAndSpaces(t *testing.T) {
	bad := []string{
		`C:\dir\j.`,
		`C:\dir\j `,
		`C:\dir\j.\file.txt`,
		`C:\dir\j \file.txt`,
		`C:/dir/j./file.txt`,
		`C:/dir/j /file.txt`,
		`C:\dir\...`,
		`C:\dir\   \file.txt`,
		`C:\dir\sub.\nested`,
	}
	for _, p := range bad {
		if err := ValidatePath(p, true); err == nil {
			t.Fatalf("ValidatePath(%q, true) = nil, want error", p)
		}
		if err := ValidatePath(p, false); err == nil {
			t.Fatalf("ValidatePath(%q, false) = nil, want error", p)
		}
	}

	good := []string{
		`C:\dir\file.txt`,
		`C:\dir\.hidden`,
		`C:\dir\.\file.txt`,
		`C:\dir\..\other\file.txt`,
		`D:/dir/a.b/c d/e.txt`,
	}
	for _, p := range good {
		if err := ValidatePath(p, true); err != nil {
			t.Fatalf("ValidatePath(%q, true) unexpected error: %v", p, err)
		}
	}
}
