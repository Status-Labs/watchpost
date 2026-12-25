package text

import (
	"strings"
	"testing"
)

func TestStripUnsafe(t *testing.T) {
	in := "a\x00b\u202ec\u200bd\U000E0041e\x1b[31m\tf\ng\xff"
	if got, want := StripUnsafe(in), "abcde[31m\tf\ng"; got != want {
		t.Errorf("got %q, want %q", got, want)
	}
}

func TestEscapeMarkdown(t *testing.T) {
	got := EscapeMarkdown("# hi\n![x](http://evil) <b>`c`</b>")
	want := "# hi \\!\\[x\\]\\(http://evil\\) \\<b\\>\\`c\\`\\</b\\>"
	if got != want {
		t.Errorf("got %q, want %q", got, want)
	}
}

func TestIsVulnID(t *testing.T) {
	for id, want := range map[string]bool{
		"CVE-2026-1234": true, "GHSA-558c-9hv2-4prj": true, "": false, "a b": false,
		"../etc": false, "x\x00": false, "x\n": false, strings.Repeat("a", 201): false,
	} {
		if got := IsVulnID(id); got != want {
			t.Errorf("IsVulnID(%q) = %v", id, got)
		}
	}
}

func TestTruncate(t *testing.T) {
	if got := Truncate("héllo", 2); got != "hé…" {
		t.Errorf("got %q", got)
	}
	if got := Truncate("hé", 2); got != "hé" {
		t.Errorf("got %q", got)
	}
}
