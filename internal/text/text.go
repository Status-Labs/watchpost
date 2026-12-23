// Package text cleans and escapes text from upstream advisories and users. It's
// shared by ingest (what we store) and output (pages, markdown, feeds, MCP).
package text

import (
	"regexp"
	"strings"
	"unicode"
)

var (
	// OSV IDs, CVE IDs and aliases: GHSA-xxxx-xxxx-xxxx, CVE-2026-1234, ...
	vulnID = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._:-]{0,199}$`)

	// Upstream package names and versions shown or sent to assistants as plain
	// fields must look like names and versions, not prose.
	PackageNameShape = regexp.MustCompile(`^[A-Za-z0-9@._/:+~-]{1,214}$`)
	VersionShape     = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9.+_~:!-]{0,99}$`)

	markdownSyntax = regexp.MustCompile("[\\\\`*_\\[\\]()!|<>~]")
)

func IsVulnID(s string) bool { return vulnID.MatchString(s) }

// StripUnsafe removes control characters and invisible format characters: bidi
// overrides that make text display differently from what it is ("Trojan
// Source"), zero-width characters, and Unicode tag characters, which can smuggle
// hidden instructions to an AI model. Tabs and newlines stay. Invalid UTF-8 is
// removed too, since Postgres rejects it.
func StripUnsafe(s string) string {
	s = strings.ToValidUTF8(s, "")
	return strings.Map(func(r rune) rune {
		switch {
		case r == '\t' || r == '\n' || r == '\r':
			return r
		case r < 0x20, r >= 0x7f && r <= 0x9f, unicode.Is(unicode.Cf, r), r >= 0xE0000 && r <= 0xE007F:
			return -1
		}
		return r
	}, s)
}

// OneLine strips unsafe characters and collapses whitespace.
func OneLine(s string) string {
	return strings.Join(strings.Fields(StripUnsafe(s)), " ")
}

// EscapeMarkdown makes upstream text render as plain text. Collapsing to one
// line rules out headings and lists; this rules out links, images, code spans,
// emphasis, tables and HTML.
func EscapeMarkdown(s string) string {
	return markdownSyntax.ReplaceAllString(OneLine(s), `\$0`)
}

// Truncate shortens s to at most max characters, plus an ellipsis.
func Truncate(s string, max int) string {
	n := 0
	for i := range s {
		if n == max {
			return s[:i] + "…"
		}
		n++
	}
	return s
}
