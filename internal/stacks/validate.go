package stacks

import (
	"math"
	"regexp"
	"slices"
	"strings"

	"github.com/Status-Labs/watchpost/internal/catalog"
)

// We don't trust an assistant to leave out sensitive data, so anything that
// doesn't look like a package name and version is dropped and listed back,
// never stored or logged.

const (
	maxName    = 214
	maxVersion = 100

	reasonSecret = "looks like a secret"
	reasonName   = "invalid package name"
	hidden       = "[hidden]"
)

var modulePath = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._~+-]*(/[A-Za-z0-9._~+-]+)*$`)

// Each ecosystem's package name format, loosely: tight enough to keep out
// paths, hostnames with ports, emails and prose.
var namePatterns = map[string]*regexp.Regexp{
	"npm":            regexp.MustCompile(`^(@[a-z0-9~-][a-z0-9._~-]*/)?[a-z0-9~-][a-z0-9._~-]*$`),
	"PyPI":           regexp.MustCompile(`^[A-Za-z0-9]([A-Za-z0-9._-]*[A-Za-z0-9])?$`),
	"Go":             modulePath,
	"crates.io":      regexp.MustCompile(`^[A-Za-z0-9_-]+$`),
	"Maven":          regexp.MustCompile(`^[A-Za-z0-9_.-]+:[A-Za-z0-9_.-]+$`),
	"NuGet":          regexp.MustCompile(`^[A-Za-z0-9_.-]+$`),
	"Packagist":      regexp.MustCompile(`^[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+$`),
	"RubyGems":       regexp.MustCompile(`^[A-Za-z0-9_.-]+$`),
	"Hex":            regexp.MustCompile(`^[A-Za-z0-9_]+$`),
	"Pub":            regexp.MustCompile(`^[A-Za-z0-9_]+$`),
	"GitHub Actions": regexp.MustCompile(`^[A-Za-z0-9_.-]+/[A-Za-z0-9_./-]+$`),
	"Hackage":        regexp.MustCompile(`^[A-Za-z0-9-]+$`),
	"CRAN":           regexp.MustCompile(`^[A-Za-z0-9.]+$`),
	"SwiftURL":       modulePath,
}

var (
	// A colon only as an epoch prefix ("1:2.3"), so "host:8443" isn't a version.
	versionPattern = regexp.MustCompile(`^(\d+:)?[A-Za-z0-9][A-Za-z0-9.+_~!-]*$`)
	email          = regexp.MustCompile(`[^@\s]+@[^@\s]+\.[^@\s]+`)
	ipv4           = regexp.MustCompile(`(^|[^0-9])\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}([^0-9]|$)`)
	// Hosts that only exist inside a company network. A module path on one of
	// these names the company and its internal infrastructure.
	internalHost = regexp.MustCompile(`(?i)(^|[./])(localhost|[^./]+\.(internal|intranet|corp|local|lan|home|private|localdomain|home\.arpa))(/|:|$)`)
	// Prefixes of common API keys and tokens, followed by a token-length run (so a
	// package like "disk-usage" doesn't match "sk-").
	secretPrefix = regexp.MustCompile(`(^|[^A-Za-z0-9])(ghp_|gho_|ghu_|ghs_|ghr_|github_pat_|glpat-|sk-|sk_live_|sk_test_|rk_live_|xox[abprs]-|AKIA|ASIA|AIza|wp[arkc]_|npm_|pypi-|dop_v1_|hf_)[A-Za-z0-9_-]{16,}`)
	longRun      = regexp.MustCompile(`[A-Za-z0-9+/=_-]{32,}`)
)

// Validate splits input into usable packages (deduplicated) and rejected ones.
func Validate(input []Item) (items []Item, rejected []Rejected) {
	items, rejected = []Item{}, []Rejected{}
	seen := make(map[Item]bool, len(input))
	for _, in := range input {
		reason := rejectReason(in)
		if reason == "" {
			if !seen[in] {
				seen[in] = true
				items = append(items, in)
			}
			continue
		}
		r := Rejected{cut(in.Ecosystem, 40), cut(in.Name, 80), cut(in.Version, 40), reason}
		if reason == reasonSecret {
			// Don't echo it back.
			r.Name, r.Version = hidden, hidden
		}
		rejected = append(rejected, r)
	}
	return items, rejected
}

func rejectReason(in Item) string {
	name, version := in.Name, in.Version
	switch {
	case !catalog.IsEcosystem(in.Ecosystem):
		return "unsupported ecosystem"
	case nameLooksSecret(in.Ecosystem, name) || looksSecret(version):
		return reasonSecret
	case name == "" || len(name) > maxName:
		return reasonName
	case len(version) > maxVersion || !versionPattern.MatchString(version):
		return "invalid version"
	case strings.Contains(name, "://") || strings.Contains(name, `\`) || strings.Contains(name, "..") || strings.ContainsRune("/~.", rune(name[0])):
		return "looks like a path or URL"
	case email.MatchString(name):
		return "looks like an email address"
	case ipv4.MatchString(name):
		return "looks like an IP address"
	case internalHost.MatchString(name):
		return "looks like an internal hostname"
	case !namePatterns[in.Ecosystem].MatchString(name):
		return reasonName
	}
	return ""
}

// nameLooksSecret checks Go and Swift names one path segment at a time: a long
// path such as github.com/aws/aws-sdk-go-v2/credentials looks random as a whole.
func nameLooksSecret(ecosystem, name string) bool {
	if ecosystem != "Go" && ecosystem != "SwiftURL" {
		return looksSecret(name)
	}
	return secretPrefix.MatchString(name) || slices.ContainsFunc(strings.Split(name, "/"), looksSecret)
}

// looksSecret spots known key prefixes and long random-looking runs.
func looksSecret(s string) bool {
	if secretPrefix.MatchString(s) {
		return true
	}
	for _, run := range longRun.FindAllString(s, -1) {
		if strings.ContainsAny(run, "0123456789") && strings.ContainsFunc(run, isLetter) && entropy(run) >= 4 {
			return true
		}
	}
	return false
}

func isLetter(r rune) bool { return r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' }

// entropy is in bits per character, for ASCII text.
func entropy(s string) (bits float64) {
	var counts [256]int
	for i := range len(s) {
		counts[s[i]]++
	}
	for _, n := range counts {
		if n > 0 {
			p := float64(n) / float64(len(s))
			bits -= p * math.Log2(p)
		}
	}
	return bits
}

// cut returns at most the first n characters.
func cut(s string, n int) string {
	for i := range s {
		if n == 0 {
			return s[:i]
		}
		n--
	}
	return s
}
