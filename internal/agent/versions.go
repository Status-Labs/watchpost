package agent

import (
	"cmp"
	"regexp"
	"slices"
	"strconv"
	"strings"
)

var versionPart = regexp.MustCompile(`[0-9]+|[a-z]+`)

// versionParts reads the numbers in a version. Letters count below zero, so
// 1.2.0-rc1 comes before 1.2.0. It's close enough to suggest an update in any
// ecosystem, not to decide whether a version is affected: Watchpost does that.
func versionParts(v string) []int {
	v, _, _ = strings.Cut(strings.ToLower(v), "+")
	var out []int
	for _, p := range versionPart.FindAllString(strings.TrimPrefix(v, "v"), -1) {
		n, err := strconv.Atoi(p)
		if err != nil {
			n = -1
		}
		out = append(out, n)
	}
	return out
}

func part(v []int, i int) int {
	if i < len(v) {
		return v[i]
	}
	return 0
}

func compareVersions(a, b []int) int {
	for i := range max(len(a), len(b)) {
		if c := cmp.Compare(part(a, i), part(b, i)); c != 0 {
			return c
		}
	}
	return 0
}

// fixedBy reports whether an update has the fix. A fix can be listed once per
// release line, such as 1.8.5 and 1.9.2, so the closest line decides: 1.9.1
// doesn't have it.
func fixedBy(update []int, fixes []string) bool {
	best, closest := []int(nil), -1
	for _, f := range fixes {
		v, same := versionParts(f), 0
		for same < max(len(v), len(update)) && part(v, same) == part(update, same) {
			same++
		}
		if same > closest || same == closest && compareVersions(v, best) > 0 {
			best, closest = v, same
		}
	}
	return closest >= 0 && compareVersions(best, update) <= 0
}

// isRelease is false for versions with letters, such as 2.0.0-rc1 and Go's
// unreleased v0.58.1-0.20261009181718-2f1f834330b2.
func isRelease(v string) bool {
	return !slices.Contains(versionParts(v), -1) && !strings.Contains(v, "-")
}

// bestUpdate picks the fixed version that clears the most advisories, and the
// lowest such version, so the update is as small as it can be. An unreleased
// version is only for when there's no released fix at all.
func bestUpdate(installed string, fixes [][]string) (version string, clears int) {
	if version, clears = pickUpdate(installed, fixes, isRelease); version != "" {
		return version, clears
	}
	return pickUpdate(installed, fixes, func(string) bool { return true })
}

func pickUpdate(installed string, fixes [][]string, allowed func(string) bool) (version string, clears int) {
	now := versionParts(installed)
	var best []int
	for _, list := range fixes {
		for _, candidate := range list {
			v := versionParts(candidate)
			if compareVersions(v, now) <= 0 || !allowed(candidate) {
				continue
			}
			n := 0
			for _, other := range fixes {
				if fixedBy(v, other) {
					n++
				}
			}
			if n > clears || n == clears && n > 0 && compareVersions(v, best) < 0 {
				version, clears, best = candidate, n, v
			}
		}
	}
	return version, clears
}
