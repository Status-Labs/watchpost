package vulns

import (
	"fmt"
	"net/url"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/Status-Labs/watchpost/internal/catalog"
)

// Severities, worst first.
var Severities = []string{"critical", "high", "medium", "low"}

// Option is a value and its label, in display order.
type Option struct{ Value, Label string }

var Sorts = []Option{
	{"newest", "Newest"},
	{"severity", "Worst first"},
	{"updated", "Recently updated"},
}

var Kinds = []Option{
	{"advisories", "CVEs and advisories"},
	{"exploited", "Known exploited (CISA KEV)"},
	{"packages", "Package advisories only"},
	{"malware", "Malicious packages"},
	{"all", "Everything"},
}

const (
	PageSize       = 50
	MaxPage        = 100
	MaxQueryLength = 100
	MaxPackages    = 20
	all            = "all"
)

// Filter selects advisories. Empty fields don't filter; an empty Kind means "all".
type Filter struct {
	Ecosystems []string
	Packages   []string
	Categories []string
	Severities []string
	// Free text: an advisory or CVE ID, part of a package name, or a word in the summary.
	Query          string
	PublishedSince time.Time
	Kind           string
}

// View is a filtered, sorted page of the list, as described by a URL.
type View struct {
	Filter Filter
	Sort   string
	Page   int
}

// Defaults say what a URL without a given parameter means.
type Defaults struct{ Severities []string }

// ListDefaults: the list page opens on critical advisories. The feed has no
// severity default (use Defaults{}).
var ListDefaults = Defaults{Severities: []string{"critical"}}

// CISA publishes no severity scores, so a default would hide most of the
// exploited list.
func (d Defaults) severities(kind string) []string {
	if kind == "exploited" {
		return nil
	}
	return d.Severities
}

var (
	packageName = regexp.MustCompile(`^[^\x00-\x1f\x7f\s]+$`)
	queryText   = regexp.MustCompile(`^[^\x00-\x1f\x7f]+$`)
)

// Parse reads filters from a query string. Invalid values are dropped rather
// than rejected, so a bad link still works. A list can be comma-separated or a
// repeated parameter, which is how checkboxes submit without JavaScript.
func Parse(params url.Values, defaults Defaults) View {
	v := View{Sort: oneOf(Sorts, params.Get("sort"), "newest"), Page: 1}
	f := &v.Filter
	f.Kind = oneOf(Kinds, params.Get("type"), "advisories")
	f.Ecosystems = list(params["ecosystem"], catalog.IsEcosystem, len(catalog.Languages))
	f.Categories = list(params["category"], catalog.IsCategory, 20)
	f.Packages = list(params["package"], func(s string) bool { return len(s) <= 214 && utf8.ValidString(s) && packageName.MatchString(s) }, MaxPackages)
	if q := strings.TrimSpace(params.Get("q")); utf8.ValidString(q) && utf8.RuneCountInString(q) <= MaxQueryLength && queryText.MatchString(q) {
		f.Query = q
	}
	if strings.TrimSpace(strings.Join(params["severity"], ",")) != all {
		f.Severities = list(params["severity"], IsSeverity, len(Severities))
		if f.Severities == nil {
			f.Severities = defaults.severities(f.Kind)
		}
	}
	if n, err := strconv.Atoi(params.Get("page")); err == nil && n >= 1 && n <= MaxPage {
		v.Page = n
	}
	return v
}

func IsSeverity(s string) bool { return slices.Contains(Severities, s) }

func oneOf(options []Option, value, fallback string) string {
	if slices.ContainsFunc(options, func(o Option) bool { return o.Value == value }) {
		return value
	}
	return fallback
}

func list(values []string, keep func(string) bool, max int) []string {
	var out []string
	for s := range strings.SplitSeq(strings.Join(values, ","), ",") {
		s = strings.TrimSpace(s)
		if s != "" && len(out) < max && keep(s) && !slices.Contains(out, s) {
			out = append(out, s)
		}
	}
	return out
}

// Query is the shortest query string for the view, with its leading "?", or "".
// Values equal to the defaults are left out, so shared links stay short.
func (v View) Query(defaults Defaults) string {
	f := v.Filter
	var parts []string
	add := func(name, value string) {
		if value != "" {
			// Commas are valid in a query string and keep lists readable.
			parts = append(parts, name+"="+strings.ReplaceAll(url.QueryEscape(value), "%2C", ","))
		}
	}
	if f.Kind != "advisories" {
		add("type", f.Kind)
	}
	add("ecosystem", strings.Join(f.Ecosystems, ","))
	add("category", strings.Join(f.Categories, ","))
	add("package", strings.Join(f.Packages, ","))
	add("q", f.Query)
	if s := severityParam(f.Severities); s != severityParam(defaults.severities(f.Kind)) {
		add("severity", s)
	}
	if v.Sort != "newest" {
		add("sort", v.Sort)
	}
	if v.Page > 1 {
		add("page", strconv.Itoa(v.Page))
	}
	if len(parts) == 0 {
		return ""
	}
	return "?" + strings.Join(parts, "&")
}

func severityParam(severities []string) string {
	if len(severities) == 0 {
		return all
	}
	return strings.Join(severities, ",")
}

// Describe is a short title for a filter, like "Known exploited · Databases · Python".
func (f Filter) Describe() string {
	names := func(values []string, noun string, label func(string) string) string {
		if len(values) > 2 {
			return fmt.Sprintf("%d %s", len(values), noun)
		}
		labels := make([]string, len(values))
		for i, v := range values {
			labels[i] = label(v)
		}
		return strings.Join(labels, ", ")
	}
	same := func(s string) string { return s }
	severities := make([]string, len(f.Severities))
	for i, s := range f.Severities {
		severities[i] = strings.ToUpper(s[:1]) + s[1:]
	}
	query := ""
	if f.Query != "" {
		query = "“" + f.Query + "”"
	}
	parts := []string{
		map[string]string{"exploited": "Known exploited", "packages": "Package advisories", "malware": "Malicious packages"}[f.Kind],
		strings.Join(severities, ", "),
		names(f.Ecosystems, "languages", catalog.LanguageName),
		names(f.Categories, "categories", func(id string) string { c, _ := catalog.CategoryByID(id); return c.Label }),
		names(f.Packages, "packages", same),
		query,
	}
	return strings.Join(slices.DeleteFunc(parts, func(s string) bool { return s == "" }), " · ")
}
