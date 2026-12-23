package vulns

import (
	"net/url"
	"testing"
)

func TestParseAndQueryRoundTrip(t *testing.T) {
	tests := []struct {
		name, in, want string
		defaults       Defaults
	}{
		{"list default is critical", "", "", ListDefaults},
		{"explicit default is dropped", "severity=critical", "", ListDefaults},
		{"all severities is kept", "severity=all", "?severity=all", ListDefaults},
		{"feed has no severity default", "severity=critical", "?severity=critical", Defaults{}},
		{"exploited has no severity default", "type=exploited", "?type=exploited", ListDefaults},
		{"repeated checkboxes join", "severity=critical&severity=high", "?severity=critical,high", ListDefaults},
		{"unknown values are dropped", "type=x&sort=y&ecosystem=npm,nope&category=databases,zzz&page=9999", "?ecosystem=npm&category=databases", ListDefaults},
		{"control characters are dropped", "q=a%00b&package=ok,b%0Ad", "?package=ok", ListDefaults},
		{"values are escaped", "q=a%26b%3Dc&page=2", "?q=a%26b%3Dc&page=2", ListDefaults},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			params, err := url.ParseQuery(tt.in)
			if err != nil {
				t.Fatal(err)
			}
			if got := Parse(params, tt.defaults).Query(tt.defaults); got != tt.want {
				t.Errorf("got %q, want %q", got, tt.want)
			}
		})
	}
}

func TestDescribe(t *testing.T) {
	f := Filter{Kind: "exploited", Categories: []string{"databases"}, Ecosystems: []string{"PyPI"}, Packages: []string{"a", "b", "c"}}
	if got, want := f.Describe(), "Known exploited · Python · Databases · 3 packages"; got != want {
		t.Errorf("got %q, want %q", got, want)
	}
}
