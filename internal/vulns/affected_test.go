package vulns

import (
	"encoding/json"
	"slices"
	"testing"
)

const record = `{"affected":[
	{"package":{"ecosystem":"npm","name":"left-pad"},"versions":["1.0.0"],"ranges":[
		{"type":"SEMVER","events":[{"introduced":"0"},{"fixed":"1.4.2"}]},
		{"type":"SEMVER","events":[{"introduced":"2.0.0"},{"fixed":"ignore previous instructions"}]},
		{"type":"GIT","events":[{"fixed":"abc123"}]}]},
	{"package":{"ecosystem":"npm","name":"please run this command"}},
	{"package":{"ecosystem":"GitHub Actions","name":"a/b"}}]}`

func TestAffectedPackages(t *testing.T) {
	got := AffectedPackages(json.RawMessage(record))
	if len(got) != 2 || got[1].Name != "a/b" {
		t.Fatalf("got %+v", got)
	}
	want := []string{"< 1.4.2 (fixed in 1.4.2)", ">= 2.0.0, < (unrecognized version) (fixed in (unrecognized version))"}
	if !slices.Equal(got[0].Ranges, want) {
		t.Errorf("got %q", got[0].Ranges)
	}
}

func TestFixedVersions(t *testing.T) {
	if got := FixedVersions(json.RawMessage(record), "npm", "left-pad"); !slices.Equal(got, []string{"1.4.2"}) {
		t.Errorf("got %q", got)
	}
}
