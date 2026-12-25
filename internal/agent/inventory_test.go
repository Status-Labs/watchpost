package agent

import (
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

func TestReadFile(t *testing.T) {
	tests := []struct {
		name, file, text string
		want             []string
		fails            bool
	}{
		{"go.mod", "abc123-go.mod", `module example.com/app

go 1.27.4
toolchain go1.27.5

require example.com/one v1.0.0
require (
	example.com/two/v2 v2.1.0 // indirect
	example.com/old v0.1.0
	example.com/local v0.1.0
)

replace example.com/old v0.1.0 => example.com/fork v0.2.0
replace (
	example.com/local => ../local
	example.com/one v9.9.9 => example.com/other v1.0.0
)
`, []string{"Go stdlib 1.27.5", "Go example.com/one v1.0.0", "Go example.com/two/v2 v2.1.0", "Go example.com/fork v0.2.0"}, false},
		{"go.mod without a patch version", "go.mod", "module x\ngo 1.27\n", nil, false},
		{"not a go.mod", "go.mod", "404: Not Found", nil, true},
		{"Cargo.lock", "Cargo.lock", `version = 4

[[package]]
name = "app"
version = "0.1.0"

[[package]]
name = "serde"
version = "1.0.200"
source = "registry+https://github.com/rust-lang/crates.io-index"

[[package]]
name = "forked"
version = "0.3.0"
source = "git+https://github.com/x/forked#abc"
`, []string{"crates.io serde 1.0.200"}, false},
		{"empty Cargo.lock", "Cargo.lock", "", nil, true},
		{"npm v3", "package-lock.json", `{"lockfileVersion":3,"packages":{
			"":{"name":"app","version":"1.0.0"},
			"packages/ui":{"name":"ui","version":"1.0.0"},
			"node_modules/ui":{"link":true},
			"node_modules/a/node_modules/@types/node":{"version":"24.3.0"},
			"node_modules/alias":{"name":"lodash","version":"4.17.21"}}}`,
			[]string{"npm @types/node 24.3.0", "npm lodash 4.17.21"}, false},
		{"npm v1", "package-lock.json", `{"lockfileVersion":1,"dependencies":{
			"react":{"version":"18.2.0","dependencies":{"loose-envify":{"version":"1.4.0"}}},
			"local":{"version":"file:../local"}}}`,
			[]string{"npm react 18.2.0", "npm loose-envify 1.4.0"}, false},
		{"package.json", "package-lock.json", `{"dependencies":{}}`, nil, true},
		{"requirements", "requirements-prod.txt", "# pins\r\nDjango==5.0.1 # web\r\nuvicorn[standard]==0.30.0; python_version > '3'\r\n-r other.txt\r\nflask>=2\r\n",
			[]string{"PyPI Django 5.0.1", "PyPI uvicorn 0.30.0"}, false},
		{"requirements without pins", "requirements.txt", "flask>=2\n", nil, true},
		{"list", "packages.txt", "# ours\nnpm lodash 4.17.21\nGitHub Actions actions/checkout 4.0.0\n\n",
			[]string{"npm lodash 4.17.21", "GitHub Actions actions/checkout 4.0.0"}, false},
		{"list with a typo", "packages.txt", "npm lodash\n", nil, true},
		{"unknown file", "notes.md", "hello", nil, true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), tt.file)
			if err := os.WriteFile(path, []byte(tt.text), 0o600); err != nil {
				t.Fatal(err)
			}
			got, err := readFile(path)
			if (err != nil) != tt.fails {
				t.Fatalf("error = %v, want failure %v", err, tt.fails)
			}
			var names []string
			for _, p := range got {
				names = append(names, strings.Join([]string{p.Ecosystem, p.Name, p.Version}, " "))
			}
			slices.Sort(names)
			slices.Sort(tt.want)
			if !slices.Equal(names, tt.want) {
				t.Errorf("got %q, want %q", names, tt.want)
			}
		})
	}
}

// The test binary is a Go program too.
func TestReadGoProgram(t *testing.T) {
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	got, err := readFile(exe)
	if err != nil {
		t.Fatal(err)
	}
	if !slices.ContainsFunc(got, func(p Package) bool { return p.Name == "stdlib" && strings.HasPrefix(p.Version, "1.") }) {
		t.Errorf("no stdlib version in %v", got)
	}
}

func TestReadInventoryKeepsGoingAfterABadFile(t *testing.T) {
	dir := t.TempDir()
	list := filepath.Join(dir, "packages.txt")
	if err := os.WriteFile(list, []byte("npm lodash 4.17.21\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	inv, err := ReadInventory([]App{{"one", []string{filepath.Join(dir, "missing/go.mod"), list}}, {"two", []string{list}}})
	if err == nil {
		t.Error("the missing file wasn't reported")
	}
	if apps := inv[Package{"npm", "lodash", "4.17.21"}]; !slices.Equal(apps, []string{"one", "two"}) {
		t.Errorf("apps = %v", apps)
	}
}
