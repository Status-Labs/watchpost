package agent

import (
	"bytes"
	"debug/buildinfo"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
)

// Package is an installed package version, as /api/check takes it.
type Package struct {
	Ecosystem string `json:"ecosystem"`
	Name      string `json:"name"`
	Version   string `json:"version"`
}

// Inventory maps each package to the apps that use it.
type Inventory map[Package][]string

// ReadInventory reads every app's files. It returns what it could read along
// with the errors, so one bad file doesn't hide issues in the others.
func ReadInventory(apps []App) (Inventory, error) {
	inv := Inventory{}
	var errs []error
	for _, app := range apps {
		for _, file := range app.Files {
			packages, err := readFile(file)
			if err != nil {
				errs = append(errs, fmt.Errorf("%s: %w", app.Name, err))
				continue
			}
			for _, p := range packages {
				if !slices.Contains(inv[p], app.Name) {
					inv[p] = append(inv[p], app.Name)
				}
			}
		}
	}
	return inv, errors.Join(errs...)
}

var requirementsFile = regexp.MustCompile(`requirements[^/]*\.txt$`)

// readFile picks a parser by how the file name ends, so prefixes such as the
// hash in /nix/store/<hash>-go.mod are fine. Anything else must be a Go program.
func readFile(path string) ([]Package, error) {
	base := filepath.Base(path)
	var parse func(string) ([]Package, error)
	switch {
	case strings.HasSuffix(base, "package-lock.json"), strings.HasSuffix(base, "npm-shrinkwrap.json"):
		parse = parseNpmLock
	case strings.HasSuffix(base, "Cargo.lock"):
		parse = parseCargoLock
	case strings.HasSuffix(base, "go.mod"):
		parse = parseGoMod
	case requirementsFile.MatchString(base):
		parse = parseRequirements
	case strings.HasSuffix(base, "packages.txt"):
		parse = parseList
	default:
		return readGoProgram(path)
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	packages, err := parse(strings.ReplaceAll(string(raw), "\r\n", "\n"))
	if err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	return packages, nil
}

var goRelease = regexp.MustCompile(`^(?:go)?(\d+\.\d+(?:\.\d+|rc\d+|beta\d+))`)

// stdlib is Go's standard library, which has advisories of its own.
func stdlib(goVersion string) []Package {
	if m := goRelease.FindStringSubmatch(goVersion); m != nil {
		return []Package{{"Go", "stdlib", m[1]}}
	}
	return nil
}

// readGoProgram reads the module list that Go puts in every program it builds.
func readGoProgram(path string) ([]Package, error) {
	info, err := buildinfo.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("not a supported lockfile or Go program: %w", err)
	}
	out := stdlib(info.GoVersion)
	if v := info.Main.Version; v != "" && v != "(devel)" {
		out = append(out, Package{"Go", info.Main.Path, v})
	}
	for _, m := range info.Deps {
		if m.Replace != nil {
			m = m.Replace
		}
		// Modules replaced by a local folder have no version.
		if m.Version != "" && m.Version != "(devel)" {
			out = append(out, Package{"Go", m.Path, m.Version})
		}
	}
	return out, nil
}

var (
	requireLine = regexp.MustCompile(`^(\S+)\s+(v\S+)$`)
	replaceLine = regexp.MustCompile(`^(\S+)(?:\s+(v\S+))?\s+=>\s+(\S+)(?:\s+(v\S+))?$`)
)

// parseGoMod lists required modules, and the Go version from the toolchain
// line, or else the go line. That's a minimum: a built program says exactly.
func parseGoMod(text string) ([]Package, error) {
	var out, replaced []Package
	var goLine, toolchain, block string
	type replacement struct{ version, path, newVersion string }
	replacements := map[string][]replacement{}
	sawModule := false
	for line := range strings.Lines(text) {
		line, _, _ = strings.Cut(line, "//")
		line = strings.TrimSpace(line)
		if line == ")" {
			block = ""
			continue
		}
		verb, rest := block, line
		if block == "" {
			verb, rest, _ = strings.Cut(line, " ")
			rest = strings.TrimSpace(rest)
			if rest == "(" {
				block = verb
				continue
			}
		}
		switch verb {
		case "module":
			sawModule = true
		case "go":
			goLine = rest
		case "toolchain":
			toolchain = rest
		case "require":
			if m := requireLine.FindStringSubmatch(rest); m != nil {
				out = append(out, Package{"Go", m[1], m[2]})
			}
		case "replace":
			if m := replaceLine.FindStringSubmatch(rest); m != nil {
				replacements[m[1]] = append(replacements[m[1]], replacement{m[2], m[3], m[4]})
			}
		}
	}
	if !sawModule {
		return nil, errors.New("not a go.mod file")
	}
	for _, p := range out {
		keep := true
		for _, r := range replacements[p.Name] {
			if r.version == "" || r.version == p.Version {
				p.Name, p.Version = r.path, r.newVersion
				keep = r.newVersion != "" // no version: a local folder
				break
			}
		}
		if keep {
			replaced = append(replaced, p)
		}
	}
	if toolchain == "" {
		toolchain = goLine
	}
	return append(stdlib(toolchain), replaced...), nil
}

var (
	tomlName    = regexp.MustCompile(`(?m)^name\s*=\s*"([^"]+)"`)
	tomlVersion = regexp.MustCompile(`(?m)^version\s*=\s*"([^"]+)"`)
	tomlSource  = regexp.MustCompile(`(?m)^source\s*=\s*"(?:registry|sparse)\+`)
)

// parseCargoLock skips local and git packages, which aren't from crates.io.
func parseCargoLock(text string) ([]Package, error) {
	blocks := strings.Split(text, "[[package]]")
	if len(blocks) < 2 {
		return nil, errors.New("no packages found")
	}
	var out []Package
	for _, b := range blocks[1:] {
		name, version := tomlName.FindStringSubmatch(b), tomlVersion.FindStringSubmatch(b)
		if name != nil && version != nil && tomlSource.MatchString(b) {
			out = append(out, Package{"crates.io", name[1], version[1]})
		}
	}
	return out, nil
}

type npmDep struct {
	Name         string            `json:"name"`
	Version      string            `json:"version"`
	Link         bool              `json:"link"`
	Dependencies map[string]npmDep `json:"dependencies"`
}

// parseNpmLock reads v2 and v3 lockfiles ("packages", by path) and v1
// (nested "dependencies").
func parseNpmLock(text string) ([]Package, error) {
	var lock struct {
		LockfileVersion int `json:"lockfileVersion"`
		Packages        map[string]struct {
			Name    string `json:"name"`
			Version string `json:"version"`
			Link    bool   `json:"link"`
		} `json:"packages"`
		Dependencies map[string]npmDep `json:"dependencies"`
	}
	if err := json.NewDecoder(bytes.NewReader([]byte(text))).Decode(&lock); err != nil {
		return nil, err
	}
	if lock.LockfileVersion == 0 {
		return nil, errors.New("not an npm lockfile")
	}
	var out []Package
	if lock.Packages != nil {
		for path, p := range lock.Packages {
			i := strings.LastIndex(path, "node_modules/")
			// Paths outside node_modules are the project's own packages.
			if i < 0 || p.Link || p.Version == "" {
				continue
			}
			if p.Name == "" {
				p.Name = path[i+len("node_modules/"):]
			}
			out = append(out, Package{"npm", p.Name, p.Version})
		}
		return out, nil
	}
	var walk func(map[string]npmDep)
	walk = func(deps map[string]npmDep) {
		for name, d := range deps {
			// "file:…" and "git+…:…" aren't registry versions.
			if d.Version != "" && !strings.Contains(d.Version, ":") {
				out = append(out, Package{"npm", name, d.Version})
			}
			walk(d.Dependencies)
		}
	}
	walk(lock.Dependencies)
	return out, nil
}

var requirement = regexp.MustCompile(`^([A-Za-z0-9][A-Za-z0-9._-]*)(?:\[[^\]]*\])?\s*===?\s*([A-Za-z0-9.!+_-]+)`)

// parseRequirements reads exact pins ("name==1.2.3"), as `pip freeze` writes them.
func parseRequirements(text string) ([]Package, error) {
	var out []Package
	lines := 0
	for line := range strings.Lines(text) {
		line = strings.TrimSpace(line)
		if line == "" || line[0] == '#' || line[0] == '-' {
			continue
		}
		lines++
		if m := requirement.FindStringSubmatch(line); m != nil {
			out = append(out, Package{"PyPI", m[1], m[2]})
		}
	}
	if lines > 0 && len(out) == 0 {
		return nil, errors.New("no exact versions (name==1.2.3): use the output of `pip freeze`")
	}
	return out, nil
}

// parseList reads "ecosystem name version", one per line, with ecosystem names
// as OSV spells them. A bad line fails, so a typo can't hide a package.
func parseList(text string) ([]Package, error) {
	var out []Package
	n := 0
	for line := range strings.Lines(text) {
		n++
		line, _, _ = strings.Cut(line, "#")
		fields := strings.Fields(line)
		if len(fields) == 0 {
			continue
		}
		// Two words in "GitHub Actions", so count from the end.
		if len(fields) < 3 {
			return nil, fmt.Errorf("line %d: write it as: ecosystem name version", n)
		}
		last := len(fields) - 1
		out = append(out, Package{strings.Join(fields[:last-1], " "), fields[last-1], fields[last]})
	}
	return out, nil
}
