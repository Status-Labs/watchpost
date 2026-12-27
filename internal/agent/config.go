// Package agent checks what's installed on a machine against Watchpost and
// posts new issues to chat. It runs on the user's own machine, so it may call
// addresses from its config; the Watchpost server never does.
package agent

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strings"
)

type Config struct {
	WatchpostURL string `json:"watchpost_url"`
	// Lowest severity to post. Unknown severities and known exploited
	// vulnerabilities are always posted.
	MinSeverity string `json:"min_severity"`
	// Advisory IDs or CVEs to never post.
	Ignore []string `json:"ignore"`
	Apps   []App    `json:"apps"`
	// Software without version data, matched by name against known exploited CVEs.
	WatchNames   []string      `json:"watch_names"`
	StateFile    string        `json:"state_file"`
	Destinations []Destination `json:"destinations"`
	// "direct" posts what Watchpost finds. "ai" also has a model explain it.
	Mode string `json:"mode"`
	AI   *AI    `json:"ai"`
	// A day and time, such as "monday 09:00", to post everything still open.
	WeeklySummary string `json:"weekly_summary"`

	weekly *weekly
}

// App is a name shown in messages and the files that say what it's made of.
type App struct {
	Name  string   `json:"name"`
	Files []string `json:"files"`
}

// Destination secrets are named here and read when sending, never written here.
type Destination struct {
	Type string `json:"type"`
	// Tells destinations apart in logs and saved state. Defaults to the type.
	Name string `json:"name"`

	// Meown
	Server    string `json:"server"`
	ChannelID int64  `json:"channel_id"`
	TokenEnv  string `json:"token_env"`
	TokenFile string `json:"token_file"`

	// Slack and webhook
	URLEnv  string `json:"url_env"`
	URLFile string `json:"url_file"`

	// Webhook
	URL        string `json:"url"`
	SecretEnv  string `json:"secret_env"`
	SecretFile string `json:"secret_file"`
}

var severities = []string{"critical", "high", "medium", "low"}

func LoadConfig(path string) (*Config, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	c, err := parseConfig(raw)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	return c, nil
}

func parseConfig(raw []byte) (*Config, error) {
	c := &Config{WatchpostURL: "https://watchpost.now", MinSeverity: "medium", Mode: "direct"}
	d := json.NewDecoder(bytes.NewReader(raw))
	// A misspelled setting should fail, not be quietly ignored.
	d.DisallowUnknownFields()
	if err := d.Decode(c); err != nil {
		return nil, err
	}
	if err := d.Decode(new(any)); !errors.Is(err, io.EOF) {
		return nil, errors.New("unexpected text after the settings")
	}
	c.WatchpostURL = strings.TrimRight(c.WatchpostURL, "/")
	if err := checkURL(c.WatchpostURL); err != nil {
		return nil, fmt.Errorf("watchpost_url: %w", err)
	}
	if !slices.Contains(severities, c.MinSeverity) {
		return nil, fmt.Errorf("min_severity must be one of %s", strings.Join(severities, ", "))
	}
	if len(c.Apps)+len(c.WatchNames) == 0 {
		return nil, errors.New("nothing to check: add apps or watch_names")
	}
	seen := map[string]bool{}
	for _, a := range c.Apps {
		if a.Name == "" || len(a.Files) == 0 {
			return nil, errors.New("every app needs a name and files")
		}
		if seen[a.Name] {
			return nil, fmt.Errorf("two apps are named %q", a.Name)
		}
		seen[a.Name] = true
	}
	for _, n := range c.WatchNames {
		if len(strings.TrimSpace(n)) < 3 {
			return nil, fmt.Errorf("watch_names: %q is too short to match by name", n)
		}
	}
	if len(c.Destinations) == 0 {
		return nil, errors.New("add at least one destination")
	}
	names := map[string]bool{}
	for i := range c.Destinations {
		d := &c.Destinations[i]
		if d.Name == "" {
			d.Name = d.Type
		}
		if err := d.validate(); err != nil {
			return nil, fmt.Errorf("destination %q: %w", d.Name, err)
		}
		if names[d.Name] {
			return nil, fmt.Errorf("two destinations are named %q: give each a name", d.Name)
		}
		names[d.Name] = true
	}
	switch {
	case c.Mode != "direct" && c.Mode != "ai":
		return nil, errors.New(`mode must be "direct" or "ai"`)
	case c.Mode == "ai" && c.AI == nil:
		return nil, errors.New("ai mode needs the ai settings")
	case c.AI != nil:
		if err := c.AI.validate(); err != nil {
			return nil, fmt.Errorf("ai: %w", err)
		}
	}
	if c.WeeklySummary != "" {
		w, err := parseWeekly(c.WeeklySummary)
		if err != nil {
			return nil, fmt.Errorf("weekly_summary: %w", err)
		}
		c.weekly = w
	}
	if c.StateFile == "" {
		c.StateFile = defaultStateFile()
	}
	return c, nil
}

func (d *Destination) validate() error {
	switch d.Type {
	case "meown":
		d.Server = strings.TrimRight(d.Server, "/")
		if err := checkURL(d.Server); err != nil {
			return fmt.Errorf("server: %w", err)
		}
		if d.ChannelID <= 0 {
			return errors.New("channel_id is missing (`meown ls` shows it)")
		}
		if d.TokenEnv == "" && d.TokenFile == "" {
			return errors.New("set token_env or token_file")
		}
	case "slack":
		if d.URL != "" {
			return errors.New("a Slack webhook URL is a secret: use url_env or url_file")
		}
		if d.URLEnv == "" && d.URLFile == "" {
			return errors.New("set url_env or url_file")
		}
	case "webhook":
		if d.URL == "" && d.URLEnv == "" && d.URLFile == "" {
			return errors.New("set url, url_env or url_file")
		}
		if d.URL != "" {
			if err := checkURL(d.URL); err != nil {
				return fmt.Errorf("url: %w", err)
			}
		}
	default:
		return errors.New(`type must be "meown", "slack" or "webhook"`)
	}
	return nil
}

// checkURL requires HTTPS, except to this machine: requests carry tokens and
// lists of installed software. Errors never quote the URL, which can be a secret.
func checkURL(s string) error {
	u, err := url.Parse(s)
	if err != nil || u.Host == "" {
		return errors.New("not a full URL")
	}
	if u.Scheme == "https" {
		return nil
	}
	ip, err := netip.ParseAddr(u.Hostname())
	if u.Scheme == "http" && (u.Hostname() == "localhost" || err == nil && ip.IsLoopback()) {
		return nil
	}
	return errors.New("must start with https:// (http:// only works for this machine)")
}

// secret reads a value from an environment variable or a file.
func secret(env, file string) (string, error) {
	if env != "" {
		if v := strings.TrimSpace(os.Getenv(env)); v != "" {
			return v, nil
		}
		return "", fmt.Errorf("environment variable %s is empty", env)
	}
	raw, err := os.ReadFile(file)
	if err != nil {
		return "", err
	}
	if v := strings.TrimSpace(string(raw)); v != "" {
		return v, nil
	}
	return "", fmt.Errorf("%s is empty", file)
}

// defaultStateFile uses systemd's StateDirectory when there is one.
func defaultStateFile() string {
	if dir := os.Getenv("STATE_DIRECTORY"); dir != "" {
		return filepath.Join(dir, "state.json")
	}
	dir := os.Getenv("XDG_STATE_HOME")
	if dir == "" {
		home, _ := os.UserHomeDir()
		dir = filepath.Join(home, ".local", "state")
	}
	return filepath.Join(dir, "watchpost-agent", "state.json")
}

// secretNames are the environment variables that hold this agent's secrets.
func (c *Config) secretNames() []string {
	var names []string
	for _, d := range c.Destinations {
		names = append(names, d.TokenEnv, d.URLEnv, d.SecretEnv)
	}
	return names
}
