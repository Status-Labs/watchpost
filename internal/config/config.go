// Package config reads deployment settings from the environment. Nothing in the
// code is specific to one deployment.
package config

import (
	"errors"
	"net/url"
	"os"
	"strings"
)

type Config struct {
	Addr string
	// DatabaseURL may point at a pooler; MigrateURL must be a direct connection.
	DatabaseURL string
	MigrateURL  string
	SiteName    string
	SourceURL   string
	CronSecret  string
	// Scheduler runs the sync jobs inside the server. Turn it off when an outside
	// scheduler calls /api/cron/* instead.
	Scheduler bool
	site      *url.URL
}

const (
	Description    = "Public CVE and vulnerability data, with alerts for the packages in your stack."
	OSVAttribution = "Vulnerability data from OSV.dev, licensed under CC BY 4.0."
	KEVCatalogURL  = "https://www.cisa.gov/known-exploited-vulnerabilities-catalog"
)

func Load() (*Config, error) {
	c := &Config{
		Addr:        env("ADDR", ":3000"),
		DatabaseURL: os.Getenv("DATABASE_URL"),
		SiteName:    env("SITE_NAME", "Watchpost"),
		SourceURL:   env("SOURCE_URL", "https://github.com/Status-Labs/watchpost"),
		CronSecret:  os.Getenv("CRON_SECRET"),
		Scheduler:   env("SCHEDULER", "on") != "off",
	}
	c.MigrateURL = env("DATABASE_URL_UNPOOLED", c.DatabaseURL)
	site, err := ParseSite(env("SITE_URL", "http://localhost:3000"))
	if err != nil {
		return nil, err
	}
	c.site = site
	return c, nil
}

// ForSite returns a minimal config, for tests.
func ForSite(siteURL string) *Config {
	site, err := ParseSite(siteURL)
	if err != nil {
		panic(err)
	}
	return &Config{SiteName: "Watchpost", SourceURL: "https://github.com/Status-Labs/watchpost", site: site}
}

func ParseSite(raw string) (*url.URL, error) {
	u, err := url.Parse(raw)
	if err != nil || u.Host == "" || (u.Scheme != "http" && u.Scheme != "https") {
		return nil, errors.New("SITE_URL must be an http(s) URL")
	}
	return &url.URL{Scheme: u.Scheme, Host: u.Host}, nil
}

// URL makes an absolute URL from a path starting with "/".
func (c *Config) URL(path string) string { return c.Origin() + path }

// Origin is the site's scheme and host, with no trailing slash.
func (c *Config) Origin() string { return c.site.String() }

func (c *Config) HTTPS() bool { return c.site.Scheme == "https" }

func VulnPath(id string) string { return "/vulns/" + url.PathEscape(id) }

func env(name, fallback string) string {
	if v := strings.TrimSpace(os.Getenv(name)); v != "" {
		return v
	}
	return fallback
}
