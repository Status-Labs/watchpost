package web

import (
	"time"

	"github.com/Status-Labs/watchpost/internal/config"
	"github.com/Status-Labs/watchpost/internal/db"
	"github.com/Status-Labs/watchpost/internal/vulns"
)

func vulnTitle(v *vulns.Detail) string {
	if s := orElse(v.Summary, ""); s != "" {
		return v.ID + ": " + s
	}
	return v.ID
}

func siteLD(cfg *config.Config) any {
	return map[string]any{
		"@context": "https://schema.org", "@type": "WebSite",
		"name": cfg.SiteName, "url": cfg.URL("/"), "description": config.Description,
	}
}

func articleLD(cfg *config.Config, id, headline string, published *time.Time, modified time.Time) any {
	ld := map[string]any{
		"@context": "https://schema.org", "@type": "TechArticle",
		"headline": headline, "identifier": id, "url": cfg.URL(config.VulnPath(id)), "dateModified": isoTime(modified),
	}
	if published != nil {
		ld["datePublished"] = isoTime(*published)
	}
	return ld
}

func vulnLD(cfg *config.Config, v *vulns.Detail) any {
	return articleLD(cfg, v.ID, vulnTitle(v), v.Published, v.Modified)
}

func kevLD(cfg *config.Config, e *db.Kev) any {
	return articleLD(cfg, e.CveID, e.CveID+": "+e.Name, &e.DateAdded, e.DateAdded)
}
