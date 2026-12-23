// Package catalog lists the package ecosystems we sync and the categories used
// for filtering.
package catalog

import (
	"regexp"
	"slices"
	"strings"
)

type Language struct{ Ecosystem, Label string }

// Languages are the ecosystems we sync from OSV, labeled by the language people
// know them by.
var Languages = []Language{
	{"npm", "JavaScript / TypeScript (npm)"},
	{"PyPI", "Python (PyPI)"},
	{"Go", "Go"},
	{"crates.io", "Rust (crates.io)"},
	{"Maven", "Java / Kotlin (Maven)"},
	{"NuGet", ".NET (NuGet)"},
	{"Packagist", "PHP (Packagist)"},
	{"RubyGems", "Ruby (RubyGems)"},
	{"Hex", "Elixir / Erlang (Hex)"},
	{"Pub", "Dart / Flutter (Pub)"},
	{"SwiftURL", "Swift"},
	{"Hackage", "Haskell (Hackage)"},
	{"CRAN", "R (CRAN)"},
	{"GitHub Actions", "GitHub Actions"},
}

func IsEcosystem(s string) bool {
	return slices.ContainsFunc(Languages, func(l Language) bool { return l.Ecosystem == s })
}

// LanguageName is the short name for an ecosystem: "Python" for PyPI.
func LanguageName(ecosystem string) string {
	for _, l := range Languages {
		if l.Ecosystem == ecosystem {
			name, _, _ := strings.Cut(l.Label, " (")
			return name
		}
	}
	return ecosystem
}

// Category groups packages and products by what they do. Upstream data has no
// categories, so these match by name: package names for OSV advisories, and
// vendor and product for CISA KEV entries. They're a best guess, applied at
// query time, so the rules can change without re-syncing.
//
// A keyword matches a whole segment of a name, split on anything that isn't a
// letter or digit: "redis" matches "redis-py" but not "ioredis".
type Category struct {
	ID       string
	Label    string
	Keywords []string
	// Every advisory in these ecosystems belongs to the category.
	Ecosystems []string
}

var Categories = []Category{
	{
		ID:    "databases",
		Label: "Databases",
		Keywords: []string{
			"database", "databases", "sql", "mysql", "mysql2", "mysqlclient", "pymysql", "mariadb", "postgres",
			"postgresql", "pg", "pgx", "pq", "psycopg", "psycopg2", "asyncpg", "npgsql", "sqlite", "sqlite3", "rusqlite",
			"mongodb", "mongo", "mongoose", "pymongo", "mongoid", "redis", "ioredis", "predis", "jedis", "lettuce",
			"memcached", "cassandra", "elasticsearch", "opensearch", "clickhouse", "duckdb", "influxdb", "couchdb",
			"neo4j", "db2", "sqlalchemy", "sequelize", "typeorm", "prisma", "knex", "drizzle", "gorm", "sqlx", "diesel",
			"hibernate", "mybatis", "doctrine", "activerecord", "dapper", "entityframeworkcore", "h2database",
			"cockroachdb", "tidb", "vitess", "etcd", "chromadb", "qdrant", "weaviate", "pinecone", "milvus", "lancedb",
		},
	},
	{
		ID:    "web",
		Label: "Web frameworks & servers",
		Keywords: []string{
			"express", "next", "react", "vue", "nuxt", "angular", "svelte", "sveltekit", "remix", "astro", "koa",
			"fastify", "hapi", "nestjs", "django", "flask", "fastapi", "starlette", "tornado", "aiohttp", "werkzeug",
			"jinja2", "gin", "echo", "fiber", "gorilla", "actix", "axum", "rocket", "hyper", "warp", "spring",
			"springframework", "struts", "tomcat", "jetty", "undertow", "netty", "weblogic", "websphere", "jboss",
			"wildfly", "rails", "rack", "sinatra", "puma", "laravel", "symfony", "drupal", "wordpress", "joomla",
			"aspnetcore", "phoenix", "httpd", "nginx", "caddy", "iis", "liferay", "http", "coldfusion", "craft", "cms",
			"dotnetnuke", "dnn", "fusion middleware", "crushftp", "ofbiz", "vite", "webpack", "axios", "undici",
			"requests", "urllib3", "httpx", "guzzle",
		},
	},
	{
		ID:    "infrastructure",
		Label: "Infrastructure & DevOps",
		Keywords: []string{
			"kubernetes", "k8s", "docker", "moby", "containerd", "runc", "podman", "helm", "hashicorp", "terraform",
			"vault", "consul", "nomad", "ansible", "jenkins", "argo", "argoproj", "fluxcd", "prometheus", "grafana",
			"traefik", "istio", "envoy", "envoyproxy", "minio", "kafka", "rabbitmq", "nats", "activemq", "opentelemetry",
			"gitlab", "gitea", "bitbucket", "teamcity", "atlassian", "confluence", "jira", "vmware", "vcenter", "esxi",
			"openstack", "proxmox", "veeam", "solarwinds", "zabbix", "nagios", "pulumi", "boto3", "botocore", "awscli",
			"azure", "kubectl", "ingress", "log4j", "artifactory", "jfrog", "manageengine", "screenconnect", "connectwise",
			"simplehelp", "kaseya", "n-central", "omi",
		},
		Ecosystems: []string{"GitHub Actions"},
	},
	{
		ID:    "ai",
		Label: "AI & ML",
		Keywords: []string{
			"tensorflow", "torch", "pytorch", "keras", "transformers", "diffusers", "huggingface", "langchain",
			"langgraph", "llama", "openai", "anthropic", "vllm", "ollama", "gradio", "streamlit", "mlflow", "ray",
			"jupyter", "jupyterlab", "notebook", "onnx", "scikit", "sklearn", "numpy", "pandas", "comfyui", "litellm",
			"bentoml", "mcp", "langflow",
		},
	},
	{
		ID:    "auth",
		Label: "Auth & crypto",
		Keywords: []string{
			"openssl", "boringssl", "libressl", "openssh", "ssh", "libssh", "paramiko", "jsonwebtoken", "jwt", "pyjwt",
			"jose", "passport", "oauth", "oauth2", "oidc", "openid", "saml", "ldap", "kerberos", "bcrypt", "argon2",
			"crypto", "cryptography", "pycryptodome", "rustls", "ring", "bouncycastle", "bcprov", "keycloak", "okta",
			"active directory", "authlib", "devise", "omniauth", "shiro", "pac4j", "nimbus", "forge", "tls", "x509",
			"sigstore",
		},
	},
	{
		ID:    "os",
		Label: "Operating systems",
		Keywords: []string{
			"windows", "win32k", "macos", "ios", "ipados", "watchos", "android", "linux", "kernel", "chromeos", "freebsd",
			"openbsd", "solaris", "aix", "ubuntu", "debian", "rhel", "glibc", "systemd", "sudo", "polkit", "apple",
			"firmware", "chipsets", "qualcomm", "mali", "gpu", "mobile devices",
		},
	},
	{
		ID:    "network",
		Label: "Network & security devices",
		Keywords: []string{
			"cisco", "fortinet", "fortios", "fortigate", "palo", "pan-os", "juniper", "junos", "citrix", "netscaler",
			"ivanti", "pulse", "f5", "big-ip", "sonicwall", "zyxel", "netgear", "d-link", "dlink", "tp-link", "mikrotik",
			"draytek", "sophos", "checkpoint", "barracuda", "ubiquiti", "watchguard", "arris", "qnap", "nas", "synology",
			"router", "firewall", "vpn",
		},
	},
	{
		ID:    "browsers",
		Label: "Browsers",
		Keywords: []string{
			"chrome", "chromium", "v8", "firefox", "mozilla", "safari", "webkit", "edge", "electron", "skia",
			"internet explorer",
		},
	},
	{
		ID:    "apps",
		Label: "Business & desktop apps",
		Keywords: []string{
			"office", "word", "excel", "outlook", "exchange", "sharepoint", "zimbra", "roundcube", "webmail", "exim",
			"adobe", "acrobat", "flash", "sap", "netweaver", "e-business", "papercut", "accellion", "moveit", "winrar",
			"7-zip", "plex", "imagemagick", "java se", "jre", "silverlight", "whatsapp",
		},
	},
}

func CategoryByID(id string) (Category, bool) {
	i := slices.IndexFunc(Categories, func(c Category) bool { return c.ID == id })
	if i < 0 {
		return Category{}, false
	}
	return Categories[i], true
}

func IsCategory(id string) bool { _, ok := CategoryByID(id); return ok }

// Pattern is a regular expression valid in both Go and Postgres (~*). Match it
// case-insensitively.
func (c Category) Pattern() string {
	words := make([]string, len(c.Keywords))
	for i, k := range c.Keywords {
		words[i] = strings.ReplaceAll(regexp.QuoteMeta(k), "-", `\-`)
	}
	return "(^|[^a-z0-9])(" + strings.Join(words, "|") + ")([^a-z0-9]|$)"
}
