package agent

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/Status-Labs/watchpost/internal/text"
)

// Message is one post. Webhooks receive it as JSON; chats get the text.
type Message struct {
	// The same alert always has the same ID, so a receiver can drop repeats.
	ID         string     `json:"id"`
	Type       string     `json:"type"` // alert, summary, warning, recovered or test
	Text       string     `json:"text"`
	Advisories []Advisory `json:"advisories"`
}

const (
	maxText      = 3_500 // Meown's limit is 4,000 characters
	maxListed    = 20
	maxAffected  = 10
	warningText  = "Watchpost agent: the last 3 checks had errors, so new issues may be missing. Its log says why."
	recoverText  = "Watchpost agent: checks are working again."
	testText     = "Watchpost agent: this is a test. Alerts will appear here."
	noneOpenText = "Watchpost: no known issues right now."
	allClearText = "Watchpost agent is running. No known issues right now."
)

func messageID(kind string, parts ...string) string {
	sum := sha256.Sum256([]byte(kind + "\x00" + strings.Join(parts, "\x00")))
	return kind + "-" + hex.EncodeToString(sum[:16])
}

func heading(a Advisory) string {
	id := a.ID
	for _, alias := range a.Aliases {
		if strings.HasPrefix(alias, "CVE-") && !strings.HasPrefix(id, "CVE-") {
			id += " (" + alias + ")"
			break
		}
	}
	severity := strings.ToUpper(a.Severity)
	if a.Severity == "unknown" {
		severity = "UNSCORED"
	}
	if a.KnownExploited {
		if a.Severity == "unknown" {
			return "KNOWN EXPLOITED " + id
		}
		severity += ", KNOWN EXPLOITED"
	}
	return severity + " " + id
}

func (a Affected) String() string {
	s := a.App + ": " + a.Package + " " + a.Version
	if len(a.FixedVersions) == 0 {
		return s + ", no fix listed yet"
	}
	return s + ", fixed in " + strings.Join(a.FixedVersions[:min(len(a.FixedVersions), maxFixed)], " or ")
}

func alertText(a Advisory) string {
	lines := []string{heading(a)}
	if a.MatchedName != "" {
		lines = append(lines, "Matches \""+a.MatchedName+"\" by name only. Check whether this affects you.")
	}
	for i, f := range a.Affected {
		if i == maxAffected {
			lines = append(lines, fmt.Sprintf("and %d more", len(a.Affected)-i))
			break
		}
		lines = append(lines, f.String())
	}
	return text.Truncate(strings.Join(append(lines, a.URL), "\n"), maxText)
}

// summaryText has a line per app and package, because one update usually fixes
// all of a package's issues. Advisories come worst first, so lines do too.
func summaryText(title string, advisories []Advisory) string {
	type group struct {
		what  string
		worst Advisory
		count int
	}
	var groups []*group
	index := map[string]*group{}
	add := func(what string, v Advisory) {
		g := index[what]
		if g == nil {
			g = &group{what: what, worst: v}
			index[what] = g
			groups = append(groups, g)
		}
		g.count++
	}
	for _, v := range advisories {
		if v.MatchedName != "" {
			add("matches \""+v.MatchedName+"\" by name only", v)
		}
		for _, f := range v.Affected {
			add(f.App+": "+f.Package+" "+f.Version, v)
		}
	}
	var b strings.Builder
	b.WriteString(title)
	for i, g := range groups {
		line := "\n- " + g.what + ": " + heading(g.worst)
		if g.count > 1 {
			line += fmt.Sprintf(" and %d more", g.count-1)
		}
		if i == maxListed || b.Len()+len(line) > maxText {
			fmt.Fprintf(&b, "\n...and %d more packages.", len(groups)-i)
			break
		}
		b.WriteString(line)
	}
	b.WriteString("\nFor every issue and fixed version, run watchpost-agent with -dry-run.")
	return b.String()
}

func (d Destination) send(ctx context.Context, client *http.Client, m Message) error {
	ctx, cancel := context.WithTimeout(ctx, 20*time.Second)
	defer cancel()
	var (
		target string
		body   any
		header = http.Header{"Content-Type": {"application/json"}}
		err    error
	)
	switch d.Type {
	case "meown":
		token, err := secret(d.TokenEnv, d.TokenFile)
		if err != nil {
			return err
		}
		header.Set("Authorization", "Bearer "+token)
		target = fmt.Sprintf("%s/api/v1/conversations/%d/messages", d.Server, d.ChannelID)
		// Meown stores a client_id once, so sending twice doesn't post twice.
		body = map[string]any{"body": m.Text, "client_id": m.ID}
	default:
		target = d.URL
		if d.URLEnv != "" || d.URLFile != "" {
			if target, err = secret(d.URLEnv, d.URLFile); err != nil {
				return err
			}
			if err := checkURL(target); err != nil {
				return fmt.Errorf("url: %w", err)
			}
		}
		body = m
		if d.Type == "slack" {
			escaped := strings.NewReplacer("&", "&amp;", "<", "&lt;", ">", "&gt;").Replace(m.Text)
			body = map[string]any{"text": escaped, "unfurl_links": false}
		}
	}
	raw, err := json.Marshal(body)
	if err != nil {
		return err
	}
	if d.Type == "webhook" && (d.SecretEnv != "" || d.SecretFile != "") {
		key, err := secret(d.SecretEnv, d.SecretFile)
		if err != nil {
			return err
		}
		ts := strconv.FormatInt(time.Now().Unix(), 10)
		header.Set("X-Watchpost-Timestamp", ts)
		header.Set("X-Watchpost-Signature", sign(key, ts, raw))
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, target, bytes.NewReader(raw))
	if err != nil {
		return fmt.Errorf("invalid address for %s", d.Name) // the original error quotes the URL
	}
	req.Header = header
	_, err = do(client, req)
	return err
}

// sign works like Meown's webhooks: HMAC-SHA256 of "<timestamp>.<body>".
func sign(key, timestamp string, body []byte) string {
	mac := hmac.New(sha256.New, []byte(key))
	mac.Write([]byte(timestamp + "."))
	mac.Write(body)
	return "v1=" + hex.EncodeToString(mac.Sum(nil))
}
