package agent

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"time"
)

const (
	// More new advisories than this in one run become a single summary.
	maxAlerts = 10
	// Failed runs in a row before saying so in chat.
	warnAfter = 3
)

type Agent struct {
	cfg    *Config
	client *http.Client
}

func New(cfg *Config) *Agent { return &Agent{cfg, newHTTPClient()} }

type findings struct {
	advisories []Advisory
	// Known exploited CVEs per watched name. Names whose lookup failed are absent.
	byName map[string][]Advisory
}

// find checks everything and returns what it could along with any errors.
func (a *Agent) find(ctx context.Context) (f findings, complete bool, err error) {
	inv, invErr := ReadInventory(a.cfg.Apps)
	var checkErr error
	if len(inv) > 0 {
		f.advisories, checkErr = check(ctx, a.client, a.cfg.WatchpostURL, inv)
		f.advisories = slices.DeleteFunc(f.advisories, func(v Advisory) bool { return !a.wanted(v) })
	}
	errs := []error{invErr, checkErr}
	f.byName = map[string][]Advisory{}
	for _, name := range a.cfg.WatchNames {
		list, err := exploitedByName(ctx, a.client, a.cfg.WatchpostURL, name)
		if err != nil {
			errs = append(errs, err)
			continue
		}
		f.byName[name] = slices.DeleteFunc(list, func(v Advisory) bool { return !a.wanted(v) })
	}
	slog.Info("checked", "packages", len(inv), "advisories", len(f.advisories))
	return f, checkErr == nil && (invErr == nil || len(inv) > 0), errors.Join(errs...)
}

func (a *Agent) wanted(v Advisory) bool {
	for _, id := range append([]string{v.ID}, v.Aliases...) {
		if slices.ContainsFunc(a.cfg.Ignore, func(s string) bool { return strings.EqualFold(s, id) }) {
			return false
		}
	}
	return v.KnownExploited || v.Severity == "unknown" || severityRank(v.Severity) <= severityRank(a.cfg.MinSeverity)
}

// keys identify an advisory in saved state, once per affected app and package,
// whatever the version: an update that doesn't fix it isn't news. Every ID counts,
// because an advisory's main ID can change as databases copy each other. An
// advisory that becomes known exploited is news again.
func keys(v Advisory) (groups [][]string) {
	suffix := ""
	if v.KnownExploited {
		suffix = "|exploited"
	}
	group := func(where string) {
		var g []string
		for _, id := range append([]string{v.ID}, v.Aliases...) {
			g = append(g, id+"|"+where+suffix)
		}
		groups = append(groups, g)
	}
	if v.MatchedName != "" {
		group("name")
	}
	for _, f := range v.Affected {
		group(f.App + "|" + f.Ecosystem + "|" + f.Package)
	}
	return groups
}

func (d *destState) isNew(v Advisory) bool {
	return slices.ContainsFunc(keys(v), func(group []string) bool {
		return !slices.ContainsFunc(group, func(k string) bool { return d.Sent[k] })
	})
}

func (d *destState) markSent(list ...Advisory) {
	for _, v := range list {
		for _, group := range keys(v) {
			for _, k := range group {
				d.Sent[k] = true
			}
		}
	}
}

func idFor(kind string, list []Advisory) string {
	var parts []string
	for _, v := range list {
		for _, group := range keys(v) {
			parts = append(parts, group[0])
		}
	}
	slices.Sort(parts)
	return messageID(kind, parts...)
}

// post is a message and what to record once it's accepted.
type post struct {
	message Message
	record  func()
}

// plan works out what one destination hasn't been told yet.
func plan(d *destState, f findings, complete bool) []post {
	var posts []post
	var fresh []Advisory
	if !d.Started {
		// Wait for a real answer, so "no known issues" is never a guess.
		if complete {
			m := Message{Type: "summary", Text: allClearText, Advisories: notNil(f.advisories)}
			if n := len(f.advisories); n > 0 {
				m.Text = summaryText(fmt.Sprintf("Watchpost agent is running. Open issues: %d", n), f.advisories)
			}
			m.ID = idFor("summary", f.advisories)
			posts = append(posts, post{m, func() { d.Started = true; d.markSent(f.advisories...) }})
		}
	} else {
		fresh = slices.Clone(f.advisories)
	}
	var old []Advisory
	for name, list := range f.byName {
		if d.Names[name] {
			fresh = append(fresh, list...)
			continue
		}
		// These may be years old and long fixed, so start with the next one.
		d.Names[name] = true
		old = append(old, list...)
	}
	fresh = slices.DeleteFunc(fresh, func(v Advisory) bool { return !d.isNew(v) })
	for _, v := range old {
		// Unless another name just found it: then it still has to be posted.
		if !slices.ContainsFunc(fresh, func(n Advisory) bool { return n.MatchedName != "" && n.ID == v.ID }) {
			d.markSent(v)
		}
	}
	// Two watched names can match the same CVE.
	seen := map[string]bool{}
	fresh = slices.DeleteFunc(fresh, func(v Advisory) bool {
		k := v.ID + "|" + strconv.FormatBool(v.MatchedName != "")
		defer func() { seen[k] = true }()
		return seen[k]
	})
	if len(fresh) > maxAlerts {
		m := Message{ID: idFor("summary", fresh), Type: "summary", Advisories: fresh,
			Text: summaryText(fmt.Sprintf("New issues: %d", len(fresh)), fresh)}
		return append(posts, post{m, func() { d.markSent(fresh...) }})
	}
	for _, v := range fresh {
		m := Message{ID: idFor("alert", []Advisory{v}), Type: "alert", Text: alertText(v), Advisories: []Advisory{v}}
		posts = append(posts, post{m, func() { d.markSent(v) }})
	}
	return posts
}

func notNil(list []Advisory) []Advisory {
	if list == nil {
		return []Advisory{}
	}
	return list
}

// Run does one check and posts what's new. It returns an error if any part
// failed; the rest still ran.
func (a *Agent) Run(ctx context.Context) error {
	st, err := loadState(a.cfg.StateFile)
	if err != nil {
		return err
	}
	// Find out now if state can't be saved, or every run would post again.
	if err := st.save(a.cfg.StateFile); err != nil {
		return fmt.Errorf("save state: %w", err)
	}
	f, complete, err := a.find(ctx)
	errs := []error{err}
	for _, d := range a.cfg.Destinations {
		ds := st.dest(d.Name)
		for _, p := range plan(ds, f, complete) {
			if err := d.send(ctx, a.client, p.message); err != nil {
				errs = append(errs, fmt.Errorf("post to %s: %w", d.Name, err))
				break // it's probably down; the rest stay unsent for the next run
			}
			p.record()
			slog.Info("posted", "destination", d.Name, "type", p.message.Type)
			if err := st.save(a.cfg.StateFile); err != nil {
				return errors.Join(append(errs, fmt.Errorf("save state: %w", err))...)
			}
		}
	}
	err = errors.Join(errs...)
	if err == nil {
		st.Failures = 0
	} else {
		if st.Failures == 0 {
			st.FailingSince = time.Now().Unix()
		}
		st.Failures++
	}
	return errors.Join(err, a.reportHealth(ctx, st), st.save(a.cfg.StateFile))
}

// reportHealth says once when checks keep failing, and once when they recover.
func (a *Agent) reportHealth(ctx context.Context, st *state) error {
	var errs []error
	for _, d := range a.cfg.Destinations {
		ds := st.dest(d.Name)
		since := strconv.FormatInt(st.FailingSince, 10)
		var m Message
		switch {
		case st.Failures >= warnAfter && !ds.Warned:
			m = Message{ID: messageID("warning", since), Type: "warning", Text: warningText}
		case st.Failures == 0 && ds.Warned:
			m = Message{ID: messageID("recovered", since), Type: "recovered", Text: recoverText}
		default:
			continue
		}
		m.Advisories = []Advisory{}
		if err := d.send(ctx, a.client, m); err != nil {
			errs = append(errs, fmt.Errorf("post to %s: %w", d.Name, err))
			continue
		}
		ds.Warned = m.Type == "warning"
	}
	return errors.Join(errs...)
}

// DryRun prints every open issue and what a real run would post. It sends the
// package list to Watchpost, but posts and saves nothing, and needs no secrets.
func (a *Agent) DryRun(ctx context.Context, w io.Writer) error {
	st, err := loadState(a.cfg.StateFile)
	if err != nil {
		return err
	}
	f, complete, err := a.find(ctx)
	fmt.Fprintf(w, "Open issues: %d\n", len(f.advisories))
	for _, v := range f.advisories {
		fmt.Fprintf(w, "\n%s\n", alertText(v))
	}
	for _, d := range a.cfg.Destinations {
		posts := plan(st.dest(d.Name), f, complete)
		fmt.Fprintf(w, "\n== Would post to %s: %d\n", d.Name, len(posts))
		for _, p := range posts {
			fmt.Fprintf(w, "\n%s\n", p.message.Text)
		}
	}
	return err
}

// TestAlert posts a test message everywhere.
func (a *Agent) TestAlert(ctx context.Context) error {
	var errs []error
	id := messageID("test", strconv.FormatInt(time.Now().UnixNano(), 10))
	for _, d := range a.cfg.Destinations {
		m := Message{ID: id, Type: "test", Text: testText, Advisories: []Advisory{}}
		if err := d.send(ctx, a.client, m); err != nil {
			errs = append(errs, fmt.Errorf("post to %s: %w", d.Name, err))
			continue
		}
		slog.Info("posted", "destination", d.Name, "type", m.Type)
	}
	return errors.Join(errs...)
}
