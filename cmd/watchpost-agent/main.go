// Command watchpost-agent checks what's installed on this machine against
// Watchpost once, and posts new issues to Meown, Slack or a webhook. Run it from
// a timer or cron. See docs/agent.md.
package main

import (
	"context"
	"flag"
	"fmt"
	"log/slog"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/Status-Labs/watchpost/internal/agent"
)

var version = "dev" // set by release builds

func main() {
	config := flag.String("config", "/etc/watchpost-agent.json", "settings `file`")
	dryRun := flag.Bool("dry-run", false, "print open issues and what would be posted; post nothing")
	testAlert := flag.Bool("test-alert", false, "post a test message to every destination")
	showVersion := flag.Bool("version", false, "print the version")
	flag.Parse()
	if *showVersion {
		fmt.Println(version)
		return
	}
	if flag.NArg() > 0 || *dryRun && *testAlert {
		flag.Usage()
		os.Exit(2)
	}
	slog.SetDefault(slog.New(slog.NewTextHandler(os.Stderr, nil)))
	if err := run(*config, *dryRun, *testAlert); err != nil {
		slog.Error("failed", "error", err)
		os.Exit(1)
	}
}

func run(path string, dryRun, testAlert bool) error {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	ctx, cancel := context.WithTimeout(ctx, 10*time.Minute)
	defer cancel()
	cfg, err := agent.LoadConfig(path)
	if err != nil {
		return err
	}
	a := agent.New(cfg)
	switch {
	case dryRun:
		return a.DryRun(ctx, os.Stdout)
	case testAlert:
		return a.TestAlert(ctx)
	}
	return a.Run(ctx)
}
