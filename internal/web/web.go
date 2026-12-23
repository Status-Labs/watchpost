// Package web serves the public pages, feeds and JSON API.
package web

import (
	"net/http"

	"github.com/Status-Labs/watchpost/internal/config"
	"github.com/Status-Labs/watchpost/internal/stacks"
	"github.com/Status-Labs/watchpost/internal/vulns"
)

type Handler struct {
	cfg     *config.Config
	vulns   *vulns.Service
	checker *stacks.Checker
}

func Register(mux *http.ServeMux, cfg *config.Config, v *vulns.Service, checker *stacks.Checker) {
	h := &Handler{cfg, v, checker}
	_ = h
}
