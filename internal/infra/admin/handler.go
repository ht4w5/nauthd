// Package admin implements nauthd's private read-only diagnostics HTTP interface.
package admin

import (
	"io"
	"net/http"
)

type Metrics interface {
	WritePrometheus(io.Writer)
}

type Handler struct {
	metrics Metrics
}

func NewHandler(metrics Metrics) *Handler {
	return &Handler{metrics: metrics}
}

func (h *Handler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	switch r.URL.Path {
	case "/metrics":
		h.serveMetrics(w, r)
	default:
		http.NotFound(w, r)
	}
}

func (h *Handler) serveMetrics(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		w.Header().Set("Allow", http.MethodGet)
		w.WriteHeader(http.StatusMethodNotAllowed)
		return
	}
	w.Header().Set("Content-Type", "text/plain; version=0.0.4; charset=utf-8")
	w.WriteHeader(http.StatusOK)
	h.metrics.WritePrometheus(w)
}
