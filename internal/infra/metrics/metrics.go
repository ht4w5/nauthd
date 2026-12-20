// Package metrics adapts VictoriaMetrics/metrics to nauthd's private metric set.
package metrics

import (
	"io"

	vmetrics "github.com/VictoriaMetrics/metrics"
)

// Registry owns nauthd's private metric set.
type Registry struct {
	set *vmetrics.Set
}

// NewRegistry creates an isolated metric set and enables Prometheus metadata.
func NewRegistry() *Registry {
	vmetrics.ExposeMetadata(true)
	return &Registry{set: vmetrics.NewSet()}
}

// WritePrometheus writes the private metric set followed by standard Go
// runtime and process metrics in Prometheus text exposition format.
func (r *Registry) WritePrometheus(w io.Writer) {
	r.set.WritePrometheus(w)
	vmetrics.WriteProcessMetrics(w)
}
