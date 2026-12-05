// Package metrics implements a tiny dependency-free Prometheus text exposition
// registry. It intentionally supports only the metric types this service needs:
// counters, gauges and histograms with label sets.
package metrics

import (
	"fmt"
	"io"
	"math"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

type kind uint8

const (
	kindCounter kind = iota
	kindGauge
	kindHistogram
)

// Counter is a monotonically increasing value.
type Counter struct{ v *atomic.Uint64 }

// Inc adds one.
func (c *Counter) Inc() { c.Add(1) }

// Add adds n (negative values are ignored).
func (c *Counter) Add(n uint64) {
	if c == nil || c.v == nil || n == 0 {
		return
	}
	c.v.Add(n)
}

// Gauge is a value that can go up and down.
type Gauge struct{ bits *atomic.Uint64 }

// Add adds delta (which may be negative to the float64 gauge).
func (g *Gauge) Add(delta float64) {
	if g == nil || g.bits == nil {
		return
	}
	for {
		old := g.bits.Load()
		nv := math.Float64bits(math.Float64frombits(old) + delta)
		if g.bits.CompareAndSwap(old, nv) {
			return
		}
	}
}

// Set overwrites the gauge.
func (g *Gauge) Set(v float64) {
	if g == nil || g.bits == nil {
		return
	}
	g.bits.Store(math.Float64bits(v))
}

type histogram struct {
	counts []atomic.Uint64
	sum    atomic.Uint64 // float64 bits
	count  atomic.Uint64
}

// Histogram is a bucketed distribution. Buckets are cumulative upper bounds.
type Histogram struct {
	h       *histogram
	buckets []float64
}

// Observe records a sample.
func (h *Histogram) Observe(v float64) {
	if h == nil || h.h == nil {
		return
	}
	// Buckets are stored cumulatively, matching Prometheus exposition.
	for i, ub := range h.buckets {
		if v <= ub {
			h.h.counts[i].Add(1)
		}
	}
	h.h.count.Add(1)
	for {
		old := h.h.sum.Load()
		nv := math.Float64bits(math.Float64frombits(old) + v)
		if h.h.sum.CompareAndSwap(old, nv) {
			return
		}
	}
}

// ObserveDuration is a convenience wrapper around Observe.
func (h *Histogram) ObserveDuration(d time.Duration) {
	if h == nil {
		return
	}
	h.Observe(d.Seconds())
}

type metric struct {
	name    string
	help    string
	kind    kind
	labels  map[string]string
	counter Counter
	gauge   Gauge
	hist    Histogram
}

// Registry stores metrics keyed by name and label set.
type Registry struct {
	mu      sync.RWMutex
	metrics map[string]*metric
	order   []string
}

// NewRegistry creates an empty registry.
func NewRegistry() *Registry {
	return &Registry{metrics: make(map[string]*metric)}
}

func keyOf(name string, labels map[string]string) string {
	if len(labels) == 0 {
		return name
	}
	keys := make([]string, 0, len(labels))
	for k := range labels {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	var b strings.Builder
	b.WriteString(name)
	for _, k := range keys {
		b.WriteByte(0)
		b.WriteString(k)
		b.WriteByte('=')
		b.WriteString(labels[k])
	}
	return b.String()
}

// Counter returns (creating if needed) a counter with the given labels.
func (r *Registry) Counter(name, help string, labels map[string]string) *Counter {
	m := r.getOrCreate(name, help, kindCounter, labels)
	return &m.counter
}

// Gauge returns (creating if needed) a gauge with the given labels.
func (r *Registry) Gauge(name, help string, labels map[string]string) *Gauge {
	m := r.getOrCreate(name, help, kindGauge, labels)
	return &m.gauge
}

// Histogram returns (creating if needed) a histogram with the given labels.
func (r *Registry) Histogram(name, help string, labels map[string]string, buckets []float64) *Histogram {
	m := r.getOrCreate(name, help, kindHistogram, labels)
	r.mu.Lock()
	if m.hist.h == nil {
		m.hist = Histogram{h: &histogram{counts: make([]atomic.Uint64, len(buckets))}, buckets: buckets}
	}
	r.mu.Unlock()
	return &m.hist
}

func (r *Registry) getOrCreate(name, help string, k kind, labels map[string]string) *metric {
	key := keyOf(name, labels)
	r.mu.RLock()
	m, ok := r.metrics[key]
	r.mu.RUnlock()
	if ok {
		return m
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if m, ok = r.metrics[key]; ok {
		return m
	}
	m = &metric{name: name, help: help, kind: k, labels: labels}
	switch k {
	case kindCounter:
		m.counter.v = &atomic.Uint64{}
	case kindGauge:
		m.gauge.bits = &atomic.Uint64{}
	}
	r.metrics[key] = m
	r.order = append(r.order, key)
	return m
}

// WritePrometheus renders the registry in Prometheus text format.
func (r *Registry) WritePrometheus(w io.Writer) error {
	r.mu.RLock()
	defer r.mu.RUnlock()
	seenHelp := make(map[string]bool)
	var err error
	for _, key := range r.order {
		m := r.metrics[key]
		if m == nil {
			continue
		}
		if !seenHelp[m.name] {
			seenHelp[m.name] = true
			if _, err = fmt.Fprintf(w, "# HELP %s %s\n# TYPE %s %s\n", m.name, m.help, m.name, typeName(m.kind)); err != nil {
				return err
			}
		}
		switch m.kind {
		case kindCounter:
			_, err = fmt.Fprintf(w, "%s%s %d\n", m.name, formatLabels(m.labels), m.counter.v.Load())
		case kindGauge:
			_, err = fmt.Fprintf(w, "%s%s %s\n", m.name, formatLabels(m.labels), formatFloat(math.Float64frombits(m.gauge.bits.Load())))
		case kindHistogram:
			if err = writeHistogram(w, m); err != nil {
				return err
			}
		}
		if err != nil {
			return err
		}
	}
	return nil
}

func writeHistogram(w io.Writer, m *metric) error {
	h := m.hist.h
	if h == nil {
		return nil
	}
	for i, ub := range m.hist.buckets {
		if _, err := fmt.Fprintf(w, "%s_bucket%s %d\n", m.name, formatLabels(withLabel(m.labels, "le", formatFloat(ub))), h.counts[i].Load()); err != nil {
			return err
		}
	}
	if _, err := fmt.Fprintf(w, "%s_bucket%s %d\n", m.name, formatLabels(withLabel(m.labels, "le", "+Inf")), h.count.Load()); err != nil {
		return err
	}
	if _, err := fmt.Fprintf(w, "%s_sum%s %s\n", m.name, formatLabels(m.labels), formatFloat(math.Float64frombits(h.sum.Load()))); err != nil {
		return err
	}
	_, err := fmt.Fprintf(w, "%s_count%s %d\n", m.name, formatLabels(m.labels), h.count.Load())
	return err
}

func withLabel(labels map[string]string, k, v string) map[string]string {
	out := make(map[string]string, len(labels)+1)
	for lk, lv := range labels {
		out[lk] = lv
	}
	out[k] = v
	return out
}

func typeName(k kind) string {
	switch k {
	case kindCounter:
		return "counter"
	case kindGauge:
		return "gauge"
	case kindHistogram:
		return "histogram"
	default:
		return "untyped"
	}
}

func formatLabels(labels map[string]string) string {
	if len(labels) == 0 {
		return ""
	}
	keys := make([]string, 0, len(labels))
	for k := range labels {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	parts := make([]string, 0, len(keys))
	for _, k := range keys {
		parts = append(parts, fmt.Sprintf(`%s="%s"`, k, escapeLabelValue(labels[k])))
	}
	return "{" + strings.Join(parts, ",") + "}"
}

func escapeLabelValue(v string) string {
	v = strings.ReplaceAll(v, `\`, `\\`)
	v = strings.ReplaceAll(v, "\n", `\n`)
	return strings.ReplaceAll(v, `"`, `\"`)
}

func formatFloat(v float64) string {
	switch {
	case math.IsInf(v, 1):
		return "+Inf"
	case math.IsInf(v, -1):
		return "-Inf"
	case math.IsNaN(v):
		return "NaN"
	default:
		return strconv.FormatFloat(v, 'g', -1, 64)
	}
}

// DefaultBuckets are histogram buckets suited for HTTP latency in seconds.
var DefaultBuckets = []float64{0.005, 0.01, 0.025, 0.05, 0.1, 0.25, 0.5, 1, 2.5, 5, 10, 30}
