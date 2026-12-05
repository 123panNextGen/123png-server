package metrics

import (
	"strings"
	"testing"
)

func TestExposition(t *testing.T) {
	t.Parallel()
	r := NewRegistry()
	r.Counter("http_requests_total", "Total requests.", map[string]string{"method": "GET", "status": "200"}).Add(3)
	r.Gauge("storage_blobs", "Blob count.", nil).Set(7)
	h := r.Histogram("latency_seconds", "Latency.", map[string]string{"route": "/x"}, []float64{0.1, 1})
	h.Observe(0.05)
	h.Observe(0.5)
	h.Observe(2)

	var b strings.Builder
	if err := r.WritePrometheus(&b); err != nil {
		t.Fatal(err)
	}
	out := b.String()
	for _, want := range []string{
		"# TYPE http_requests_total counter",
		`http_requests_total{method="GET",status="200"} 3`,
		"storage_blobs 7",
		`latency_seconds_bucket{le="0.1",route="/x"} 1`,
		`latency_seconds_bucket{le="1",route="/x"} 2`,
		`latency_seconds_bucket{le="+Inf",route="/x"} 3`,
		`latency_seconds_sum{route="/x"} 2.55`,
		`latency_seconds_count{route="/x"} 3`,
	} {
		if !strings.Contains(out, want) {
			t.Errorf("output missing %q:\n%s", want, out)
		}
	}
}

func TestCounterLabelEscaping(t *testing.T) {
	t.Parallel()
	r := NewRegistry()
	r.Counter("c", "help", map[string]string{"path": `/a"b\c`}).Inc()
	var b strings.Builder
	if err := r.WritePrometheus(&b); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(b.String(), `{path="/a\"b\\c"}`) {
		t.Fatalf("unexpected escaping: %s", b.String())
	}
}
