package metrics

import (
	"fmt"
	"math"
	"net/http"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

var defaultLatencyBuckets = []float64{
	0.001, 0.005, 0.01, 0.025, 0.05, 0.1, 0.25, 0.5, 1.0, 2.5, 5.0, 10.0,
}

type requestKey struct {
	provider string
	status   string
}

type redactionKey struct {
	entityType string
	mode       string
}

// Registry holds lock-minimal Prometheus-compatible counters, gauges, and histograms.
type Registry struct {
	mu             sync.RWMutex
	requests       map[requestKey]uint64
	redactions     map[redactionKey]uint64
	failClosed     map[string]uint64
	nerDegraded    map[string]uint64
	bucketCounts   []uint64
	latencySum     float64
	latencyCount   uint64
	activeSSE      atomic.Int64
	activeSessions atomic.Int64
}

// New creates a new metrics registry.
func New() *Registry {
	return &Registry{
		requests:     make(map[requestKey]uint64),
		redactions:   make(map[redactionKey]uint64),
		failClosed:   make(map[string]uint64),
		nerDegraded:  make(map[string]uint64),
		bucketCounts: make([]uint64, len(defaultLatencyBuckets)),
	}
}

func (r *Registry) IncRequest(provider string, statusCode int) {
	k := requestKey{provider: provider, status: strconv.Itoa(statusCode)}
	r.mu.Lock()
	r.requests[k]++
	r.mu.Unlock()
}

func (r *Registry) IncRedaction(entityType, mode string, count int) {
	if count <= 0 {
		return
	}
	k := redactionKey{entityType: entityType, mode: mode}
	r.mu.Lock()
	r.redactions[k] += uint64(count)
	r.mu.Unlock()
}

func (r *Registry) IncFailClosed(reason string) {
	r.mu.Lock()
	r.failClosed[reason]++
	r.mu.Unlock()
}

func (r *Registry) IncNERDegraded(reason string) {
	r.mu.Lock()
	r.nerDegraded[reason]++
	r.mu.Unlock()
}

func (r *Registry) ObserveLatency(d time.Duration) {
	sec := d.Seconds()
	r.mu.Lock()
	r.latencySum += sec
	r.latencyCount++
	for i, bound := range defaultLatencyBuckets {
		if sec <= bound {
			r.bucketCounts[i]++
		}
	}
	r.mu.Unlock()
}

func (r *Registry) IncActiveSSE() { r.activeSSE.Add(1) }
func (r *Registry) DecActiveSSE() { r.activeSSE.Add(-1) }

func (r *Registry) SetActiveSessions(n int64) { r.activeSessions.Store(n) }

// Handler serves Prometheus text exposition format (0.0.4).
func (r *Registry) Handler() http.HandlerFunc {
	return func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "text/plain; version=0.0.4; charset=utf-8")
		var b strings.Builder

		r.mu.RLock()
		defer r.mu.RUnlock()

		b.WriteString("# HELP gateway_requests_total Total HTTP requests handled by provider and status.\n")
		b.WriteString("# TYPE gateway_requests_total counter\n")
		reqKeys := make([]requestKey, 0, len(r.requests))
		for k := range r.requests {
			reqKeys = append(reqKeys, k)
		}
		sort.Slice(reqKeys, func(i, j int) bool {
			if reqKeys[i].provider != reqKeys[j].provider {
				return reqKeys[i].provider < reqKeys[j].provider
			}
			return reqKeys[i].status < reqKeys[j].status
		})
		for _, k := range reqKeys {
			fmt.Fprintf(&b, "gateway_requests_total{provider=%q,status=%q} %d\n", k.provider, k.status, r.requests[k])
		}

		b.WriteString("# HELP gateway_redactions_total Total redacted entities by type and mode.\n")
		b.WriteString("# TYPE gateway_redactions_total counter\n")
		redKeys := make([]redactionKey, 0, len(r.redactions))
		for k := range r.redactions {
			redKeys = append(redKeys, k)
		}
		sort.Slice(redKeys, func(i, j int) bool {
			if redKeys[i].entityType != redKeys[j].entityType {
				return redKeys[i].entityType < redKeys[j].entityType
			}
			return redKeys[i].mode < redKeys[j].mode
		})
		for _, k := range redKeys {
			fmt.Fprintf(&b, "gateway_redactions_total{entity_type=%q,mode=%q} %d\n", k.entityType, k.mode, r.redactions[k])
		}

		b.WriteString("# HELP gateway_fail_closed_total Total requests rejected fail-closed with HTTP 503.\n")
		b.WriteString("# TYPE gateway_fail_closed_total counter\n")
		fcKeys := make([]string, 0, len(r.failClosed))
		for k := range r.failClosed {
			fcKeys = append(fcKeys, k)
		}
		sort.Strings(fcKeys)
		for _, k := range fcKeys {
			fmt.Fprintf(&b, "gateway_fail_closed_total{reason=%q} %d\n", k, r.failClosed[k])
		}

		b.WriteString("# HELP gateway_ner_degraded_total Total non-regulated requests where malformed/errored Tier 2 NER responses were dropped.\n")
		b.WriteString("# TYPE gateway_ner_degraded_total counter\n")
		ndKeys := make([]string, 0, len(r.nerDegraded))
		for k := range r.nerDegraded {
			ndKeys = append(ndKeys, k)
		}
		sort.Strings(ndKeys)
		for _, k := range ndKeys {
			fmt.Fprintf(&b, "gateway_ner_degraded_total{reason=%q} %d\n", k, r.nerDegraded[k])
		}

		b.WriteString("# HELP gateway_request_duration_seconds End-to-end request latency in seconds.\n")
		b.WriteString("# TYPE gateway_request_duration_seconds histogram\n")
		for i, bound := range defaultLatencyBuckets {
			fmt.Fprintf(&b, "gateway_request_duration_seconds_bucket{le=%q} %d\n", strconv.FormatFloat(bound, 'f', -1, 64), r.bucketCounts[i])
		}
		fmt.Fprintf(&b, "gateway_request_duration_seconds_bucket{le=\"+Inf\"} %d\n", r.latencyCount)
		sumVal := r.latencySum
		if math.IsNaN(sumVal) || math.IsInf(sumVal, 0) {
			sumVal = 0
		}
		fmt.Fprintf(&b, "gateway_request_duration_seconds_sum %g\n", sumVal)
		fmt.Fprintf(&b, "gateway_request_duration_seconds_count %d\n", r.latencyCount)

		b.WriteString("# HELP gateway_active_sse_streams Currently open upstream SSE streams.\n")
		b.WriteString("# TYPE gateway_active_sse_streams gauge\n")
		fmt.Fprintf(&b, "gateway_active_sse_streams %d\n", r.activeSSE.Load())

		b.WriteString("# HELP gateway_vault_active_sessions Currently active opt-in session vaults.\n")
		b.WriteString("# TYPE gateway_vault_active_sessions gauge\n")
		fmt.Fprintf(&b, "gateway_vault_active_sessions %d\n", r.activeSessions.Load())

		_, _ = w.Write([]byte(b.String()))
	}
}
