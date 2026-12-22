package siem

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"compliance-gateway/gateway/internal/config"
)

// Event is a strictly metadata-only SIEM alert payload.
// It NEVER contains PHI, raw prompts, vault values, or raw API keys.
type Event struct {
	EventType   string   `json:"event_type"`
	Timestamp   string   `json:"timestamp"`
	RequestID   string   `json:"request_id"`
	TenantID    string   `json:"tenant_id"`
	KeyID       string   `json:"key_id,omitempty"`
	PolicyID    string   `json:"policy_id"`
	Action      string   `json:"action"`
	EntityTypes []string `json:"entity_types,omitempty"`
	HTTPStatus  int      `json:"http_status"`
	Reason      string   `json:"reason,omitempty"`
}

type splunkHECPayload struct {
	Time       int64  `json:"time"`
	Sourcetype string `json:"sourcetype"`
	Event      Event  `json:"event"`
}

// Alerter asynchronously delivers metadata-only security events to a configured SIEM
// webhook (generic JSON or Splunk HEC). It is strictly fail-open with a bounded queue
// so a slow or dead SIEM endpoint NEVER stalls gateway proxy traffic.
type Alerter struct {
	webhookURL string
	format     string
	token      []byte
	client     *http.Client
	ch         chan Event
	mu         sync.RWMutex
	closed     bool
	wg         sync.WaitGroup

	delivered atomic.Uint64
	failed    atomic.Uint64
	dropped   atomic.Uint64
}

// ValidateWebhookURL enforces https:// on SIEM webhook URLs unless allowInsecureLoopback
// is true AND the host is a loopback address (127.0.0.1, ::1, localhost).
func ValidateWebhookURL(rawURL string, allowInsecureLoopback bool) error {
	rawURL = strings.TrimSpace(rawURL)
	if rawURL == "" {
		return fmt.Errorf("siem.webhook_url is required when siem.enabled=true")
	}
	u, err := url.Parse(rawURL)
	if err != nil || u.Scheme == "" || u.Host == "" {
		return fmt.Errorf("siem.webhook_url %q is not a valid URL", rawURL)
	}
	scheme := strings.ToLower(u.Scheme)
	if scheme == "https" {
		return nil
	}
	if scheme == "http" && allowInsecureLoopback && isLoopbackHost(u.Hostname()) {
		return nil
	}
	return fmt.Errorf("siem.webhook_url must use https:// (got %q)", u.Scheme)
}

func isLoopbackHost(host string) bool {
	h := strings.ToLower(strings.TrimSpace(host))
	if h == "localhost" {
		return true
	}
	ip := net.ParseIP(h)
	return ip != nil && ip.IsLoopback()
}

// New constructs and starts a bounded, fail-open SIEM webhook alerter.
// Returns (nil, nil) when cfg.Enabled is false.
func New(cfg config.SIEMConfig) (*Alerter, error) {
	if !cfg.Enabled {
		return nil, nil
	}
	if err := ValidateWebhookURL(cfg.WebhookURL, cfg.AllowInsecureLoopback); err != nil {
		return nil, err
	}
	format := strings.ToLower(strings.TrimSpace(cfg.Format))
	if format == "" {
		format = "generic"
	}
	if format != "generic" && format != "splunk_hec" {
		return nil, fmt.Errorf("siem.format must be \"generic\" or \"splunk_hec\" (got %q)", cfg.Format)
	}
	qSize := cfg.QueueSize
	if qSize <= 0 {
		qSize = config.DefaultSIEMQueueSize
	}
	timeout := cfg.Timeout
	if timeout <= 0 {
		timeout = config.DefaultSIEMTimeout
	}

	var tok []byte
	if envName := strings.TrimSpace(cfg.TokenEnv); envName != "" {
		if val := strings.TrimSpace(os.Getenv(envName)); val != "" {
			tok = []byte(val)
		}
	}

	a := &Alerter{
		webhookURL: strings.TrimSpace(cfg.WebhookURL),
		format:     format,
		token:      tok,
		client: &http.Client{
			Timeout:   timeout,
			Transport: newSIEMTransport(),
			// Never follow redirects: a 3xx from the SIEM endpoint must not forward
			// the Authorization token or alert body to another host.
			CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
		},
		ch: make(chan Event, qSize),
	}
	a.wg.Add(1)
	go a.worker()
	return a, nil
}

// Emit enqueues a metadata-only event without blocking. If the queue is full or the
// alerter is nil/closed, the event is dropped and counted without affecting callers.
func (a *Alerter) Emit(ev Event) {
	if a == nil {
		return
	}
	// RLock serializes the closed check + send against Close's channel close, so a
	// concurrent Emit can never panic on send to a closed channel.
	a.mu.RLock()
	defer a.mu.RUnlock()
	if a.closed {
		return
	}
	if ev.Timestamp == "" {
		ev.Timestamp = time.Now().UTC().Format(time.RFC3339Nano)
	}
	select {
	case a.ch <- ev:
	default:
		a.dropped.Add(1)
	}
}

// Dropped returns the number of events dropped due to a full queue.
func (a *Alerter) Dropped() uint64 {
	if a == nil {
		return 0
	}
	return a.dropped.Load()
}

// Delivered returns the number of events successfully delivered (2xx).
func (a *Alerter) Delivered() uint64 {
	if a == nil {
		return 0
	}
	return a.delivered.Load()
}

// Failed returns the number of events whose webhook delivery errored or returned non-2xx.
func (a *Alerter) Failed() uint64 {
	if a == nil {
		return 0
	}
	return a.failed.Load()
}

// Close stops accepting new events, drains queued events cleanly, and zeroes token bytes.
func (a *Alerter) Close() {
	if a == nil {
		return
	}
	a.mu.Lock()
	if a.closed {
		a.mu.Unlock()
		a.wg.Wait()
		return
	}
	a.closed = true
	close(a.ch)
	a.mu.Unlock()
	a.wg.Wait()
	clear(a.token)
}

// newSIEMTransport clones http.DefaultTransport (preserving its dial, keep-alive, and
// handshake timeouts) and enforces TLS 1.2 as the minimum protocol version.
func newSIEMTransport() http.RoundTripper {
	var tr *http.Transport
	if dt, ok := http.DefaultTransport.(*http.Transport); ok {
		tr = dt.Clone()
	} else {
		tr = &http.Transport{}
	}
	if tr.TLSClientConfig == nil {
		tr.TLSClientConfig = &tls.Config{MinVersion: tls.VersionTLS12}
	} else {
		tr.TLSClientConfig = tr.TLSClientConfig.Clone()
		tr.TLSClientConfig.MinVersion = tls.VersionTLS12
	}
	return tr
}

func (a *Alerter) worker() {
	defer a.wg.Done()
	for ev := range a.ch {
		if err := a.send(ev); err != nil {
			a.failed.Add(1)
		} else {
			a.delivered.Add(1)
		}
	}
}

func (a *Alerter) send(ev Event) error {
	var body []byte
	var err error
	if a.format == "splunk_hec" {
		ts := time.Now().UTC().Unix()
		if parsed, perr := time.Parse(time.RFC3339Nano, ev.Timestamp); perr == nil {
			ts = parsed.Unix()
		}
		body, err = json.Marshal(splunkHECPayload{
			Time:       ts,
			Sourcetype: "zero-egress-llm-gateway",
			Event:      ev,
		})
	} else {
		body, err = json.Marshal(ev)
	}
	if err != nil {
		return err
	}

	ctx, cancel := context.WithTimeout(context.Background(), a.client.Timeout)
	defer cancel()

	req, err := http.NewRequestWithContext(ctx, http.MethodPost, a.webhookURL, bytes.NewReader(body))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	if len(a.token) > 0 {
		if a.format == "splunk_hec" {
			req.Header.Set("Authorization", "Splunk "+string(a.token))
		} else {
			req.Header.Set("Authorization", "Bearer "+string(a.token))
		}
	}

	// #nosec G704 -- webhookURL is operator-configured and validated by ValidateWebhookURL at startup.
	resp, err := a.client.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return fmt.Errorf("siem webhook status %d", resp.StatusCode)
	}
	return nil
}
