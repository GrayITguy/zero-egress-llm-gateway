package nersidecar

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"path/filepath"
	"testing"

	"compliance-gateway/gateway/internal/ner"
	"compliance-gateway/gateway/internal/redact"
)

type limitEngine struct{ err error }

func (e limitEngine) Name() string { return ner.EngineIDGLiNERSmallINT8 }
func (e limitEngine) Detect(context.Context, string) ([]redact.NERSpanWire, error) {
	return nil, e.err
}

// CSA B1: oversized / unprocessable segments must be rejected with 413 / 422,
// never silently truncated with HTTP 200.
func TestSidecarMapsLimitErrorsTo413And422(t *testing.T) {
	cases := []struct {
		name string
		err  error
		want int
	}{
		{"segment_too_large", fmt.Errorf("%w: chunks", ner.ErrNERSegmentTooLarge), http.StatusRequestEntityTooLarge},
		{"token_window", fmt.Errorf("%w: word", ner.ErrNERTokenWindowExceeded), http.StatusUnprocessableEntity},
		{"other", context.DeadlineExceeded, http.StatusInternalServerError},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			sock := filepath.Join(t.TempDir(), "ner.sock")
			srv, err := NewServer(ServerConfig{SocketPath: sock}, limitEngine{err: tc.err})
			if err != nil {
				t.Fatal(err)
			}
			ln, err := srv.Listen()
			if err != nil {
				t.Fatal(err)
			}
			go func() { _ = srv.Serve(ln) }()
			t.Cleanup(func() { _ = srv.Shutdown(context.Background()) })

			client := &http.Client{Transport: &http.Transport{DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
				return (&net.Dialer{}).DialContext(ctx, "unix", sock)
			}}}
			body, _ := json.Marshal(redact.NERBatchRequest{Segments: []redact.NERSegmentInput{{ID: 0, Text: "hello"}}})
			resp, err := client.Post("http://ner/v1/ner/batch", "application/json", bytes.NewReader(body))
			if err != nil {
				t.Fatal(err)
			}
			defer resp.Body.Close()
			if resp.StatusCode != tc.want {
				t.Fatalf("status=%d want=%d", resp.StatusCode, tc.want)
			}
		})
	}
}
