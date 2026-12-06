package internal

import (
	"context"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"strings"
	"sync/atomic"
	"testing"
)

func TestEndpointAllowlist(t *testing.T) {
	for input, want := range map[string]string{
		"http://localhost:11434":                "http://127.0.0.1:11434/v1/chat/completions",
		"http://127.0.0.1:1234/v1":              "http://127.0.0.1:1234/v1/chat/completions",
		"http://[::1]:1234/v1/chat/completions": "http://[::1]:1234/v1/chat/completions",
	} {
		if got, err := endpoint(input); err != nil || got != want {
			t.Errorf("endpoint(%q) = %q, %v; want %q", input, got, err, want)
		}
	}
	for _, bad := range []string{"http://example.invalid:11434", "http://127.0.0.2:1234", "http://[::ffff:127.0.0.1]:1234", "http://127.1:1234", "http://localhost.evil:11434", "http://localhost:80", "https://localhost:1234", "http://user:pass@localhost:1234", "http://localhost:1234/v1/chat%2fcompletions", "http://localhost:1234/?", "http://localhost:1234/#", "http://localhost:1234/api", "file:///x"} {
		if _, err := endpoint(bad); err == nil {
			t.Errorf("accepted %q", bad)
		}
	}
}

func TestTriageLoopbackContract(t *testing.T) {
	ln, err := net.Listen("tcp4", "127.0.0.1:11434")
	if err != nil {
		ln, err = net.Listen("tcp4", "127.0.0.1:1234")
	}
	if err != nil {
		t.Skip("both test loopback ports unavailable")
	}
	root := t.TempDir()
	fixture(t, root, "projects/confidential-name/.env.customer", "PAYMENTS_PASSWORD=fake-raw-secret")
	report := Scan(root, "")
	if len(report.Findings) != 1 {
		t.Fatalf("want one finding, got %d", len(report.Findings))
	}
	var requests atomic.Int32
	server := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		number := requests.Add(1)
		if r.Method != http.MethodPost || r.URL.Path != "/v1/chat/completions" || r.Header.Get("Authorization") != "" {
			t.Error("unexpected HTTP request")
		}
		body, err := io.ReadAll(r.Body)
		if err != nil {
			t.Error(err)
			w.WriteHeader(400)
			return
		}
		for _, forbidden := range []string{"fake-raw-secret", "confidential-name", "customer", "PAYMENTS_PASSWORD", "****"} {
			if strings.Contains(string(body), forbidden) {
				t.Error("non-canonical field leaked into request")
			}
		}
		var req struct {
			Messages []message `json:"messages"`
		}
		var items []map[string]string
		if json.Unmarshal(body, &req) != nil || len(req.Messages) != 2 || json.Unmarshal([]byte(req.Messages[1].Content), &items) != nil || len(items) != 1 || len(items[0]) != 4 || items[0]["path"] != "<project>/.env.*" || items[0]["key"] != "CREDENTIAL_FIELD" || items[0]["category"] != "credential" || items[0]["risk"] != "medium" {
			t.Error("incorrect metadata schema")
		}
		switch number {
		case 1:
			io.WriteString(w, `{"choices":[{"message":{"content":"[\"verify\",\"revoke\",\"investigate\"]"}}]}`)
		case 2:
			w.Header().Set("Location", "/must-not-follow")
			w.WriteHeader(http.StatusTemporaryRedirect)
		case 3:
			io.WriteString(w, `{"choices":[{"message":{"content":"[\"revoke\",\"verify\",\"investigate\"]"}}]}`)
		default:
			io.WriteString(w, `{"choices":[{"message":{"content":"[\"fake-raw-secret\",\"verify\",\"revoke\"]"}}]}`)
		}
	})}
	done := make(chan struct{})
	go func() { defer close(done); _ = server.Serve(ln) }()
	t.Cleanup(func() { _ = server.Close(); <-done })
	t.Setenv("HTTP_PROXY", "http://example.invalid:9999")
	t.Setenv("ALL_PROXY", "http://example.invalid:9999")
	raw := "http://" + ln.Addr().String()
	if _, err := Triage(context.Background(), raw, "test-model", nil); err != nil || requests.Load() != 0 {
		t.Error("empty report should not contact the server")
	}
	steps, err := Triage(context.Background(), raw, "test-model", report.Findings)
	if err != nil || len(steps) != 3 || steps[0] != actions["verify"] {
		t.Fatalf("valid action order rejected: %v", err)
	}
	if steps, err = Triage(context.Background(), raw, "test-model", report.Findings); err == nil || len(steps) != 0 || requests.Load() != 2 {
		t.Error("redirect not rejected")
	}
	if steps, err = Triage(context.Background(), raw, "test-model", report.Findings); err == nil || len(steps) != 0 || requests.Load() != 3 {
		t.Error("generic credential actions must start with verification")
	}
	if steps, err = Triage(context.Background(), raw, "test-model", report.Findings); err == nil || len(steps) != 0 || strings.Contains(err.Error(), "fake-raw-secret") || requests.Load() != 4 {
		t.Error("arbitrary model content not safely rejected")
	}
}

func TestTriageKeepsCertificateAndSensitiveOutputAdviceLocal(t *testing.T) {
	root := t.TempDir()
	fixture(t, root, ".kube/config", "client-certificate-data: fixture-certificate")
	fixture(t, root, "projects/demo/terraform.tfstate", `{"outputs":{"service_value":{"value":"fixture-value","sensitive":true}}}`)
	report := Scan(root, "")
	if len(report.Findings) != 2 || CanTriage(report.Findings) {
		t.Fatalf("want two findings that need only built-in advice, got %+v", report)
	}
	actions, err := Triage(context.Background(), "unused", "test-model", report.Findings)
	if err != nil || len(actions) != 0 {
		t.Fatal("certificate and sensitive output findings should skip model triage")
	}
}
