package internal

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"time"
)

var errEndpoint = errors.New("LLM URL must use plain HTTP on localhost, 127.0.0.1 or [::1], port 11434 or 1234, with no path or /v1/chat/completions (or /v1)")

func endpoint(raw string) (string, error) {
	u, err := url.Parse(raw)
	if err != nil || u.Scheme != "http" || u.User != nil || u.Opaque != "" || u.RawQuery != "" || u.ForceQuery || u.Fragment != "" || u.RawPath != "" || bytes.ContainsRune([]byte(raw), '#') {
		return "", errEndpoint
	}
	if u.Path != "" && u.Path != "/" && u.Path != "/v1" && u.Path != "/v1/" && u.Path != "/v1/chat/completions" {
		return "", errEndpoint
	}
	host, port := u.Hostname(), u.Port()
	if port != "11434" && port != "1234" {
		return "", errEndpoint
	}
	switch host {
	case "localhost":
		host = "127.0.0.1" // No DNS, hosts file or search domains.
	case "127.0.0.1", "::1":
	default:
		return "", errEndpoint
	}
	return "http://" + net.JoinHostPort(host, port) + "/v1/chat/completions", nil
}

func ValidateAI(raw, model string) error {
	if _, err := endpoint(raw); err != nil {
		return err
	}
	if model == "" || len(model) > 160 {
		return errors.New("model name must be between 1 and 160 bytes")
	}
	return nil
}

type metadata struct {
	Path     string `json:"path"`
	Category string `json:"category"`
	Key      string `json:"key"`
	Risk     string `json:"risk"`
}

type message struct {
	Role    string `json:"role"`
	Content string `json:"content"`
}

var actions = map[string]string{
	"verify":      "Confirm that the finding is a live credential and identify its owner and scope. Do not copy it into chat or tickets.",
	"revoke":      "Revoke or rotate exposed credentials at the issuer and confirm that the old credentials no longer work.",
	"investigate": "Review the issuer's audit logs for unexpected use and check for other copies.",
	"contain":     "Remove local copies after rotation and move replacement credentials into an approved store.",
	"limit":       "Reduce credential scope and lifetime, then scan again to confirm the cleanup.",
}

const systemPrompt = `Prioritize reactions to local credential findings. Return only a JSON array with exactly three different IDs, ordered by priority. No Markdown or prose.`

// CanTriage reports whether the findings warrant model-assisted credential actions.
func CanTriage(findings []Finding) bool {
	return len(allowedActions(findings)) >= 3
}

func allowedActions(findings []Finding) []string {
	hasCredentialField := false
	for _, f := range findings {
		switch f.Risk {
		case "high":
			return []string{"verify", "revoke", "investigate", "contain", "limit"}
		case "medium":
			hasCredentialField = hasCredentialField || f.Category == generic.category
		}
	}
	if hasCredentialField {
		return []string{"verify", "revoke", "investigate", "limit"}
	}
	return nil
}

// Triage sends only bounded, fixed-schema metadata to a loopback listener. The
// response selects static text; neither response text nor error bodies are shown.
func Triage(ctx context.Context, rawURL, model string, findings []Finding) ([]string, error) {
	allowed := allowedActions(findings)
	if len(allowed) < 3 {
		return nil, nil
	}
	target, err := endpoint(rawURL)
	if err != nil {
		return nil, err
	}
	if err = ValidateAI(rawURL, model); err != nil {
		return nil, err
	}
	items := make([]metadata, 0, min(len(findings), 50))
	for _, f := range findings[:min(len(findings), 50)] {
		items = append(items, metadata{f.aiPath, f.Category, f.aiKey, f.Risk})
	}
	data, err := json.Marshal(items)
	if err != nil {
		return nil, errors.New("could not encode triage metadata")
	}
	prompt := systemPrompt + " The allowed IDs are " + strings.Join(allowed, ", ") + "."
	verifyFirst := !slices.Contains(allowed, "contain")
	if verifyFirst {
		prompt += " Put verify first."
	}
	payload, err := json.Marshal(struct {
		Model    string    `json:"model"`
		Messages []message `json:"messages"`
		Stream   bool      `json:"stream"`
	}{model, []message{{"system", prompt}, {"user", string(data)}}, false})
	if err != nil {
		return nil, errors.New("could not encode triage request")
	}
	transport := &http.Transport{DisableKeepAlives: true, DisableCompression: true, MaxResponseHeaderBytes: 16 << 10}
	defer transport.CloseIdleConnections()
	client := &http.Client{Transport: transport, Timeout: 15 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, target, bytes.NewReader(payload))
	if err != nil {
		return nil, errors.New("could not create triage request")
	}
	req.Header.Set("Content-Type", "application/json")
	res, err := client.Do(req)
	if err != nil {
		return nil, errors.New("local model request failed or timed out")
	}
	defer res.Body.Close()
	if res.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("local model returned HTTP %d", res.StatusCode)
	}
	const limit = 64 << 10
	body, err := io.ReadAll(io.LimitReader(res.Body, limit+1))
	if err != nil || len(body) > limit {
		return nil, errors.New("local model response could not be read or was too large")
	}
	var result struct {
		Choices []struct {
			Message message `json:"message"`
		} `json:"choices"`
	}
	var selected []string
	if json.Unmarshal(body, &result) != nil || len(result.Choices) == 0 || json.Unmarshal([]byte(result.Choices[0].Message.Content), &selected) != nil || len(selected) != 3 {
		return nil, errors.New("local model did not return three action IDs")
	}
	if verifyFirst && selected[0] != "verify" {
		return nil, errors.New("local model did not prioritize verification")
	}
	order := make([]string, 0, 3)
	seen := make(map[string]bool, 3)
	for _, id := range selected {
		if !slices.Contains(allowed, id) || seen[id] {
			return nil, errors.New("local model did not return three distinct allowed actions")
		}
		seen[id] = true
		order = append(order, actions[id])
	}
	return order, nil
}
