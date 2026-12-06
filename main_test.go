package main

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestProjectOnlyCLI(t *testing.T) {
	home, project := t.TempDir(), t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("USERPROFILE", home)
	if err := os.WriteFile(filepath.Join(home, ".claude.json"), []byte(`{"api_key":"synthetic-fixture"}`), 0600); err != nil {
		t.Fatal(err)
	}

	cases := []struct {
		name   string
		args   []string
		code   int
		want   string
		stderr bool
	}{
		{"help", []string{"--help"}, 0, "Usage: oops-grep", false},
		{"home plus project", []string{"--path", project}, 0, "Findings\n  ~/.claude.json\n    [MEDIUM] line 1", false},
		{"fail on findings", []string{"--path", project, "--fail-on-findings"}, 1, "1 potential finding", false},
		{"project only", []string{"--project-only", "--path", project}, 0, "0 files scanned · 0 potential findings\n\nNo files matched the scan scope.", false},
		{"missing argument", []string{"--project-only"}, 2, "--project-only requires --path", true},
		{"missing root in text", []string{"--project-only", "--path", filepath.Join(project, "missing")}, 2, "Scan incomplete\n  <project> — not found", false},
		{"missing root in JSON", []string{"--project-only", "--path", filepath.Join(project, "missing"), "--json"}, 2, `"reason": "not_found"`, false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			var out, stderr bytes.Buffer
			code := run(tc.args, &out, &stderr)
			result := out.String()
			if tc.stderr {
				result = stderr.String()
			}
			if code != tc.code || !strings.Contains(result, tc.want) {
				t.Errorf("got exit %d and %q, want exit %d and %q", code, result, tc.code, tc.want)
			}
		})
	}
}

func TestCLIReportScrubsDecodedMetadata(t *testing.T) {
	project := t.TempDir()
	const fixtureName = "synthetic-label"
	path := filepath.Join(project, ".env."+fixtureName)
	if err := os.WriteFile(path, []byte(`SERVICE_PASSWORD="synthetic\u002dlabel"`), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(project, ".env."+fixtureName+".bin"), []byte{0}, 0600); err != nil {
		t.Fatal(err)
	}
	for _, format := range []string{"text", "json"} {
		t.Run(format, func(t *testing.T) {
			args := []string{"--project-only", "--path", project}
			if format == "json" {
				args = append(args, "--json")
			}
			var out, stderr bytes.Buffer
			if code := run(args, &out, &stderr); code != 2 {
				t.Fatalf("want partial scan with one finding, got exit %d", code)
			}
			result := out.String()
			if strings.Contains(result, fixtureName) || strings.Count(result, "[redacted]") != 2 {
				t.Fatal("expected scrubbed locations for the finding and scan issue")
			}
		})
	}
}

func TestCLIReportGroupsByFileAndPreservesKeyNames(t *testing.T) {
	project := t.TempDir()
	const wantKey = "TF_VAR_secretsmanager_password"
	fixtures := map[string]string{
		".env":       "APP_PASSWORD=secret\nGITHUB_TOKEN=synthetic-token\n" + wantKey + "=synthetic-password\n",
		".env.local": "ANTHROPIC_API_KEY=synthetic-other-token\n",
	}
	for path, body := range fixtures {
		if err := os.WriteFile(filepath.Join(project, path), []byte(body), 0600); err != nil {
			t.Fatal(err)
		}
	}
	var out, stderr bytes.Buffer
	if code := run([]string{"--project-only", "--path", project}, &out, &stderr); code != 0 {
		t.Fatalf("want successful scan with findings, got exit %d", code)
	}
	report := out.String()
	firstFile := strings.Index(report, "  <project>/.env\n")
	secondFile := strings.Index(report, "  <project>/.env.local\n")
	key := strings.Index(report, wantKey+"=****")
	if firstFile < 0 || key <= firstFile || secondFile <= key || strings.Count(report, "  <project>/.env\n") != 1 {
		t.Errorf("expected unmodified key under a single file heading, got:\n%s", report)
	}
}
