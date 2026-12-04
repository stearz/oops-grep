package internal

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func fixture(t *testing.T, root, name, content string) {
	t.Helper()
	path := filepath.Join(root, name)
	if err := os.MkdirAll(filepath.Dir(path), 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(content), 0600); err != nil {
		t.Fatal(err)
	}
}

func TestScanHotspots(t *testing.T) {
	home := t.TempDir()
	secret := "fake-value-do-not-disclose"
	ignored := "not-actually-scanned"
	for path, data := range map[string]string{
		".claude/settings.json":          `{"env":{"OPENAI_API_KEY":"` + secret + `"}}`,
		".cursor/mcp.json":               `{"headers":{"Authorization":"Bearer ` + secret + `"}}`,
		".config/opencode/opencode.json": `{"DATABASE_URL":"postgres://demo:` + secret + `@localhost/db"}`,
		".kube/config":                   "  client-certificate-data: " + secret + "\n  client-key-data: " + secret + "\n  token: " + secret,
		".aws/credentials":               "[default]\naws_access_key_id = " + secret + "\naws_secret_access_key = " + secret,
		".config/gcloud/application_default_credentials.json": `{"refresh_token":"` + secret + `"}`,
		".azure/accessTokens.json":                            `{"accessToken":"` + secret + `"}`,
		"projects/one/two/.env.local":                         "APP_PASSWORD=" + secret + "\nEXAMPLE_TOKEN=${ENV_TOKEN}",
		"dev/app/inputs.tfvars":                               `db_password = "` + secret + `"`,
		"code/app/terraform.tfstate":                          `{"outputs":{"service_token":{"value":"` + secret + `","type":"string"}}}`,
		"work/mcp.json":                                       `{"github_token":"` + secret + `"}`,
		".bash_history":                                       "echo OPENAI_API_KEY=" + ignored + "\nexport OPENAI_API_KEY=" + secret,
		".zsh_history":                                        ": 100:0;curl -H 'Authorization: Bearer " + secret + "' http://example.invalid",
		"projects/one/two/three/four/.env":                    "DEPTH_TOKEN=" + ignored,
		"projects/node_modules/.env":                          "IGNORED_TOKEN=" + ignored,
		".claude/projects/profile/session.jsonl":              `{"OPENAI_API_KEY":"` + ignored + `"}`,
		"unrelated/.env":                                      "UNRELATED_TOKEN=" + ignored,
	} {
		fixture(t, home, path, data)
	}
	if err := os.Symlink(filepath.Join(home, "unrelated", ".env"), filepath.Join(home, "projects", ".env")); err != nil {
		t.Skipf("symlink unavailable: %v", err)
	}
	r := Scan(home, filepath.Join(home, "projects", "one"))
	if r.Skipped != 0 {
		t.Errorf("unexpected skips: %d", r.Skipped)
	}
	if len(r.Findings) != 16 {
		t.Errorf("want 16 unique findings, got %d: %+v", len(r.Findings), r.Findings)
	}
	b, err := json.Marshal(r)
	if err != nil {
		t.Fatal(err)
	}
	for _, s := range []string{secret, ignored, home} {
		if strings.Contains(string(b), s) {
			t.Error("sensitive value found in report")
		}
	}
}

func TestScanMetadataRedaction(t *testing.T) {
	home := t.TempDir()
	secret := "fake-private-filename"
	fixture(t, home, ".cursor/"+secret+".json", `{"api_key":"`+secret+`"}`)
	r := Scan(home, "")
	if len(r.Findings) != 1 {
		t.Fatalf("want one finding, got %d", len(r.Findings))
	}
	f := r.Findings[0]
	if strings.Contains(f.Path, secret) || strings.Contains(f.aiPath, secret) || f.Masked != "****" {
		t.Error("credential escaped into finding metadata")
	}
}
