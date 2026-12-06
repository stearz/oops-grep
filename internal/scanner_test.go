package internal

import (
	"encoding/json"
	"io/fs"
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
	fixture(t, home, ".cursor/"+secret+".json", `{"api_key":"fake-private\u002dfilename"}`)
	r := Scan(home, "")
	if len(r.Findings) != 1 {
		t.Fatalf("want one finding, got %d", len(r.Findings))
	}
	f := r.Findings[0]
	if strings.Contains(f.Path, secret) || strings.Contains(f.aiPath, secret) || f.Masked != "****" {
		t.Error("credential escaped into finding metadata")
	}
}

func TestScanProjectIssues(t *testing.T) {
	project := t.TempDir()
	fixture(t, project, ".env.binary", "\x00")
	fixture(t, project, "terraform.tfstate", "{")
	oversized, err := os.Create(filepath.Join(project, ".env.large"))
	if err != nil {
		t.Fatal(err)
	}
	defer oversized.Close()
	if err := oversized.Truncate(maxFile + 1); err != nil {
		t.Fatal(err)
	}
	report := ScanProject(project)
	if report.Skipped != 3 || len(report.Issues) != 3 {
		t.Fatalf("want three issues, got %+v", report.Issues)
	}
	expected := map[string]string{
		"<project>/.env.binary":       "binary_file",
		"<project>/.env.large":        "file_too_large",
		"<project>/terraform.tfstate": "invalid_terraform_state",
	}
	for _, issue := range report.Issues {
		if expected[issue.Path] != issue.Reason {
			t.Errorf("unexpected scan issue %+v", issue)
		}
	}
}

func TestTerraformSensitiveOutputs(t *testing.T) {
	project := t.TempDir()
	fixture(t, project, "terraform.tfstate", `{
  "outputs": {
    "service_value": {"type":"string","sensitive":true,
      "value":"fixture-value"},
    "ordinary_value": {"sensitive":false,"value":"ordinary"},
    "service_token": {"value":"fixture-token","sensitive":false},
    "settings":{"value":{"name":"fixture-nested-value"},"sensitive":true}
  },
  "resources": [{"attributes":{"sensitive":true,"value":"ordinary-resource-value"}}]
}`)
	report := ScanProject(project)
	if report.Skipped != 0 || len(report.Findings) != 3 {
		t.Fatalf("want three findings and no skips, got %+v", report)
	}
	for i, want := range []struct {
		key      string
		category string
		line     int
	}{
		{"service_value", "terraform-sensitive", 4},
		{"service_token", "credential", 6},
		{"settings", "terraform-sensitive", 7},
	} {
		got := report.Findings[i]
		if got.Key != want.key || got.Category != want.category || got.Line != want.line || got.Masked != "****" {
			t.Errorf("unexpected finding %+v", got)
		}
	}
}

func TestDiscoverGitRepositories(t *testing.T) {
	home := t.TempDir()
	const repo = "workspace/team/services/tool"
	fixture(t, home, repo+"/.git/config", `[remote "origin"]
url = https://fixture-user:fixture-remote-password@example.invalid/team/tool
[http]
extraHeader = Authorization: Basic Zml4dHVyZQ==
[user]
signingkey = harmless-fingerprint
`)
	fixture(t, home, repo+"/.git/config.worktree", "[credential]\npassword = fixture-worktree-password")
	fixture(t, home, repo+"/.git/hooks/.envrc", "export APP_PASSWORD=fixture-excluded-hook")
	fixture(t, home, repo+"/config/local/.envrc", "export APP_PASSWORD=fixture-direnv-password")
	fixture(t, home, repo+"/config/.env.prod", "APP_PASSWORD=fixture-dotenv-password")
	fixture(t, home, "work/linked/.git", "gitdir: "+filepath.Join(home, "outside-metadata"))
	fixture(t, home, "work/linked/.envrc", "export APP_PASSWORD=fixture-linked-password")
	fixture(t, home, "outside-metadata/config", "[credential]\npassword = fixture-unfollowed-password")
	fixture(t, home, "work/no-repo/.envrc", "export APP_PASSWORD=fixture-nonrepo-password")
	fixture(t, home, ".gitconfig", "[credential]\ntoken = fixture-global-token")
	fixture(t, home, ".config/git/config", "[credential]\npassword = fixture-xdg-password")

	want := map[string]int{
		"~/.gitconfig":                        1,
		"~/.config/git/config":                1,
		"~/" + repo + "/.git/config":          2,
		"~/" + repo + "/.git/config.worktree": 1,
		"~/" + repo + "/config/local/.envrc":  1,
		"~/" + repo + "/config/.env.prod":     1,
		"~/work/linked/.envrc":                1,
	}
	report := Scan(home, filepath.Join(home, repo))
	if report.Skipped != 0 || len(report.Findings) != 8 || report.Scanned != len(want) {
		t.Fatalf("unexpected report %+v", report)
	}
	for _, f := range report.Findings {
		want[f.Path]--
		if f.Masked != "****" || strings.Contains(f.Path, "fixture-") || strings.Contains(f.Key, "fixture-") {
			t.Errorf("unexpected Git finding %+v", f)
		}
	}
	for path, remaining := range want {
		if remaining != 0 {
			t.Errorf("%s differs from expected finding count by %d", path, remaining)
		}
	}

	report = ScanProject(filepath.Join(home, repo))
	if report.Skipped != 0 || len(report.Findings) != 5 || report.Scanned != 4 {
		t.Fatalf("unexpected project-only report %+v", report)
	}
}

func TestDotenvExamplesAndPathRedaction(t *testing.T) {
	home := t.TempDir()
	fixture(t, home, "work/api/.git/config", "[user]\nname = fixture")
	fixture(t, home, ".claude/.env.example", "DEMO_PASSWORD=ignore-this-fixture")
	fixture(t, home, "work/api/.env.example", "DEMO_PASSWORD=ignore-this-fixture")
	fixture(t, home, "work/api/.env.prod.example", "DEMO_PASSWORD=ignore-this-fixture")
	fixture(t, home, "work/api/.env.production", "SERVICE_PASSWORD=prod")
	fixture(t, home, "work/api/prod/.env", "APP_PASSWORD=fixture-value")
	fixture(t, home, "work/api/.env.production.bin", "\x00")
	report := Scan(home, "")
	if len(report.Findings) != 2 || report.Scanned != 3 || len(report.Issues) != 1 {
		t.Fatalf("unexpected report %+v", report)
	}
	if report.Findings[0].Path != "~/work/api/.env.production" || report.Findings[1].Path != "~/work/api/[redacted]/.env" {
		t.Fatalf("unexpected paths: %+v", report.Findings)
	}
	if report.Issues[0].Path != "~/work/api/.env.production.bin" {
		t.Fatalf("unexpected scan issue: %+v", report.Issues[0])
	}
}

func TestPermissionDeniedIsOutsideScanScope(t *testing.T) {
	s := scan{issues: make(map[ScanIssue]struct{})}
	for range 2 {
		s.issue("~/restricted", issueReason(fs.ErrPermission, "open_failed"))
	}
	s.issue("~/missing", issueReason(fs.ErrNotExist, "open_failed"))
	if s.report.Skipped != 1 || len(s.report.Issues) != 1 || s.report.Issues[0].Reason != "not_found" {
		t.Fatalf("unexpected report %+v", s.report)
	}
}

func TestDiscoverKubeconfigs(t *testing.T) {
	home := t.TempDir()
	const config = `apiVersion: v1
kind: Config # Kubernetes client config
users:
- name: demo
  user:
    token: synthetic-kube-fixture
`
	fixture(t, home, "workspace/demo/infra/access.yaml", config)
	fixture(t, home, "workspace/demo/configs/dev.kubeconfig", "token: synthetic-kube-fixture")
	fixture(t, home, "workspace/demo/.kube/config-staging", "client-key-data: synthetic-kube-key")
	fixture(t, home, ".kube/config", config)
	fixture(t, home, ".cursor/deployment.yml", config)
	fixture(t, home, "workspace/demo/infra/ordinary.yaml", "apiVersion: v1\nkind: Secret\nusers:\n  token: synthetic-out-of-scope")
	fixture(t, home, "workspace/demo/node_modules/ignored.yaml", config)

	cases := []struct {
		name   string
		report Report
		paths  []string
	}{
		{"home", Scan(home, ""), []string{"~/.cursor/deployment.yml", "~/.kube/config", "~/workspace/demo/.kube/config-staging", "~/workspace/demo/configs/dev.kubeconfig", "~/workspace/demo/infra/access.yaml"}},
		{"project only", ScanProject(filepath.Join(home, "workspace", "demo")), []string{"<project>/.kube/config-staging", "<project>/configs/dev.kubeconfig", "<project>/infra/access.yaml"}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if tc.report.Skipped != 0 || tc.report.Scanned != len(tc.paths) || len(tc.report.Findings) != len(tc.paths) {
				t.Fatalf("unexpected report %+v", tc.report)
			}
			for i, f := range tc.report.Findings {
				if f.Path != tc.paths[i] || f.Category != "kubernetes" || f.Risk != "high" || f.Masked != "****" || f.aiPath != "<kubeconfig>" {
					t.Errorf("unexpected finding %+v", f)
				}
			}
		})
	}
}

func TestGitConfigURLRewrite(t *testing.T) {
	home := t.TempDir()
	const token = "synthetic-azure-devops-token"
	fixture(t, home, ".gitconfig", `[url "https://fixture-user:`+token+`@dev.azure.com/fixture/project/_git/repo"]
    insteadOf = https://dev.azure.com/fixture/project/_git/repo
[url "https://dev.azure.com/fixture/other/_git/repo"]
    insteadOf = https://dev.azure.com/fixture/other
`)

	report := Scan(home, "")
	if report.Skipped != 0 || len(report.Findings) != 1 {
		t.Fatalf("want exactly one credential-bearing URL finding, got %+v", report)
	}
	finding := report.Findings[0]
	if finding.Path != "~/.gitconfig" || finding.Line != 1 || finding.Category != "git-credential" ||
		finding.Risk != "high" || finding.Key != "GIT_URL" || finding.Masked != "****" {
		t.Errorf("unexpected rewrite finding %+v", finding)
	}
	encoded, err := json.Marshal(report)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(encoded), token) {
		t.Fatal("report exposed the URL credential")
	}
}

func TestGlobalGitConfigSymlinkWithinHome(t *testing.T) {
	home := t.TempDir()
	const config = `[url "https://fixture-user:fixture-rewrite-token@example.invalid/repo"]
    insteadOf = https://example.invalid/repo
`
	fixture(t, home, "dotfiles/gitconfig", config)
	for _, target := range []string{"dotfiles/gitconfig", filepath.Join(home, "dotfiles", "gitconfig")} {
		t.Run(target, func(t *testing.T) {
			link := filepath.Join(home, ".gitconfig")
			if err := os.Symlink(target, link); err != nil {
				t.Skipf("symlink unavailable: %v", err)
			}
			defer os.Remove(link)
			report := Scan(home, "")
			if report.Skipped != 0 || len(report.Findings) != 1 || report.Findings[0].Path != "~/.gitconfig" ||
				report.Findings[0].Category != "git-credential" || report.Findings[0].Masked != "****" {
				t.Fatalf("unexpected report %+v", report)
			}
		})
	}

	outside := t.TempDir()
	fixture(t, outside, "gitconfig", config)
	if err := os.Symlink(filepath.Join(outside, "gitconfig"), filepath.Join(home, ".gitconfig")); err != nil {
		t.Skipf("symlink unavailable: %v", err)
	}
	report := Scan(home, "")
	if report.Skipped != 1 || len(report.Findings) != 0 || len(report.Issues) != 1 || report.Issues[0].Path != "~/.gitconfig" {
		t.Fatalf("unexpected report for a link outside home %+v", report)
	}
}
