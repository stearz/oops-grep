package internal

import (
	"bufio"
	"bytes"
	"errors"
	"io"
	"io/fs"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strings"
)

const maxFile = 4 << 20

const permissionDenied = "permission_denied"

type Finding struct {
	Path          string `json:"path"`
	Line          int    `json:"line"`
	Category      string `json:"category"`
	Key           string `json:"key"`
	Risk          string `json:"risk"`
	Masked        string `json:"masked"`
	Reaction      string `json:"reaction"`
	aiPath, aiKey string
}

type ScanIssue struct {
	Path   string `json:"path"`
	Reason string `json:"reason"`
}

type Report struct {
	Findings []Finding   `json:"findings"`
	Scanned  int         `json:"files_scanned"`
	Skipped  int         `json:"files_skipped"`
	Issues   []ScanIssue `json:"scan_issues,omitempty"`
}

type scan struct {
	report       Report
	home         string
	seen, values map[string]struct{}
	issues       map[ScanIssue]struct{}
}

// Scan reads only named hotspots. Missing default targets are normal; an
// unavailable explicit root or oversized candidate is counted. Access denied is skipped.
func Scan(home, project string) Report {
	return scanTargets(home, project, true)
}

// ScanProject reads only candidates under the explicit root.
func ScanProject(project string) Report {
	return scanTargets("", project, false)
}

func scanTargets(home, project string, includeHome bool) Report {
	s := scan{
		report: Report{Findings: []Finding{}},
		seen:   map[string]struct{}{},
		values: map[string]struct{}{},
		issues: map[ScanIssue]struct{}{},
	}
	if includeHome {
		s.scanHome(home)
	}
	if project != "" || !includeHome {
		s.scanProject(project)
	}
	scrubPath, scrubKey := scrubber(s.values)
	for i := range s.report.Findings {
		f := &s.report.Findings[i]
		f.Path, f.Key = scrubPath(f.Path), scrubKey(f.Key)
	}
	for i := range s.report.Issues {
		s.report.Issues[i].Path = scrubPath(s.report.Issues[i].Path)
	}
	rank := map[string]int{"high": 0, "medium": 1, "low": 2}
	slices.SortStableFunc(s.report.Findings, func(a, b Finding) int {
		if n := rank[a.Risk] - rank[b.Risk]; n != 0 {
			return n
		}
		if n := strings.Compare(a.Path, b.Path); n != 0 {
			return n
		}
		return a.Line - b.Line
	})
	return s.report
}

func (s *scan) scanHome(home string) {
	if home != "" {
		if abs, err := filepath.Abs(home); err == nil {
			s.home = abs
		}
	}
	if s.home == "" {
		s.issue("~", "home_unavailable")
	} else {
		root, err := os.OpenRoot(s.home)
		if err != nil {
			s.issue("~", issueReason(err, "open_failed"))
		} else {
			defer root.Close()
			for _, d := range []struct{ path, profile string }{
				{".claude", "claude"}, {".cursor", "cursor"}, {".config/opencode", "opencode"},
				{".config/gcloud", "gcloud"}, {".azure", "azure"},
				{"projects", "project"}, {"dev", "project"}, {"code", "project"}, {"work", "project"},
			} {
				if isRoot, err := directory(root, d.path); err != nil {
					s.issue("~/"+d.path, issueReason(err, "inspect_failed"))
				} else if isRoot {
					depth := 6
					if d.profile == "project" {
						depth = 3
					}
					s.walk(root, s.home, d.path, "~", d.profile, depth)
				}
			}
			for _, f := range []struct{ path, profile string }{
				{".claude.json", "claude"}, {"mcp.json", "claude"}, {".mcp.json", "claude"},
				{".kube/config", "kube"}, {".aws/credentials", "aws"},
				{".bash_history", "history"}, {".zsh_history", "history"},
				{".gitconfig", "git-config"}, {".config/git/config", "git-config"},
			} {
				dir := filepath.ToSlash(filepath.Dir(f.path))
				if ok, err := directory(root, dir); err != nil {
					s.issue("~/"+dir, issueReason(err, "inspect_failed"))
				} else if ok {
					s.file(root, s.home, f.path, "~", f.profile, true)
				}
			}
			s.discoverConfigs(root, s.home, "~")
		}
	}
}

func (s *scan) scanProject(project string) {
	const label = "<project>"
	if project == "" {
		s.issue(label, "path_required")
		return
	}
	abs, err := filepath.Abs(project)
	if err != nil {
		s.issue(label, "invalid_path")
		return
	}
	info, err := os.Lstat(abs)
	switch {
	case err != nil:
		s.issue(label, issueReason(err, "inspect_failed"))
	case info.Mode()&os.ModeSymlink != 0:
		s.issue(label, "symlink")
	case !info.IsDir():
		s.issue(label, "not_directory")
	default:
		root, err := os.OpenRoot(abs)
		if err != nil {
			s.issue(label, issueReason(err, "open_failed"))
			return
		}
		defer root.Close()
		s.walk(root, abs, ".", label, "project", 3)
		s.discoverConfigs(root, abs, label)
	}
}

func (s *scan) issue(path, reason string) {
	if reason == permissionDenied {
		return
	}
	issue := ScanIssue{Path: path, Reason: reason}
	if _, seen := s.issues[issue]; seen {
		return
	}
	s.issues[issue] = struct{}{}
	s.report.Skipped++
	s.report.Issues = append(s.report.Issues, issue)
}

var errNotDirectory = errors.New("not a directory")

func issueReason(err error, fallback string) string {
	switch {
	case errors.Is(err, errNotDirectory):
		return "not_directory"
	case errors.Is(err, fs.ErrNotExist):
		return "not_found"
	case errors.Is(err, fs.ErrPermission):
		return permissionDenied
	default:
		return fallback
	}
}

func directory(root *os.Root, path string) (bool, error) {
	if path == "." {
		return true, nil
	}
	current := ""
	for _, part := range strings.Split(path, "/") {
		current = filepath.Join(current, part)
		st, err := root.Lstat(current)
		if errors.Is(err, fs.ErrNotExist) {
			return false, nil
		}
		if err != nil {
			return false, err
		}
		if st.Mode()&os.ModeSymlink != 0 {
			return false, nil
		}
		if !st.IsDir() {
			return false, errNotDirectory
		}
	}
	return true, nil
}

func (s *scan) walk(root *os.Root, base, start, label, profile string, maxDepth int) {
	_ = fs.WalkDir(root.FS(), start, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			s.issue(s.displayPath(base, path, label), issueReason(err, "walk_failed"))
			return nil
		}
		if path == start {
			return nil
		}
		relative := path
		if start != "." {
			relative = strings.TrimPrefix(path, start+"/")
		}
		depth := strings.Count(relative, "/") + 1
		if d.IsDir() {
			if depth >= maxDepth || excludedDir(d.Name(), profile) {
				return fs.SkipDir
			}
			return nil
		}
		if depth <= maxDepth && d.Type().IsRegular() && candidate(d.Name(), profile) {
			s.file(root, base, path, label, profile, false)
		}
		return nil
	})
}

func excludedDir(name, profile string) bool {
	switch name {
	case ".git", ".terraform", "node_modules", "vendor", ".venv", "dist", "build", "cache", ".cache", "logs", "sessions", "transcripts", "history", "debug":
		return true
	}
	return (profile == "project" || profile == "repo-env") && strings.HasPrefix(name, ".") && name != ".cursor" && name != ".claude" && name != ".opencode"
}

func candidate(name, profile string) bool {
	if name == ".env.example" || (strings.HasPrefix(name, ".env.") && strings.HasSuffix(name, ".example")) {
		return false
	}
	if profile == "repo-env" {
		return name == ".envrc" || name == ".env" || strings.HasPrefix(name, ".env.")
	}
	if name == "mcp.json" || name == ".mcp.json" || name == ".env" || strings.HasPrefix(name, ".env.") {
		return true
	}
	if profile == "project" {
		return name == "opencode.json" || name == "opencode.jsonc" || name == "terraform.tfstate" || strings.HasSuffix(name, ".tfvars") || strings.HasSuffix(name, ".tfvars.json")
	}
	switch strings.ToLower(filepath.Ext(name)) {
	case ".json", ".jsonc", ".yaml", ".yml", ".toml", ".ini", ".conf", ".cfg", ".env":
		return true
	}
	return name == "config" || name == "credentials" || strings.HasPrefix(name, "config_")
}

func (s *scan) file(root *os.Root, base, name, label, profile string, optional bool) {
	rel := filepath.FromSlash(name)
	absolute := filepath.Join(base, rel)
	if _, ok := s.seen[absolute]; ok {
		return
	}
	path := s.displayPath(base, name, label)
	st, err := root.Lstat(rel)
	if errors.Is(err, fs.ErrNotExist) && optional {
		return
	}
	if err != nil {
		s.issue(path, issueReason(err, "inspect_failed"))
		return
	}
	if st.Mode()&os.ModeSymlink != 0 && profile == "git-config" && (name == ".gitconfig" || name == ".config/git/config") {
		target, err := homeConfigLink(root, base, rel)
		if err != nil {
			s.issue(path, issueReason(err, "symlink"))
			return
		}
		st, err = root.Stat(target)
		if err != nil {
			s.issue(path, issueReason(err, "inspect_failed"))
			return
		}
		rel = target
		absolute = filepath.Join(base, rel)
		if _, ok := s.seen[absolute]; ok {
			return
		}
	}
	if !st.Mode().IsRegular() {
		return
	}
	if profile != "kube-probe" {
		s.seen[absolute] = struct{}{}
	}
	if st.Size() > maxFile && profile != "kube-probe" {
		s.issue(path, "file_too_large")
		return
	}
	f, err := root.Open(rel)
	if err != nil {
		s.issue(path, issueReason(err, "open_failed"))
		return
	}
	defer f.Close()
	var reader io.Reader = f
	if profile == "kube-probe" {
		probe := bufio.NewReaderSize(f, kubeconfigProbeSize)
		prefix, err := probe.Peek(kubeconfigProbeSize)
		if err != nil && err != io.EOF {
			s.issue(path, issueReason(err, "read_failed"))
			return
		}
		if !looksLikeKubeconfig(string(prefix)) {
			return
		}
		s.seen[absolute] = struct{}{}
		profile, reader = "kube", probe
		if st.Size() > maxFile {
			s.issue(path, "file_too_large")
			return
		}
	}
	data, err := io.ReadAll(io.LimitReader(reader, maxFile+1))
	switch {
	case err != nil:
		s.issue(path, issueReason(err, "read_failed"))
		return
	case len(data) > maxFile:
		s.issue(path, "file_too_large")
		return
	case bytes.IndexByte(data, 0) >= 0:
		s.issue(path, "binary_file")
		return
	}
	s.report.Scanned++
	text := string(data)
	if profile != "kube" {
		switch kubeconfigProfile(name) {
		case "kube":
			profile = "kube"
		case "kube-probe":
			if looksLikeKubeconfig(text[:min(len(text), kubeconfigProbeSize)]) {
				profile = "kube"
			}
		}
	}
	aiPath := structuralPath(profile, filepath.Base(name))
	add := func(line int, m match) {
		s.remember(m.value)
		if m.rule == postgres || m.rule == gitURL {
			// The password may also occur by itself in file or field names.
			_, credentials, _ := strings.Cut(m.value, "://")
			userInfo, _, _ := strings.Cut(credentials, "@")
			_, password, _ := strings.Cut(userInfo, ":")
			s.remember(password)
			if decoded, err := url.PathUnescape(password); err == nil {
				s.remember(decoded)
			}
		}
		s.report.Findings = append(s.report.Findings, Finding{Path: path, Line: line, Category: m.rule.category, Key: strings.Clone(m.key),
			Risk: m.rule.risk, Masked: mask(m.rule, m.value), Reaction: m.rule.reaction, aiPath: aiPath, aiKey: m.rule.key})
	}
	// Check Terraform output objects before the generic line rules. A matching
	// provider signature on the same line wins over a generic output-key match.
	if filepath.Base(name) == "terraform.tfstate" {
		if !scanTFOutputs(text, profile, add, s.remember) {
			s.issue(path, "invalid_terraform_state")
		}
	}
	lineNumber := 0
	for line := range strings.SplitSeq(text, "\n") {
		lineNumber++
		trimmed := strings.TrimSpace(line)
		if profile != "history" && (strings.HasPrefix(trimmed, "#") || strings.HasPrefix(trimmed, "//") || strings.HasPrefix(trimmed, ";")) {
			continue
		}
		for _, m := range matches(line, profile, s.remember) {
			add(lineNumber, m)
		}
	}
}

func (s *scan) remember(value string) {
	if _, ok := s.values[value]; value != "" && !ok {
		s.values[strings.Clone(value)] = struct{}{}
	}
}

func (s *scan) displayPath(base, name, label string) string {
	if s.home != "" {
		absolute := filepath.Join(base, filepath.FromSlash(name))
		if rel, err := filepath.Rel(s.home, absolute); err == nil && rel != ".." && !strings.HasPrefix(rel, ".."+string(filepath.Separator)) {
			if rel == "." {
				return "~"
			}
			return "~/" + filepath.ToSlash(rel)
		}
	}
	if name == "." {
		return label
	}
	return label + "/" + name
}

// Only fixed labels and filenames cross the LLM boundary: arbitrary directory
// names, usernames, and config keys can themselves contain credentials.
func structuralPath(profile, name string) string {
	switch profile {
	case "git-config":
		return "<git>/config"
	case "repo-env":
		profile = "project"
	case "kube":
		return "<kubeconfig>"
	case "aws":
		return "~/.aws/credentials"
	case "history":
		if name == ".bash_history" {
			return "~/.bash_history"
		}
		return "~/.zsh_history"
	}
	scope := map[string]string{"claude": "<claude>", "cursor": "<cursor>", "opencode": "<opencode>", "gcloud": "<gcloud>", "azure": "<azure>", "project": "<project>"}[profile]
	switch name {
	case ".env", ".envrc", "mcp.json", ".mcp.json", "terraform.tfstate", "settings.json", "opencode.json", "opencode.jsonc", "application_default_credentials.json":
		return scope + "/" + name
	}
	switch {
	case strings.HasPrefix(name, ".env."):
		return scope + "/.env.*"
	case strings.HasSuffix(name, ".tfvars.json"):
		return scope + "/*.tfvars.json"
	case strings.HasSuffix(name, ".tfvars"):
		return scope + "/*.tfvars"
	default:
		return scope + "/<config>"
	}
}
