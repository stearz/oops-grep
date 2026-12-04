package internal

import (
	"errors"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strings"
)

const maxFile = 4 << 20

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

type Report struct {
	Findings []Finding `json:"findings"`
	Scanned  int       `json:"files_scanned"`
	Skipped  int       `json:"files_skipped"`
}

type scan struct {
	report       Report
	home         string
	seen, values map[string]struct{}
}

// Scan reads only named hotspots. Missing default targets are normal; an
// unavailable explicit root, unreadable file or oversized candidate is counted.
func Scan(home, project string) Report {
	s := scan{report: Report{Findings: []Finding{}}, seen: map[string]struct{}{}, values: map[string]struct{}{}}
	if home != "" {
		if abs, err := filepath.Abs(home); err == nil {
			s.home = abs
		}
	}
	if s.home == "" {
		s.report.Skipped++
	} else {
		root, err := os.OpenRoot(s.home)
		if err != nil {
			s.report.Skipped++
		} else {
			defer root.Close()
			for _, d := range []struct{ path, profile string }{
				{".claude", "claude"}, {".cursor", "cursor"}, {".config/opencode", "opencode"},
				{".config/gcloud", "gcloud"}, {".azure", "azure"},
				{"projects", "project"}, {"dev", "project"}, {"code", "project"}, {"work", "project"},
			} {
				if isRoot, err := directory(root, d.path); err != nil {
					s.report.Skipped++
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
			} {
				dir := filepath.ToSlash(filepath.Dir(f.path))
				if ok, err := directory(root, dir); err != nil {
					s.report.Skipped++
				} else if ok {
					s.file(root, s.home, f.path, "~", f.profile)
				}
			}
		}
	}
	if project != "" {
		abs, err := filepath.Abs(project)
		if err != nil {
			s.report.Skipped++
		} else if info, err := os.Lstat(abs); err != nil || !info.IsDir() {
			s.report.Skipped++
		} else {
			if root, err := os.OpenRoot(abs); err != nil {
				s.report.Skipped++
			} else {
				defer root.Close()
				s.walk(root, abs, ".", "<project>", "project", 3)
			}
		}
	}
	scrub := scrubber(s.values)
	for i := range s.report.Findings {
		f := &s.report.Findings[i]
		f.Path, f.Key = scrub(f.Path), scrub(f.Key)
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
			return false, fs.ErrInvalid
		}
	}
	return true, nil
}

func (s *scan) walk(root *os.Root, base, start, label, profile string, maxDepth int) {
	_ = fs.WalkDir(root.FS(), start, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			s.report.Skipped++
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
			s.file(root, base, path, label, profile)
		}
		return nil
	})
}

func excludedDir(name, profile string) bool {
	switch name {
	case ".git", ".terraform", "node_modules", "vendor", ".venv", "dist", "build", "cache", ".cache", "logs", "sessions", "transcripts", "history", "debug":
		return true
	}
	return profile == "project" && strings.HasPrefix(name, ".") && name != ".cursor" && name != ".claude" && name != ".opencode"
}

func candidate(name, profile string) bool {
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

func (s *scan) file(root *os.Root, base, name, label, profile string) {
	rel := filepath.FromSlash(name)
	absolute := filepath.Join(base, rel)
	if _, ok := s.seen[absolute]; ok {
		return
	}
	st, err := root.Lstat(rel)
	if errors.Is(err, fs.ErrNotExist) {
		return
	}
	if err != nil {
		s.report.Skipped++
		return
	}
	if !st.Mode().IsRegular() {
		return
	}
	s.seen[absolute] = struct{}{}
	if st.Size() > maxFile {
		s.report.Skipped++
		return
	}
	f, err := root.Open(rel)
	if err != nil {
		s.report.Skipped++
		return
	}
	defer f.Close()
	data, err := io.ReadAll(io.LimitReader(f, maxFile+1))
	text := string(data)
	if err != nil || len(data) > maxFile || strings.IndexByte(text, 0) >= 0 {
		s.report.Skipped++
		return
	}
	s.report.Scanned++
	path := label + "/" + name
	if relHome, err := filepath.Rel(s.home, absolute); s.home != "" && err == nil && relHome != ".." && !strings.HasPrefix(relHome, ".."+string(filepath.Separator)) {
		path = "~/" + filepath.ToSlash(relHome)
	}
	aiPath := structuralPath(profile, filepath.Base(name))
	add := func(line int, m match) {
		s.remember(m.value)
		if m.rule == postgres {
			// The password may also occur by itself in file or field names.
			_, credentials, _ := strings.Cut(m.value, "://")
			userInfo, _, _ := strings.Cut(credentials, "@")
			_, password, _ := strings.Cut(userInfo, ":")
			s.remember(password)
		}
		s.report.Findings = append(s.report.Findings, Finding{Path: path, Line: line, Category: m.rule.category, Key: strings.Clone(m.key),
			Risk: m.rule.risk, Masked: mask(m.rule, m.value), Reaction: m.rule.reaction, aiPath: aiPath, aiKey: m.rule.key})
	}
	// Check Terraform output objects before the generic line rules. A matching
	// provider signature on the same line wins over a generic output-key match.
	if filepath.Base(name) == "terraform.tfstate" {
		scanTFOutputs(text, profile, add)
	}
	lineNumber := 0
	for line := range strings.SplitSeq(text, "\n") {
		lineNumber++
		trimmed := strings.TrimSpace(line)
		if profile != "history" && (strings.HasPrefix(trimmed, "#") || strings.HasPrefix(trimmed, "//") || strings.HasPrefix(trimmed, ";")) {
			continue
		}
		for _, m := range matches(line, profile) {
			add(lineNumber, m)
		}
	}
}

func (s *scan) remember(value string) {
	if _, ok := s.values[value]; value != "" && !ok {
		s.values[strings.Clone(value)] = struct{}{}
	}
}

func scanTFOutputs(text, profile string, add func(int, match)) {
	offset, line := 0, 1
	for _, idx := range tfOutput.FindAllStringSubmatchIndex(text, -1) {
		m, ok := assigned(text, idx, profile)
		if !ok || placeholder(m.value) {
			continue
		}
		line += strings.Count(text[offset:m.start], "\n")
		offset = m.start
		overlaps := false
		for _, sig := range signatures {
			if sig.re.MatchString(m.value) {
				overlaps = true
				break
			}
		}
		if !overlaps {
			add(line, m)
		}
	}
}

// Only fixed labels and filenames cross the LLM boundary: arbitrary directory
// names, usernames, and config keys can themselves contain credentials.
func structuralPath(profile, name string) string {
	switch profile {
	case "kube":
		return "~/.kube/config"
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
	case ".env", "mcp.json", ".mcp.json", "terraform.tfstate", "settings.json", "opencode.json", "opencode.jsonc", "application_default_credentials.json":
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
