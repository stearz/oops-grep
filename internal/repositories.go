package internal

import (
	"errors"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"strings"
)

const discoveryDepth = 6

// Discover Git working trees and Kubernetes configs in the same bounded walk.
func (s *scan) discoverConfigs(root *os.Root, base, label string) {
	_ = fs.WalkDir(root.FS(), ".", func(name string, entry fs.DirEntry, err error) error {
		if err != nil {
			s.issue(s.displayPath(base, name, label), issueReason(err, "walk_failed"))
			return nil
		}
		if name == "." {
			return nil
		}

		// Treat .git files as working tree markers without opening their pointers.
		if entry.Name() == ".git" {
			if entry.IsDir() {
				for _, config := range []string{"config", "config.worktree"} {
					s.file(root, base, path.Join(name, config), label, "git-config", true)
				}
			}
			if entry.IsDir() || entry.Type().IsRegular() {
				s.walk(root, base, path.Dir(name), label, "repo-env", discoveryDepth)
			}
			if entry.IsDir() {
				return fs.SkipDir
			}
			return nil
		}
		depth := strings.Count(name, "/") + 1
		if entry.IsDir() {
			excluded := entry.Name() != ".kube" && excludedDir(entry.Name(), "project")
			homeSystemDir := label == "~" && depth == 1 && skipHomeDiscovery(entry.Name())
			if depth > discoveryDepth || excluded || homeSystemDir {
				return fs.SkipDir
			}
			return nil
		}
		if depth <= discoveryDepth && entry.Type().IsRegular() {
			if profile := kubeconfigProfile(name); profile != "" {
				s.file(root, base, name, label, profile, false)
			}
		}
		return nil
	})
}

// Avoid application and media trees during discovery.
func skipHomeDiscovery(name string) bool {
	switch name {
	case "Library", "Applications", "AppData", "Pictures", "Music", "Movies":
		return true
	}
	return false
}

// Resolve the named link within the home root. Root.Stat and Root.Open also
// confine any links encountered while accessing the resulting relative path.
func homeConfigLink(root *os.Root, home, name string) (string, error) {
	target, err := root.Readlink(name)
	if err != nil {
		return "", err
	}
	if filepath.IsAbs(target) {
		target, err = filepath.Rel(home, target)
		if err != nil {
			return "", err
		}
	} else {
		target = filepath.Join(filepath.Dir(name), target)
	}
	if !filepath.IsLocal(target) {
		return "", errors.New("Git configuration symlink leaves home")
	}
	return target, nil
}
