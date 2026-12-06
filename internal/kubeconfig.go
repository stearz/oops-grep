package internal

import (
	"path"
	"strings"
)

const kubeconfigProbeSize = 64 << 10

func kubeconfigProfile(name string) string {
	base := strings.ToLower(path.Base(name))
	inKubeDir := strings.Contains("/"+name, "/.kube/")
	switch {
	case base == "kubeconfig", base == ".kubeconfig", strings.HasPrefix(base, "kubeconfig-"),
		strings.HasPrefix(base, "kubeconfig."), strings.HasSuffix(base, ".kubeconfig"),
		inKubeDir && (base == "config" || strings.HasPrefix(base, "config-")):
		return "kube"
	case base == "config", strings.HasSuffix(base, ".yaml"), strings.HasSuffix(base, ".yml"):
		return "kube-probe"
	default:
		return ""
	}
}

// A Kubeconfig is a v1 Config with at least one of its top-level lists.
func looksLikeKubeconfig(text string) bool {
	var version, kind, hasSection bool
	for line := range strings.SplitSeq(strings.TrimPrefix(text, "\ufeff"), "\n") {
		if len(line) == 0 || line[0] == ' ' || line[0] == '\t' {
			continue
		}
		key, value, ok := strings.Cut(line, ":")
		if !ok {
			continue
		}
		key = strings.Trim(strings.TrimSpace(key), `"'`)
		value, _, _ = strings.Cut(value, "#")
		value = strings.Trim(strings.TrimSpace(value), `"'`)
		switch key {
		case "apiVersion":
			version = value == "v1"
		case "kind":
			kind = value == "Config"
		case "clusters", "contexts", "users":
			hasSection = true
		}
		if version && kind && hasSection {
			return true
		}
	}
	return false
}
