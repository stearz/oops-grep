package internal

import (
	"encoding/json"
	"regexp"
	"strings"
)

type rule struct{ category, risk, key, prefix, reaction string }

var (
	openai      = rule{"openai", "high", "OPENAI_API_KEY", "sk-", "Revoke the API key, issue a scoped replacement, and check recent usage and billing."}
	anthropic   = rule{"anthropic", "high", "ANTHROPIC_API_KEY", "sk-ant-", "Revoke the API key, issue a replacement, and review workspace usage."}
	github      = rule{"github", "high", "GITHUB_TOKEN", "", "Revoke the token, review account or organization audit events and replace it with a narrower credential."}
	aws         = rule{"aws", "high", "AWS_CREDENTIAL", "", "Deactivate or revoke the credential, check CloudTrail and migrate to short-lived role credentials."}
	gcloud      = rule{"gcloud", "high", "GOOGLE_CREDENTIAL", "", "Revoke the token or service-account key and review Cloud Audit Logs; use short-lived credentials."}
	azure       = rule{"azure", "high", "AZURE_CREDENTIAL", "", "Revoke the session or rotate the app credential, then review Entra sign-in and audit logs."}
	kube        = rule{"kubernetes", "high", "KUBERNETES_CREDENTIAL", "", "Revoke or rotate the credential at its issuer, review Kubernetes audit logs, and refresh kubeconfigs."}
	cert        = rule{"kubernetes", "low", "client-certificate-data", "", "An embedded certificate is usually public. Check its paired private key and expiry before deciding to rotate."}
	postgres    = rule{"postgres", "high", "DATABASE_URL", "", "Rotate the database password, review connections, and replace the credential-bearing URL in dependent clients."}
	bearer      = rule{"bearer", "high", "Authorization", "", "Identify the issuer, revoke the token and review requests or sessions made with it."}
	private     = rule{"private-key", "high", "PRIVATE_KEY", "", "Replace the key and revoke its associated authorization; review use of the old key."}
	tfSensitive = rule{"terraform-sensitive", "medium", "SENSITIVE_OUTPUT", "", "Check what the sensitive output contains and who can read the state. If it contains a live credential, rotate it at the issuer and restrict access to state and backups."}
	gitURL      = rule{"git-credential", "high", "GIT_URL", "", "Verify the credential in the Git URL, rotate it if live, and use a credential helper or SSH for Git authentication."}
	gitHeader   = rule{"git-credential", "high", "GIT_AUTH_HEADER", "", "Verify the credential in the Git HTTP header, rotate it if live, and remove the inline header from Git configuration."}
	generic     = rule{"credential", "medium", "CREDENTIAL_FIELD", "", "Confirm what the value grants, revoke or rotate if live, and check copies in logs, backups and Git history."}
)

type signature struct {
	re   *regexp.Regexp
	rule rule
}

var signatures = []signature{
	{regexp.MustCompile(`(?i)postgres(?:ql)?://[^\s:/@"']+:[^\s/@"']+@[^\s"'<>]+`), postgres},
	{regexp.MustCompile(`(?i)\bauthorization["']?\s*:\s*["']?bearer\s+([-a-zA-Z0-9._~+/=%]+)`), bearer},
	{regexp.MustCompile(`\bsk-ant-[a-zA-Z0-9_-]{16,}`), anthropic},
	{regexp.MustCompile(`\bsk-[a-zA-Z0-9_-]{20,}`), openai},
	{regexp.MustCompile(`\b(?:gh[pousr]_[a-zA-Z0-9]{20,}|github_pat_[a-zA-Z0-9_]{20,})`), github},
	{regexp.MustCompile(`\b(?:AKIA|ASIA)[A-Z0-9]{16}\b`), aws},
}

var gitConfigSignatures = []signature{
	{regexp.MustCompile(`(?i)\bhttps?://[^\s:/@"'<>]+:[^\s/@"'<>]+@[^\s"'<>\]]+`), gitURL},
	{regexp.MustCompile(`(?i)^[\t ]*extraheader[\t ]*=[\t ]*"?authorization:[\t ]*(?:basic|bearer)[\t ]+([-a-zA-Z0-9._~+/=%]+)`), gitHeader},
}

const valuePattern = `("(?:[^"\\]|\\.)*"|'[^']*'|[^\s"',;{}\[\]#]+)`

var assignment = regexp.MustCompile(`["']?([a-zA-Z_][a-zA-Z0-9_.-]*)["']?[\t ]*[:=][\t ]*` + valuePattern)
var exports = regexp.MustCompile(`\bexport[\t ]+([a-zA-Z_][a-zA-Z0-9_]*)=` + valuePattern)

var normalizeKey = strings.NewReplacer("-", "_", ".", "_")

func classify(key, target string) (rule, bool) {
	k := strings.ToLower(normalizeKey.Replace(key))
	switch k {
	case "client_certificate_data":
		return cert, true
	case "client_key_data":
		return kube, true
	case "openai_api_key":
		return openai, true
	case "anthropic_api_key":
		return anthropic, true
	case "github_token", "gh_token", "github_pat":
		return github, true
	case "aws_access_key_id", "aws_secret_access_key", "aws_session_token":
		return aws, true
	case "google_api_key", "gcloud_access_token":
		return gcloud, true
	case "azure_client_secret", "azure_storage_key":
		return azure, true
	case "private_key", "ssh_private_key":
		if target == "gcloud" {
			return gcloud, true
		}
		return private, true
	case "token", "client_secret", "refresh_token", "access_token", "accesstoken", "refreshtoken", "clientsecret":
		switch target {
		case "kube":
			return kube, true
		case "gcloud":
			return gcloud, true
		case "azure":
			return azure, true
		}
		return generic, true
	case "api_key", "apikey", "secret", "password", "passwd", "access_key", "secret_key":
		return generic, true
	}
	for _, suffix := range []string{"_token", "_api_key", "_secret", "_secret_key", "_access_key", "_password", "_passwd", "_private_key"} {
		if strings.HasSuffix(k, suffix) {
			return generic, true
		}
	}
	return rule{}, false
}

func placeholder(value string) bool {
	v := strings.ToLower(strings.TrimSpace(value))
	switch v {
	case "", "null", "true", "false", "~", "|", ">", "changeme", "replace-me", "your-api-key", "your-token", "redacted", "****":
		return true
	}
	return strings.HasPrefix(v, "$") || strings.HasPrefix(v, "{{") || strings.HasPrefix(v, "<") || strings.HasPrefix(v, "{env:") || strings.HasPrefix(v, "{file:") || strings.HasPrefix(v, "var.") || strings.HasPrefix(v, "env(")
}

type match struct {
	rule       rule
	key, value string
	start, end int
}

func matches(line, target string, remember func(string)) []match {
	var found []match
	var occupied []bool
	add := func(m match) {
		if placeholder(m.value) {
			return
		}
		if occupied == nil {
			occupied = make([]bool, len(line))
		}
		for _, used := range occupied[m.start:m.end] {
			if used {
				return
			}
		}
		for i := m.start; i < m.end; i++ {
			occupied[i] = true
		}
		found = append(found, m)
	}
	addSignatures := func(rules []signature) {
		for _, sig := range rules {
			if target == "history" && sig.rule != bearer {
				continue
			}
			for _, idx := range sig.re.FindAllStringSubmatchIndex(line, -1) {
				start, end := idx[len(idx)-2], idx[len(idx)-1]
				add(match{sig.rule, sig.rule.key, line[start:end], start, end})
			}
		}
	}
	if target == "git-config" {
		addSignatures(gitConfigSignatures)
	}
	addSignatures(signatures)
	pattern := assignment
	if target == "history" {
		pattern = exports
	}
	for _, idx := range pattern.FindAllStringSubmatchIndex(line, -1) {
		key := line[idx[2]:idx[3]]
		if target == "history" && !historyKey(key) {
			continue
		}
		if m, ok := assigned(line, idx, target); ok {
			if !placeholder(m.value) {
				// Keep the entire recognized value even when a signature wins the finding.
				remember(m.value)
				if line[idx[4]] == '"' && strings.ContainsRune(m.value, '\\') {
					var decoded string
					if json.Unmarshal([]byte(line[idx[4]:idx[5]]), &decoded) == nil {
						remember(decoded)
					}
				}
			}
			add(m)
		}
	}
	return found
}

func historyKey(key string) bool {
	key = strings.ToUpper(key)
	return key == "PASSWORD" || strings.HasSuffix(key, "PASSWORD") || strings.HasSuffix(key, "_TOKEN") || strings.HasSuffix(key, "_KEY") || strings.HasSuffix(key, "_SECRET")
}

func assigned(text string, idx []int, target string) (match, bool) {
	key := text[idx[2]:idx[3]]
	r, ok := classify(key, target)
	if !ok && target == "history" {
		r, ok = generic, true
	}
	start, end := idx[4], idx[5]
	if q := text[start]; q == '\'' || q == '"' {
		start++
		end--
	}
	return match{r, key, text[start:end], start, end}, ok
}
