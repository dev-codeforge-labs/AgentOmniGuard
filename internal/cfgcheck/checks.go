package cfgcheck

import (
	"encoding/json"
	"fmt"
	"path/filepath"
	"regexp"
	"sort"
	"strings"

	"github.com/dev-codeforge-labs/agentomniguard/internal/change"
	"github.com/dev-codeforge-labs/agentomniguard/internal/model"
	"github.com/dev-codeforge-labs/agentomniguard/internal/secrets"
	"gopkg.in/yaml.v3"
)

const (
	RuleConfigSecret  = "AOG-CFG-001"
	RuleHardcodedHost = "AOG-CFG-003"
)

// Entry represents one flattened configuration key/value pair with its 1-based line and profile.
type Entry struct {
	Key     string
	Leaf    string
	Value   string
	Profile string
	Line    int
}

var (
	reSpringConfig   = regexp.MustCompile(`(?i)^(?:application|bootstrap)(?:-([a-z0-9._-]+))?\.(?:properties|ya?ml)$`)
	reDotnetSettings = regexp.MustCompile(`(?i)^appsettings(?:\.([a-z0-9._-]+))?\.json$`)
	reEnvFile        = regexp.MustCompile(`(?i)^\.env(?:\.([a-z0-9._-]+))?$`)
	reConfigToml     = regexp.MustCompile(`(?i)^config(?:\.([a-z0-9._-]+))?\.toml$`)

	notSecretEndings = map[string]bool{
		"uri": true, "url": true, "endpoint": true, "header": true, "headername": true,
		"name": true, "type": true, "validity": true, "validityseconds": true,
		"validityinseconds": true, "expiration": true, "expiry": true, "ttl": true,
		"timeout": true, "enabled": true, "path": true, "location": true, "file": true,
		"algorithm": true, "length": true, "size": true, "prefix": true, "issuer": true,
		"storetype": true, "mode": true, "format": true, "parameter": true, "param": true,
		"cookie": true, "attribute": true, "strategy": true, "provider": true,
		"policy": true, "store": true,
	}

	devProfiles = map[string]bool{
		"dev": true, "development": true, "local": true, "test": true, "tests": true,
		"h2": true, "docker": true, "ci": true, "it": true, "e2e": true,
		"demo": true, "sample": true, "samples": true, "example": true, "examples": true,
	}

	notSecretValueRe = regexp.MustCompile(`(?i)^(?:[a-z][a-z0-9+.-]*://.*|classpath:.*|file:.*|[./~].*|-?\d+(?:\.\d+)?[a-z]{0,2}|true|false|on|off|yes|no|none|null)$`)

	// Hard-coded hosts in source code literals (AOG-CFG-003).
	reHardcodedHost = regexp.MustCompile(`(?i)["'` + "`" + `]((?:https?|ws|wss|grpc|jdbc:[a-z0-9:]+)://(?:localhost|127\.0\.0\.1|0\.0\.0\.0|10\.\d{1,3}\.\d{1,3}\.\d{1,3}|192\.168\.\d{1,3}\.\d{1,3}|172\.(?:1[6-9]|2\d|3[01])\.\d{1,3}\.\d{1,3})(?::\d+)?[^"'` + "`" + `\s]*)["'` + "`" + `]`)
	reNonEnvChars   = regexp.MustCompile(`[^A-Za-z0-9]+`)
)

// IsConfigFile reports whether relPath is a recognized application configuration file.
func IsConfigFile(relPath string) bool {
	base := filepath.Base(relPath)
	return reSpringConfig.MatchString(base) ||
		reDotnetSettings.MatchString(base) ||
		reEnvFile.MatchString(base) ||
		reConfigToml.MatchString(base)
}

func profileFromPath(relPath string) string {
	base := filepath.Base(relPath)
	for _, re := range []*regexp.Regexp{reSpringConfig, reDotnetSettings, reEnvFile, reConfigToml} {
		if m := re.FindStringSubmatch(base); m != nil {
			return m[1]
		}
	}
	return ""
}

func isTestResource(relPath string) bool {
	low := strings.ToLower(filepath.ToSlash(relPath))
	return strings.Contains(low, "/test/") || strings.Contains(low, "/tests/") ||
		strings.Contains(low, "src/test/") || strings.HasPrefix(low, "test/")
}

// ParseConfigEntries extracts flat key/value entries with line numbers from
// .properties, .yml/.yaml, .json, .env, or .toml configuration files.
func ParseConfigEntries(relPath, content string) []Entry {
	base := strings.ToLower(filepath.Base(relPath))
	profile := profileFromPath(relPath)
	switch {
	case strings.HasSuffix(base, ".yml") || strings.HasSuffix(base, ".yaml"):
		return parseYAMLConfig(content, profile)
	case strings.HasSuffix(base, ".json"):
		return parseJSONConfig(content, profile)
	case strings.HasSuffix(base, ".properties") || reEnvFile.MatchString(base) || strings.HasSuffix(base, ".toml"):
		return parseKeyValueConfig(content, profile)
	default:
		return nil
	}
}

func parseKeyValueConfig(content, profile string) []Entry {
	var out []Entry
	section := ""
	lines := strings.Split(strings.ReplaceAll(content, "\r\n", "\n"), "\n")
	for i, raw := range lines {
		line := strings.TrimSpace(raw)
		if line == "" || strings.HasPrefix(line, "#") || strings.HasPrefix(line, "!") || strings.HasPrefix(line, "//") {
			continue
		}
		if strings.HasPrefix(line, "[") && strings.HasSuffix(line, "]") {
			section = strings.TrimSpace(line[1 : len(line)-1])
			continue
		}
		line = strings.TrimPrefix(line, "export ")
		sep := strings.IndexAny(line, "=:")
		if sep <= 0 {
			continue
		}
		key := strings.TrimSpace(line[:sep])
		val := strings.TrimSpace(line[sep+1:])
		val = strings.Trim(val, `"'`)
		if section != "" && !strings.Contains(key, ".") {
			key = section + "." + key
		}
		out = append(out, Entry{
			Key:     key,
			Leaf:    leafOf(key),
			Value:   val,
			Profile: profile,
			Line:    i + 1,
		})
	}
	return out
}

func parseYAMLConfig(content, defaultProfile string) []Entry {
	var out []Entry
	dec := yaml.NewDecoder(strings.NewReader(content))
	for {
		var doc yaml.Node
		if err := dec.Decode(&doc); err != nil {
			break
		}
		if len(doc.Content) == 0 {
			continue
		}
		var entries []Entry
		walkYAMLNode(doc.Content[0], "", defaultProfile, &entries)
		// Check for spring.config.activate.on-profile inside multi-doc YAML.
		docProfile := defaultProfile
		for _, e := range entries {
			if e.Key == "spring.config.activate.on-profile" || e.Key == "spring.profiles" {
				docProfile = e.Value
			}
		}
		for i := range entries {
			entries[i].Profile = docProfile
		}
		out = append(out, entries...)
	}
	return out
}

func walkYAMLNode(n *yaml.Node, prefix, profile string, out *[]Entry) {
	if n == nil {
		return
	}
	switch n.Kind {
	case yaml.MappingNode:
		for i := 0; i+1 < len(n.Content); i += 2 {
			k := n.Content[i].Value
			v := n.Content[i+1]
			key := k
			if prefix != "" {
				key = prefix + "." + k
			}
			walkYAMLNode(v, key, profile, out)
		}
	case yaml.SequenceNode:
		for idx, item := range n.Content {
			walkYAMLNode(item, fmt.Sprintf("%s[%d]", prefix, idx), profile, out)
		}
	case yaml.ScalarNode:
		if prefix != "" && n.Tag != "!!null" {
			*out = append(*out, Entry{
				Key:     prefix,
				Leaf:    leafOf(prefix),
				Value:   strings.TrimSpace(n.Value),
				Profile: profile,
				Line:    n.Line,
			})
		}
	}
}

func parseJSONConfig(content, profile string) []Entry {
	var raw map[string]any
	if err := json.Unmarshal([]byte(content), &raw); err != nil {
		return nil
	}
	lines := strings.Split(strings.ReplaceAll(content, "\r\n", "\n"), "\n")
	var out []Entry
	var walk func(prefix string, val any)
	walk = func(prefix string, val any) {
		switch v := val.(type) {
		case map[string]any:
			keys := make([]string, 0, len(v))
			for k := range v {
				keys = append(keys, k)
			}
			sort.Strings(keys)
			for _, k := range keys {
				next := k
				if prefix != "" {
					next = prefix + "." + k
				}
				walk(next, v[k])
			}
		case string:
			leaf := leafOf(prefix)
			out = append(out, Entry{
				Key:     prefix,
				Leaf:    leaf,
				Value:   strings.TrimSpace(v),
				Profile: profile,
				Line:    findJSONKeyLine(lines, leaf),
			})
		}
	}
	walk("", raw)
	return out
}

func findJSONKeyLine(lines []string, leaf string) int {
	needle := `"` + leaf + `"`
	for i, l := range lines {
		if strings.Contains(l, needle) {
			return i + 1
		}
	}
	return 1
}

func leafOf(key string) string {
	clean := regexp.MustCompile(`\[\d+\]`).ReplaceAllString(key, "")
	if idx := strings.LastIndexAny(clean, ".:"); idx >= 0 {
		return clean[idx+1:]
	}
	return clean
}

// CheckConfigSecrets implements AOG-CFG-001 across Spring, .NET, .env, and TOML configs.
func CheckConfigSecrets(relPath, content string) []model.Finding {
	if !IsConfigFile(relPath) {
		return nil
	}
	var out []model.Finding
	for _, entry := range ParseConfigEntries(relPath, content) {
		val := entry.Value
		if val == "" || strings.Contains(val, "${") || strings.Contains(val, "{{") {
			continue
		}
		if formats := secrets.FindKnownFormats(val); len(formats) > 0 {
			msg := fmt.Sprintf("'%s' holds a value in the format of a %s.", entry.Key, formats[0].Kind)
			out = append(out, configSecretFinding(relPath, entry, msg))
			continue
		}
		if isSecretKey(entry.Leaf) && secrets.IsSecretShaped(entry.Leaf, val) &&
			!notSecretValueRe.MatchString(val) && !strings.Contains(val, " ") {
			msg := fmt.Sprintf("'%s' holds a literal value that looks like a secret.", entry.Key)
			out = append(out, configSecretFinding(relPath, entry, msg))
		}
	}
	return out
}

func isSecretKey(leaf string) bool {
	if !secrets.LooksLikeSecretName(leaf) {
		return false
	}
	norm := strings.NewReplacer("-", "", "_", "").Replace(strings.ToLower(leaf))
	for ending := range notSecretEndings {
		if strings.HasSuffix(norm, ending) {
			return false
		}
	}
	return true
}

func isDevProfile(profile string) bool {
	if profile == "" {
		return false
	}
	for _, tok := range regexp.MustCompile(`[-,\s]+`).Split(strings.ToLower(profile), -1) {
		if devProfiles[tok] {
			return true
		}
	}
	return false
}

func configSecretFinding(relPath string, entry Entry, message string) model.Finding {
	sev := model.SeverityBlocker
	if isTestResource(relPath) || isDevProfile(entry.Profile) {
		sev = model.SeverityMajor
	}
	envName := strings.Trim(reNonEnvChars.ReplaceAllString(strings.ToUpper(entry.Key), "_"), "_")
	return model.Finding{
		RuleID:      RuleConfigSecret,
		Title:       "Secret in configuration",
		Category:    model.CategorySecret,
		Severity:    sev,
		Engine:      "config",
		File:        filepath.ToSlash(relPath),
		Line:        entry.Line,
		EndLine:     entry.Line,
		Message:     message + " Configuration files are committed and packaged into the artifact.",
		Remediation: fmt.Sprintf("Replace the value with an environment reference such as ${%s} or a secret manager; rotate the secret if it was ever committed.", envName),
		Detail:      map[string]string{"key": entry.Key},
		Fingerprint: change.ComputeFingerprint(RuleConfigSecret, relPath, entry.Key),
	}
}

// CheckHardcodedHosts implements AOG-CFG-003 on production source files (not tests or config files).
func CheckHardcodedHosts(relPath, content string, isTest bool) []model.Finding {
	if isTest || IsConfigFile(relPath) {
		return nil
	}
	var out []model.Finding
	lines := strings.Split(strings.ReplaceAll(content, "\r\n", "\n"), "\n")
	for i, line := range lines {
		trimmed := strings.TrimSpace(line)
		if strings.HasPrefix(trimmed, "//") || strings.HasPrefix(trimmed, "#") || strings.HasPrefix(trimmed, "*") {
			continue
		}
		if strings.Contains(strings.ToLower(line), "jdbc:h2:") || strings.Contains(strings.ToLower(line), "jdbc:sqlite:") {
			continue
		}
		if m := reHardcodedHost.FindStringSubmatch(line); m != nil {
			msg := fmt.Sprintf("Hard-coded local or private host URL %q in production code.", m[1])
			out = append(out, model.Finding{
				RuleID:      RuleHardcodedHost,
				Title:       "Hard-coded host",
				Category:    model.CategoryConfig,
				Severity:    model.SeverityMajor,
				Engine:      "config",
				File:        filepath.ToSlash(relPath),
				Line:        i + 1,
				EndLine:     i + 1,
				Message:     msg,
				Remediation: "Read the host/URL from environment configuration instead of hard-coding it in source code.",
				Snippet:     trimmed,
				Fingerprint: change.ComputeFingerprint(RuleHardcodedHost, relPath, m[1]),
			})
		}
	}
	return out
}
