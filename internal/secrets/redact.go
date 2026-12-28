package secrets

import (
	"path/filepath"
	"regexp"
	"strings"
)

const (
	redactedValue = "<redacted:secret>"

	secretNamePart = `[\w.-]*(?:password|passwd|pwd|secret|api[_-]?key|access[_-]?key|token|private[_-]?key|credentials)[\w.-]*`
	quotedValue    = `"(?:[^"\\\n]|\\.)*"|'(?:[^'\\\n]|\\.)*'|` + "`[^`\n]*`"
)

var (
	// A whole PEM block, including one embedded in a string literal with escaped newlines.
	privateKeyBlockRe = regexp.MustCompile(`-----BEGIN [A-Z ]*PRIVATE KEY-----[\sA-Za-z0-9+/=:,\\"'-]*?-----END [A-Z ]*PRIVATE KEY-----`)

	// password = "x", "password": "x", password: &str = "x", put("password", "x"), name="password" value="x"
	quotedAssignmentRe = regexp.MustCompile(`(?i)(` + secretNamePart + `)(["'` + "`" + `]?[^"'` + "`" + `\n;=(){}]{0,40}(?::=|=>|[:=,(])\s*)(` + quotedValue + `)`)

	// DB_PASSWORD=x (shell / .env): the upper-case name with no blanks is enough evidence.
	envAssignmentRe = regexp.MustCompile(`\b([A-Z0-9_]*(?:PASSWORD|PASSWD|PWD|SECRET|API_?KEY|ACCESS_?KEY|TOKEN|PRIVATE_?KEY|CREDENTIALS)[A-Z0-9_]*)(=)([^\s"'` + "`" + `;,&()<>]+)`)

	// password: x / token=x without quotes: ordinary code looks the same, so the value decides.
	bareAssignmentRe = regexp.MustCompile(`(?i)(` + secretNamePart + `)(["']?\s*(?::=|=>|[:=])\s*)([^\s"'` + "`" + `;,&()<>{}\[\]]+)`)

	connectionPasswordRe = regexp.MustCompile(`(?i)(;\s*(?:password|pwd)\s*=\s*|\b(?:password|pwd)=)([^;"'\s()<>]+)(;|")`)
	xmlElementRe         = regexp.MustCompile(`(?i)(<(` + secretNamePart + `)(?:\s[^<>]*)?>)([^<>\n]+)(</)`)
	cliFlagRe            = regexp.MustCompile(`(?i)(--?` + secretNamePart + `)(\s+)([^\s"'` + "`" + `<>-][^\s"'` + "`" + `<>]*)`)
	bearerRe             = regexp.MustCompile(`(?i)\b(bearer|basic)(\s+)([A-Za-z0-9._~+/=-]{12,})`)

	// One "key: value" / "key=value" line of a configuration file.
	configLineRe = regexp.MustCompile(`^(\s*(?:-\s+)?(?:export\s+)?["']?)([\w.\-\[\]/]+)(["']?\s*[:=]\s*)(.*)$`)
	// Configuration keys are short and unambiguous, so a wider list than secretNameRe is safe here.
	configSecretKeyRe = regexp.MustCompile(`(?i)(pass|pwd|secret|token|key|credential|auth|salt|signature|dsn|connectionstring)`)
	blockScalarRe     = regexp.MustCompile(`^[|>][-+0-9]*(?:\s+#.*)?$`)
	envFileRe         = regexp.MustCompile(`(?i)(?:^\.env(?:\..+)?|\.env)$`)
	plainSwitchRe     = regexp.MustCompile(`(?i)^(?:-?\d+(?:\.\d+)?|true|false|on|off|yes|no|null)$`)
)

// RedactFile masks the secret values of one file before its content leaves the project.
// Configuration files are masked by key, whatever the value looks like; any other file only
// gets the generic rules of Redact. Comments and unrelated keys are preserved.
func RedactFile(relPath, content string) string {
	base := strings.ToLower(filepath.Base(relPath))
	isEnv := envFileRe.MatchString(base)
	switch filepath.Ext(base) {
	case ".yml", ".yaml", ".properties", ".json", ".toml", ".ini", ".conf", ".cfg":
	default:
		if !isEnv {
			return Redact(content, nil)
		}
	}
	content = privateKeyBlockRe.ReplaceAllString(content, "<redacted:private-key>")
	lines := strings.Split(content, "\n")
	maskDeeperThan := -1 // indentation of a secret key whose value continues on the next lines
	for i, line := range lines {
		trimmed := strings.TrimSpace(line)
		indent := len(line) - len(strings.TrimLeft(line, " \t"))
		if maskDeeperThan >= 0 && trimmed != "" {
			isItem := strings.HasPrefix(trimmed, "- ") && indent >= maskDeeperThan
			if indent > maskDeeperThan || isItem {
				lines[i] = line[:indent] + redactedValue
				continue
			}
			maskDeeperThan = -1
		}
		m := configLineRe.FindStringSubmatch(line)
		if m == nil {
			continue
		}
		lead, key, sep, value := m[1], m[2], m[3], strings.TrimSpace(m[4])
		secretKey := configSecretKeyRe.MatchString(key) && !hasNotSecretEnding(key)
		switch {
		case value == "":
			// "passwords:" followed by a list; nested maps are handled key by key.
			if secretKey && i+1 < len(lines) && strings.HasPrefix(strings.TrimSpace(lines[i+1]), "- ") {
				maskDeeperThan = indent
			}
		case secretKey && blockScalarRe.MatchString(value):
			maskDeeperThan = indent
		case strings.HasPrefix(value, "{") || strings.HasPrefix(value, "["):
			if secretKey && strings.HasPrefix(value, "[") && value != "[" {
				lines[i] = lead + key + sep + redactedValue
			}
		case secretKey && !isTemplateRef(value), isEnv && !plainSwitchRe.MatchString(value) && !strings.HasPrefix(trimmed, "#"):
			lines[i] = lead + key + sep + redactConfigValue(value)
			if strings.HasSuffix(value, `\`) && i+1 < len(lines) {
				lines[i+1] = redactedValue
			}
		}
	}
	return Redact(strings.Join(lines, "\n"), nil)
}

// redactConfigValue keeps the JSON punctuation around a masked value readable.
func redactConfigValue(value string) string {
	if strings.HasPrefix(value, `"`) {
		if strings.HasSuffix(value, `",`) {
			return `"` + redactedValue + `",`
		}
		return `"` + redactedValue + `"`
	}
	return redactedValue
}

func redactAssignments(text string) string {
	out := replaceValue(quotedAssignmentRe, text, func(name, value string) bool {
		inner := value[1 : len(value)-1]
		return strings.TrimSpace(inner) != "" && !isTemplateRef(inner) && !hasNotSecretEnding(name)
	}, true)
	out = replaceValue(envAssignmentRe, out, func(name, value string) bool {
		return !strings.HasPrefix(value, "$") && !hasNotSecretEnding(name)
	}, false)
	out = replaceValue(bareAssignmentRe, out, func(name, value string) bool {
		return !hasNotSecretEnding(name) && looksLikeCredential(value)
	}, false)
	out = replaceValue(cliFlagRe, out, func(name, value string) bool {
		return !strings.HasPrefix(value, "$") && !hasNotSecretEnding(name)
	}, false)
	out = replaceValue(bearerRe, out, func(_, value string) bool { return looksLikeCredential(value) }, false)
	out = connectionPasswordRe.ReplaceAllString(out, "${1}"+redactedValue+"${3}")
	return xmlElementRe.ReplaceAllStringFunc(out, func(match string) string {
		m := xmlElementRe.FindStringSubmatch(match)
		if hasNotSecretEnding(m[2]) || isTemplateRef(m[3]) {
			return match
		}
		return m[1] + redactedValue + m[4]
	})
}

// replaceValue masks the third group (value) of re wherever shouldRedact(first group, value) holds.
func replaceValue(re *regexp.Regexp, text string, shouldRedact func(name, value string) bool, quoted bool) string {
	return re.ReplaceAllStringFunc(text, func(match string) string {
		m := re.FindStringSubmatch(match)
		if !shouldRedact(m[1], m[3]) {
			return match
		}
		if quoted {
			q := m[3][:1]
			return m[1] + m[2] + q + redactedValue + q
		}
		return m[1] + m[2] + redactedValue
	})
}

// looksLikeCredential tells hunter2-style values from code such as `password: string`.
func looksLikeCredential(value string) bool {
	return len(value) >= 6 && strings.ContainsAny(value, "0123456789!@#$%^*") && !strings.HasPrefix(value, "$")
}

func hasNotSecretEnding(name string) bool {
	norm := normalizeName(name)
	for _, ending := range notSecretEndings {
		if strings.HasSuffix(norm, ending) {
			return true
		}
	}
	return false
}

// isTemplateRef reports whether value only refers to a secret kept elsewhere: ${DB_PASSWORD}, {{ token }}.
// A default inside the reference (${DB_PASSWORD:hunter2}) is a literal secret, so it does not count.
func isTemplateRef(value string) bool {
	v := strings.Trim(strings.TrimRight(strings.TrimSpace(value), ","), `"'`)
	if strings.HasPrefix(v, "${") && strings.HasSuffix(v, "}") {
		return !strings.Contains(v, ":")
	}
	return (strings.HasPrefix(v, "{{") && strings.HasSuffix(v, "}}")) ||
		(strings.HasPrefix(v, "<") && strings.HasSuffix(v, ">"))
}
