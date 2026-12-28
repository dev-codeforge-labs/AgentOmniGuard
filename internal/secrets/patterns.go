package secrets

import (
	"regexp"
	"sort"
	"strings"
)

// Match identifies one credential-shaped substring found inside arbitrary text.
type Match struct {
	Kind  string
	Start int
	End   int
}

const minSecretValueLen = 8

type formatRule struct {
	kind string
	re   *regexp.Regexp
}

var (
	secretNameRe = regexp.MustCompile(`(?i)(password|passwd|pwd|secret|api[_-]?key|access[_-]?key|token|private[_-]?key|credentials)`)

	// Last words of a name that is about a secret without holding one (tokenUrl, PASSWORD_FIELD).
	notSecretEndings = []string{
		"uri", "url", "endpoint", "header", "headername", "name", "type", "validity", "validityseconds",
		"validityinseconds", "expiration", "expiry", "ttl", "timeout", "enabled", "path", "location", "file",
		"algorithm", "length", "size", "prefix", "issuer", "storetype", "mode", "format", "parameter", "param",
		"cookie", "attribute", "strategy", "provider", "policy", "store",
		"field", "label", "placeholder", "message", "msg", "prompt", "hint", "title", "error", "property",
		"claim", "selector", "column", "regex", "pattern", "scope", "envvar", "route",
	}

	// Values that are a URL, a path, a number or a switch rather than a credential.
	notSecretValueRe = regexp.MustCompile(`(?i)^(?:[a-z][a-z0-9+.-]*://.*|classpath:.*|file:.*|[./~].*|-?\d+(?:\.\d+)?[a-z]{0,2}|true|false|on|off|yes|no|none|null)$`)

	// Several plain words joined by separators: "X-Auth-Token", "app.auth.token".
	wordyIdentifierRe = regexp.MustCompile(`^[A-Za-z]+(?:[._:/-][A-Za-z]+)+$`)
	authSchemeRe      = regexp.MustCompile(`(?i)^(?:bearer|basic)\s+\S+$`)

	placeholderRe = regexp.MustCompile(`(?i)^(change(_?me)?|todo|fixme|n/?a|placeholder|example|dummy|sample|test|your[-_].*)$`)

	knownFormats = []formatRule{
		{kind: "AWS access key", re: regexp.MustCompile(`AKIA[0-9A-Z]{16}`)},
		{kind: "GitHub token", re: regexp.MustCompile(`gh[pousr]_[A-Za-z0-9]{36,}`)},
		{kind: "Slack token", re: regexp.MustCompile(`xox[baprs]-[A-Za-z0-9-]+`)},
		{kind: "Google API key", re: regexp.MustCompile(`AIza[0-9A-Za-z_-]{35}`)},
		{kind: "private key", re: regexp.MustCompile(`-----BEGIN (?:RSA |EC |OPENSSH |DSA )?PRIVATE KEY-----`)},
		{kind: "JWT", re: regexp.MustCompile(`eyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}(?:\.[A-Za-z0-9_-]+)?`)},
		{kind: "JDBC URL with an embedded password", re: regexp.MustCompile(`jdbc:[a-zA-Z0-9:/.@_-]*password=[^&\s;'"` + "`" + `]+`)},
		{kind: "database URI with embedded credentials", re: regexp.MustCompile(`(?i)(?:postgres(?:ql)?|mysql|mariadb|mongodb(?:\+srv)?|redis|amqp)://[^:\s/]+:[^@\s/]{4,}@[^\s/]+`)},
	}
)

// FindKnownFormats scans arbitrary text (source literals, configs, logs, transcripts)
// for known credential shapes, sorted by appearance.
func FindKnownFormats(text string) []Match {
	var matches []Match
	for _, rule := range knownFormats {
		locs := rule.re.FindAllStringIndex(text, -1)
		for _, loc := range locs {
			matches = append(matches, Match{
				Kind:  rule.kind,
				Start: loc[0],
				End:   loc[1],
			})
		}
	}
	sort.Slice(matches, func(i, j int) bool {
		if matches[i].Start != matches[j].Start {
			return matches[i].Start < matches[j].Start
		}
		return matches[i].End > matches[j].End
	})
	return matches
}

// LooksLikeSecretName reports whether an identifier/key name suggests a secret.
func LooksLikeSecretName(identifier string) bool {
	return secretNameRe.MatchString(identifier)
}

// NamesSecretHolder reports whether identifier names something that holds a secret (dbPassword),
// as opposed to something that is merely about one (passwordField, TOKEN_URL).
func NamesSecretHolder(identifier string) bool {
	return LooksLikeSecretName(identifier) && !hasNotSecretEnding(identifier)
}

// IsSecretShaped reports whether identifier looks like a secret holding a
// non-trivial, non-placeholder value (length >= 8).
func IsSecretShaped(identifier, value string) bool {
	v := strings.TrimSpace(value)
	return NamesSecretHolder(identifier) && len(v) >= minSecretValueLen && !IsPlaceholder(v) && !notSecretValueRe.MatchString(v)
}

// IsHardcodedSecret is IsSecretShaped for literals in source code, where constants often hold the
// name of a secret (ACCESS_TOKEN = "access_token") or a sentence about it instead of the secret.
func IsHardcodedSecret(identifier, value string) bool {
	if !IsSecretShaped(identifier, value) {
		return false
	}
	v := strings.TrimSpace(value)
	if strings.ContainsAny(v, " \t\r\n") {
		return authSchemeRe.MatchString(v)
	}
	if wordyIdentifierRe.MatchString(v) && LooksLikeSecretName(v) {
		return false
	}
	return !strings.Contains(normalizeName(identifier), normalizeName(v))
}

func normalizeName(s string) string {
	return strings.NewReplacer("-", "", "_", "", ".", "").Replace(strings.ToLower(s))
}

// IsPlaceholder reports whether rawValue is blank, stars, template syntax, or a known placeholder word.
func IsPlaceholder(rawValue string) bool {
	v := strings.TrimSpace(rawValue)
	if v == "" {
		return true
	}
	if placeholderRe.MatchString(v) {
		return true
	}
	allStars := true
	for _, r := range v {
		if r != '*' && r != 'x' && r != 'X' {
			allStars = false
			break
		}
	}
	if allStars {
		return true
	}
	if (strings.HasPrefix(v, "${") && strings.HasSuffix(v, "}")) ||
		(strings.HasPrefix(v, "<") && strings.HasSuffix(v, ">")) ||
		(strings.HasPrefix(v, "{{") && strings.HasSuffix(v, "}}")) {
		return true
	}
	return false
}

// Redact replaces all known credential formats, values assigned to secret-looking names
// (and optional extra regex patterns) with <redacted:<kind>> for safe handoff/transcript emission.
func Redact(text string, extra []*regexp.Regexp) string {
	out := privateKeyBlockRe.ReplaceAllString(text, "<redacted:private-key>")
	for _, rule := range knownFormats {
		tag := "<redacted:" + strings.ReplaceAll(strings.ToLower(rule.kind), " ", "-") + ">"
		out = rule.re.ReplaceAllString(out, tag)
	}
	out = redactAssignments(out)
	for _, re := range extra {
		if re != nil {
			out = re.ReplaceAllString(out, "<redacted:custom>")
		}
	}
	return out
}
