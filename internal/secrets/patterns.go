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

// IsSecretShaped reports whether identifier looks like a secret holding a
// non-trivial, non-placeholder value (length >= 8).
func IsSecretShaped(identifier, value string) bool {
	return LooksLikeSecretName(identifier) && len(strings.TrimSpace(value)) >= minSecretValueLen && !IsPlaceholder(value)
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

// Redact replaces all known credential formats (and optional extra regex patterns)
// with <redacted:<kind>> for safe handoff/transcript emission.
func Redact(text string, extra []*regexp.Regexp) string {
	out := text
	for _, rule := range knownFormats {
		tag := "<redacted:" + strings.ReplaceAll(strings.ToLower(rule.kind), " ", "-") + ">"
		out = rule.re.ReplaceAllString(out, tag)
	}
	for _, re := range extra {
		if re != nil {
			out = re.ReplaceAllString(out, "<redacted:custom>")
		}
	}
	return out
}
