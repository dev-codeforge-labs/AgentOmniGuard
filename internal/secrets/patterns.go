package secrets

import (
	"fmt"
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

const (
	minSecretValueLen = 8

	secretWords = `password|passwd|pwd|secret|api[_-]?key|access[_-]?key|token|private[_-]?key|credentials`
)

type formatRule struct {
	kind string
	re   *regexp.Regexp
}

var (
	secretNameRe = regexp.MustCompile(`(?i)(?:` + secretWords + `)`)

	// Names of values that must be unpredictable, which also covers what identifies a session.
	unpredictableNameRe = regexp.MustCompile(`(?i)(?:token|password|passwd|pwd|secret|salt|nonce|otp|session|api[_-]?key|access[_-]?key|private[_-]?key|credential)`)

	// Tokens that are counted or parsed, not presented: maxTokens, tokenizer.
	countedTokenRe = regexp.MustCompile(`(?i)tokeni[sz]\w*|(?:max|min|num|total|prompt|completion|input|output|cached)[_-]?tokens?`)

	// Last words of a name that is about a secret without holding one (tokenUrl, PASSWORD_FIELD).
	notSecretEndings = []string{
		"uri", "url", "endpoint", "header", "headername", "name", "type", "validity", "validityseconds",
		"validityinseconds", "expiration", "expiry", "ttl", "timeout", "enabled", "path", "location", "file",
		"algorithm", "length", "size", "prefix", "issuer", "storetype", "mode", "format", "parameter", "param",
		"cookie", "attribute", "strategy", "provider", "policy", "store",
		"field", "label", "placeholder", "message", "msg", "prompt", "hint", "title", "error", "property",
		"claim", "selector", "column", "regex", "pattern", "scope", "envvar", "route",
	}

	tokenWordRe = regexp.MustCompile(`(?i)tokens?`)

	// Values that are a URL, a path, a number or a switch rather than a credential.
	notSecretValueRe = regexp.MustCompile(`(?i)^(?:[a-z][a-z0-9+.-]*://.*|classpath:.*|file:.*|[./~].*|-?\d+(?:\.\d+)?[a-z]{0,2}|true|false|on|off|yes|no|none|null)$`)

	// Several plain words joined by separators: "X-Auth-Token", "app.auth.token".
	wordyIdentifierRe = regexp.MustCompile(`^[A-Za-z]+(?:[._:/-][A-Za-z]+)+$`)
	templateRe        = regexp.MustCompile(`[${]\{|\{[\w.]*\}|<[\w-]+>`)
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
			if templateRe.MatchString(text[loc[0]:loc[1]]) {
				continue // "postgres://{user}:{password}@host" is filled in elsewhere
			}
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

// InCode is the only judge of literals in source code. It returns what is wrong with value, a string
// assigned to name ("" when it is not assigned to anything), or "" when it is not a secret.
func InCode(name, value string) string {
	if kind := knownFormat(value); kind != "" {
		return fmt.Sprintf("String literal contains a %s.", kind)
	}
	// Constants often hold the name of a secret (ACCESS_TOKEN = "access_token") or a sentence about
	// it instead of the secret.
	v := strings.TrimSpace(value)
	switch {
	case !isSecretShaped(name, v),
		strings.ContainsAny(v, " \t\r\n") && !authSchemeRe.MatchString(v),
		wordyIdentifierRe.MatchString(v) && secretNameRe.MatchString(v),
		onlyNamesToken(name) && !strings.ContainsAny(v, "0123456789"),
		strings.Contains(normalizeName(name), normalizeName(v)):
		return ""
	}
	return fmt.Sprintf("Hard-coded secret literal assigned to '%s'.", name)
}

// InConfig is InCode for the entries of configuration files. There a key always holds its value, so
// "jwt.secret: my-super-secret-key" is a weak secret and not the name of one.
func InConfig(key, leaf, value string) string {
	if kind := knownFormat(value); kind != "" {
		return fmt.Sprintf("'%s' holds a value in the format of a %s.", key, kind)
	}
	v := strings.TrimSpace(value)
	if !isSecretShaped(leaf, v) || strings.Contains(v, " ") {
		return ""
	}
	return fmt.Sprintf("'%s' holds a literal value that looks like a secret.", key)
}

// onlyNamesToken reports whether "token" is all that makes name look secret. In a lexer or an editor
// it is a piece of text (token = "string.quoted"), while real tokens practically always have digits.
func onlyNamesToken(name string) bool {
	return !secretNameRe.MatchString(tokenWordRe.ReplaceAllString(name, ""))
}

func knownFormat(value string) string {
	if found := FindKnownFormats(value); len(found) > 0 {
		return found[0].Kind
	}
	return ""
}

// NamesSecretHolder reports whether identifier names something that holds a secret (dbPassword),
// as opposed to something that is merely about one (passwordField, TOKEN_URL).
func NamesSecretHolder(identifier string) bool {
	return secretNameRe.MatchString(countedTokenRe.ReplaceAllString(identifier, "")) && !hasNotSecretEnding(identifier)
}

// NeedsStrongRandom reports whether identifier names a value that an attacker must not guess.
func NeedsStrongRandom(identifier string) bool {
	return unpredictableNameRe.MatchString(identifier)
}

// MayHoldSecret is the widest judge, for output that must not leak: masking too much is harmless.
func MayHoldSecret(name string) bool {
	return configSecretKeyRe.MatchString(name)
}

func isSecretShaped(identifier, v string) bool {
	return NamesSecretHolder(identifier) && len(v) >= minSecretValueLen && !IsPlaceholder(v) &&
		!notSecretValueRe.MatchString(v) && !strings.Contains(v, "${") && !strings.Contains(v, "{{")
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
