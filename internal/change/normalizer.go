package change

import (
	"crypto/sha256"
	"encoding/hex"
	"path/filepath"
	"regexp"
	"strings"

	"github.com/dev-codeforge-labs/agentomniguard/internal/model"
)

// FingerprintVersion is embedded into every persisted cache key; bump when
// normalization rules change.
const FingerprintVersion = 1

var (
	reFileURI      = regexp.MustCompile(`file:/+[^\s'"()<>]*`)
	reWinPath      = regexp.MustCompile(`(^|[^\w])[A-Za-z]:[\\/][^\s:'"()<>|?*]*`)
	rePOSIXPath    = regexp.MustCompile(`(^|[^\w.:/<>])/(?:[\w.$@+-]+/)+[\w.$@+-]*`)
	rePathLine     = regexp.MustCompile(`<path>:\d+(?::\d+)?`)
	reISOTimestamp = regexp.MustCompile(`\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}(?::\d{2}(?:\.\d+)?)?(?:Z|[+-]\d{2}:?\d{2})?`)
	reClockTime    = regexp.MustCompile(`\b\d{2}:\d{2}:\d{2}(?:\.\d+)?\b`)
	reSourceLoc    = regexp.MustCompile(`(\.(?:java|go|cs|py|rs|ts|tsx|js|jsx|html)):\d+(?::\d+)?`)
	reBracketLoc   = regexp.MustCompile(`:\[\d+,\d+\]`)
	reLineWord     = regexp.MustCompile(`(?i)\bline\s+\d+`)
	reColumnWord   = regexp.MustCompile(`(?i)\bcolumn\s+\d+`)
	reColWord      = regexp.MustCompile(`(?i)\bcol\s+\d+`)
	reLambdaClass  = regexp.MustCompile(`\$\$Lambda(?:\$\d+(?:/0x[0-9a-fA-F]+)?|/0x[0-9a-fA-F]+)`)
	reProxyClass   = regexp.MustCompile(`\$\$(?:EnhancerBySpringCGLIB|FastClassBySpringCGLIB|SpringCGLIB|HibernateProxy|ByteBuddy|MockitoMock)\$\$[0-9A-Za-z]+`)
	reLambdaMethod = regexp.MustCompile(`lambda\$([A-Za-z_]\w*)\$\d+`)
	reAnonClass    = regexp.MustCompile(`\$\d+\b`)
	reIdentityHex  = regexp.MustCompile(`@[0-9a-fA-F]{4,}\b`)
	reLongHex      = regexp.MustCompile(`\b0x[0-9a-fA-F]{8,}\b`)
	reISODuration  = regexp.MustCompile(`\bPT[0-9HMS.]+\b`)
	reDuration     = regexp.MustCompile(`\b\d+(?:\.\d+)?\s?(?:ms|millis|milliseconds|s|sec|secs|seconds|min|mins|minutes)\b`)
	reWhitespace   = regexp.MustCompile(`\s+`)
)

// NormalizeMessage strips volatile details (line/col numbers, absolute paths,
// timestamps, durations, hex addresses, synthetic proxy/lambda names) while
// keeping identifiers and literals so finding identity survives unrelated edits.
// Strictly idempotent: NormalizeMessage(NormalizeMessage(s)) == NormalizeMessage(s).
func NormalizeMessage(message string) string {
	if message == "" {
		return ""
	}
	s := message
	// 1. Absolute paths
	s = reFileURI.ReplaceAllString(s, "<path>")
	s = reWinPath.ReplaceAllString(s, "${1}<path>")
	s = rePOSIXPath.ReplaceAllString(s, "${1}<path>")
	s = rePathLine.ReplaceAllString(s, "<path>:<n>")
	// 2. Timestamps & times (before durations/line suffixes)
	s = reISOTimestamp.ReplaceAllString(s, "<timestamp>")
	s = reClockTime.ReplaceAllString(s, "<time>")
	// 3. Line & column locations
	s = reSourceLoc.ReplaceAllString(s, "${1}:<n>")
	s = reBracketLoc.ReplaceAllString(s, ":[<n>,<n>]")
	s = reLineWord.ReplaceAllString(s, "line <n>")
	s = reColumnWord.ReplaceAllString(s, "column <n>")
	s = reColWord.ReplaceAllString(s, "col <n>")
	// 4. Synthetic/generated class & lambda names (before hex)
	s = reLambdaClass.ReplaceAllString(s, "$$$$Lambda<n>")
	s = reProxyClass.ReplaceAllString(s, "$$$$<proxy>")
	s = reLambdaMethod.ReplaceAllString(s, "lambda$$${1}$$<n>")
	s = reAnonClass.ReplaceAllString(s, "$$<n>")
	// 5. Hex addresses (short hex literals kept)
	s = reIdentityHex.ReplaceAllString(s, "@<hex>")
	s = reLongHex.ReplaceAllString(s, "0x<hex>")
	// 6. Durations
	s = reISODuration.ReplaceAllString(s, "<duration>")
	s = reDuration.ReplaceAllString(s, "<duration>")
	// 7. Whitespace
	s = reWhitespace.ReplaceAllString(s, " ")
	return strings.TrimSpace(s)
}

// ComputeFingerprint returns the stable 16-hex SHA-256 fingerprint for a finding.
func ComputeFingerprint(ruleID, relPath, message string) model.Fingerprint {
	raw := ruleID + "|" + slashPath(relPath) + "|" + NormalizeMessage(message)
	sum := sha256.Sum256([]byte(raw))
	return model.Fingerprint(hex.EncodeToString(sum[:])[:16])
}

// ComputeTestFingerprint returns the stable 16-hex fingerprint for a test failure.
func ComputeTestFingerprint(testFQN, exceptionType, message string) model.Fingerprint {
	raw := "TEST|" + testFQN + "|" + exceptionType + "|" + NormalizeMessage(message)
	sum := sha256.Sum256([]byte(raw))
	return model.Fingerprint(hex.EncodeToString(sum[:])[:16])
}

func slashPath(p string) string {
	if p == "" {
		return ""
	}
	return strings.ReplaceAll(filepath.ToSlash(p), `\`, "/")
}
