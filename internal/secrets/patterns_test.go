package secrets

import (
	"regexp"
	"strings"
	"testing"
)

func TestFindKnownFormatsAndRedact(t *testing.T) {
	sample := "aws=AKIAIOSFODNN7EXAMPLE gh=ghp_123456789012345678901234567890123456 db=postgres://admin:supersecret@db.internal:5432/app"
	matches := FindKnownFormats(sample)
	if len(matches) != 3 {
		t.Fatalf("expected 3 matches, got %d: %+v", len(matches), matches)
	}
	redacted := Redact(sample, []*regexp.Regexp{regexp.MustCompile(`CUSTOM_[0-9]+`)})
	if strings.Contains(redacted, "AKIAIOSFODNN7EXAMPLE") || strings.Contains(redacted, "ghp_") || strings.Contains(redacted, "supersecret") {
		t.Errorf("secrets leaked after Redact: %s", redacted)
	}
}

func TestIsSecretShapedAndPlaceholders(t *testing.T) {
	if !IsSecretShaped("apiKey", "live_9876543210abcdef") {
		t.Error("expected real apiKey literal to be flagged")
	}
	for _, placeholder := range []string{"", "changeme", "${DB_PASSWORD}", "<secret>", "********", "short"} {
		if IsSecretShaped("dbPassword", placeholder) {
			t.Errorf("placeholder/short %q should not be flagged", placeholder)
		}
	}
	if IsSecretShaped("username", "administrator_long_name") {
		t.Error("non-secret identifier name should not be flagged")
	}
}
