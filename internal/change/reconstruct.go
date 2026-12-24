package change

import (
	"strings"

	"github.com/dev-codeforge-labs/agentomniguard/internal/model"
)

// ReconstructBaseline recovers the exact pre-edit file text by reverse-applying
// edit fragments last-to-first. Returns ("", false) rather than guessing when
// any fragment is replace-all, has empty NewText, or is ambiguous (0 or >1 hits).
// If current uses CRLF and a fragment is LF-only, retries with CRLF conversion.
func ReconstructBaseline(current string, fragments []model.EditFragment) (string, bool) {
	if len(fragments) == 0 {
		return "", false
	}
	text := current
	for i := len(fragments) - 1; i >= 0; i-- {
		next, ok := reverseFragment(text, fragments[i])
		if !ok {
			return "", false
		}
		text = next
	}
	return text, true
}

func reverseFragment(text string, f model.EditFragment) (string, bool) {
	if f.ReplaceAll || f.NewText == "" {
		return "", false
	}
	if direct, ok := replaceUnique(text, f.NewText, f.OldText); ok {
		return direct, true
	}
	if !strings.Contains(text, "\r\n") || !strings.Contains(f.NewText, "\n") {
		return "", false
	}
	return replaceUnique(text, toCRLF(f.NewText), toCRLF(f.OldText))
}

func replaceUnique(text, find, replacement string) (string, bool) {
	first := strings.Index(text, find)
	if first < 0 {
		return "", false
	}
	if strings.Index(text[first+1:], find) >= 0 {
		return "", false
	}
	return text[:first] + replacement + text[first+len(find):], true
}

func toCRLF(s string) string {
	return strings.ReplaceAll(strings.ReplaceAll(s, "\r\n", "\n"), "\n", "\r\n")
}
