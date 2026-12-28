package change

import (
	"regexp"
	"strings"
	"sync"

	"github.com/dev-codeforge-labs/agentomniguard/internal/relpath"
)

var globCache sync.Map // map[string]*regexp.Regexp

// MatchGlob matches a '/'-separated project-relative path against an OS-independent
// glob supporting "**/" (zero or more directories), "**" (anything), "*" (one
// path segment), and "?" (one non-slash character).
func MatchGlob(pattern, relPath string) bool {
	pat := relpath.Slash(strings.TrimSpace(pattern))
	if pat == "" {
		return false
	}
	p := relpath.Slash(relPath)
	p = strings.TrimPrefix(p, "./")

	re := compileGlob(pat)
	return re.MatchString(p)
}

// MatchesAnyGlob reports whether relPath matches at least one pattern in globs.
func MatchesAnyGlob(globs []string, relPath string) bool {
	for _, g := range globs {
		if MatchGlob(g, relPath) {
			return true
		}
	}
	return false
}

func compileGlob(pattern string) *regexp.Regexp {
	if cached, ok := globCache.Load(pattern); ok {
		return cached.(*regexp.Regexp)
	}
	var b strings.Builder
	b.WriteByte('^')
	for i := 0; i < len(pattern); {
		switch {
		case strings.HasPrefix(pattern[i:], "**/"):
			b.WriteString("(?:.*/)?")
			i += 3
		case strings.HasPrefix(pattern[i:], "**"):
			b.WriteString(".*")
			i += 2
		case pattern[i] == '*':
			b.WriteString("[^/]*")
			i++
		case pattern[i] == '?':
			b.WriteString("[^/]")
			i++
		default:
			b.WriteString(regexp.QuoteMeta(pattern[i : i+1]))
			i++
		}
	}
	b.WriteByte('$')
	re := regexp.MustCompile(b.String())
	globCache.Store(pattern, re)
	return re
}
