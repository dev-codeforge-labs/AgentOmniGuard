package deps

import (
	"cmp"
	"os"
	"path/filepath"
	"regexp"
	"strings"
)

// reXRange matches npm x-ranges such as "1.x".
var reXRange = regexp.MustCompile(`(?:^|\.)[xX](?:\.|$)`)

// IsRange reports whether version uses the range operators of npm, Cargo, Poetry or PEP 440,
// ecosystems where a lockfile can still fix the version that gets installed.
func IsRange(version string) bool {
	return strings.ContainsAny(version, "^~<>|") || strings.Contains(version, "!=") || strings.Contains(version, " - ") || reXRange.MatchString(version)
}

// isFloating reports whether version is a snapshot, a wildcard, a moving tag or a Maven or NuGet range.
func isFloating(version string) bool {
	upper := strings.ToUpper(strings.TrimSpace(version))
	return strings.Contains(upper, "SNAPSHOT") || upper == "RELEASE" ||
		upper == "LATEST" || strings.HasPrefix(upper, "LATEST.") || // Gradle: latest.release
		strings.HasSuffix(upper, "+") || // Gradle: 1.+
		strings.ContainsAny(upper, "[](),*")
}

// IsUnpinned reports whether version is anything but one exact released version.
func IsUnpinned(version string) bool {
	return IsRange(version) || isFloating(version)
}

// lockfiles lists, by ecosystem, the files that record the exact versions behind declared ranges.
var lockfiles = map[string][]string{
	EcosystemNPM:    {"package-lock.json", "npm-shrinkwrap.json", "yarn.lock", "pnpm-lock.yaml", "bun.lock", "bun.lockb"},
	EcosystemPyPI:   {"uv.lock", "poetry.lock", "pdm.lock", "Pipfile.lock", "pylock.toml"},
	EcosystemCrates: {"Cargo.lock"},
}

// MarkLocked returns list with Locked set where a lockfile fixes the version. The lockfile is next to
// the manifest or, in a workspace, in one of the folders above it up to projectRoot.
func MarkLocked(projectRoot, manifestRel string, list []Dependency) []Dependency {
	locked := make(map[string]bool, 1)
	out := make([]Dependency, len(list))
	for i, d := range list {
		known, seen := locked[d.Ecosystem]
		if !seen {
			known = hasLockfile(projectRoot, manifestRel, lockfiles[d.Ecosystem])
			locked[d.Ecosystem] = known
		}
		d.Locked = known
		out[i] = d
	}
	return out
}

func hasLockfile(projectRoot, manifestRel string, names []string) bool {
	for dir := filepath.Dir(filepath.FromSlash(manifestRel)); ; dir = filepath.Dir(dir) {
		for _, name := range names {
			if info, err := os.Stat(filepath.Join(projectRoot, dir, name)); err == nil && !info.IsDir() {
				return true
			}
		}
		if parent := filepath.Dir(dir); parent == dir {
			return false
		}
	}
}

// Ranks of version qualifiers. A number, or no qualifier at all, counts as rankRelease.
const (
	rankUnknown = iota
	rankDev
	rankAlpha
	rankBeta
	rankPreview
	rankCandidate
	rankSnapshot
	rankRelease
	rankPatch
)

var qualifierRanks = map[string]int{
	"dev": rankDev, "nightly": rankDev,
	"a": rankAlpha, "alpha": rankAlpha,
	"b": rankBeta, "beta": rankBeta,
	"m": rankPreview, "milestone": rankPreview, "pre": rankPreview, "preview": rankPreview,
	"canary": rankPreview, "next": rankPreview, "experimental": rankPreview, "insiders": rankPreview,
	"c": rankCandidate, "cr": rankCandidate, "rc": rankCandidate,
	"snapshot": rankSnapshot,
	"ga":       rankRelease, "final": rankRelease, "release": rankRelease,
	"post": rankPatch, "sp": rankPatch,
}

// CompareVersions compares two versions of any ecosystem ("1.10.2" vs "1.2.9", "1.0.0-rc1" vs "1.0.0").
// Returns -1 if a < b, +1 if a > b, and 0 if they are equal or their order is not known, such as
// between "32.0-jre" and "32.0-android".
func CompareVersions(a, b string) int {
	pa, pb := splitVersion(a), splitVersion(b)
	for i := range max(len(pa), len(pb)) {
		var ta, tb versionToken
		if i < len(pa) {
			ta = pa[i]
		}
		if i < len(pb) {
			tb = pb[i]
		}
		if ta.isNumber() && tb.isNumber() {
			// "1.0-2" is a later build in Maven and a pre-release in SemVer.
			if (ta.text == "" && tb.dashed) || (tb.text == "" && ta.dashed) {
				return 0
			}
			if c := compareNumbers(ta.text, tb.text); c != 0 {
				return c
			}
			continue
		}
		if ta.text == tb.text {
			continue
		}
		ra, rb := ta.rank(), tb.rank()
		if ra == rankUnknown || rb == rankUnknown {
			return 0
		}
		if ra != rb {
			return cmp.Compare(ra, rb)
		}
	}
	return 0
}

// versionToken is one run of digits or letters; the zero value stands for a missing one.
type versionToken struct {
	text   string
	dashed bool // the version has a "-" before it
}

func (t versionToken) isNumber() bool { return t.text == "" || (t.text[0] >= '0' && t.text[0] <= '9') }

func (t versionToken) rank() int {
	if t.isNumber() {
		return rankRelease
	}
	return qualifierRanks[t.text]
}

// compareNumbers compares digit runs of any length: timestamps do not fit in every integer.
func compareNumbers(a, b string) int {
	a, b = strings.TrimLeft(a, "0"), strings.TrimLeft(b, "0")
	if c := cmp.Compare(len(a), len(b)); c != 0 {
		return c
	}
	return strings.Compare(a, b)
}

var reVersionToken = regexp.MustCompile(`[0-9]+|[a-z]+|-`)

func splitVersion(v string) []versionToken {
	v, _, _ = strings.Cut(strings.ToLower(strings.TrimSpace(v)), "+") // build metadata has no order
	var out []versionToken
	dashed := false
	for _, text := range reVersionToken.FindAllString(strings.TrimPrefix(v, "v"), -1) {
		if text == "-" {
			dashed = true
			continue
		}
		out = append(out, versionToken{text: text, dashed: dashed})
	}
	return out
}
