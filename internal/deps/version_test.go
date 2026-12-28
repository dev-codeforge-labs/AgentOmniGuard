package deps

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestCompareVersionsOfEveryEcosystem(t *testing.T) {
	for _, tc := range []struct {
		older, newer string
	}{
		{"1.2.9", "1.10.0"}, {"1.2", "1.2.1"}, {"v1.4.0", "1.5.0"},
		{"1.0.0-rc1", "1.0.0"}, {"1.0.0-alpha.2", "1.0.0-beta.1"}, {"1.0.0-rc.9", "1.0.0-rc.10"},
		{"2.0.0-SNAPSHOT", "2.0.0"}, {"2.0.0-RC1", "2.0.0.RELEASE"}, {"3.0.0.M1", "3.0.0.Final"},
		{"5.0.0-next.3", "5.0.0"}, {"9.0.0-preview.7", "9.0.0-rc.1"}, {"1.0", "1.0.1-rc1"},
		{"1.0rc1", "1.0"}, {"1.0.dev3", "1.0a1"}, {"1.0", "1.0.post1"}, {"31.1-jre", "32.0-jre"},
		{"0.0.0-20230101120000-abcdef123456", "0.0.0-20240101120000-0123456789ab"},
	} {
		if got := CompareVersions(tc.older, tc.newer); got != -1 {
			t.Errorf("CompareVersions(%q, %q) = %d, want -1", tc.older, tc.newer, got)
		}
		if got := CompareVersions(tc.newer, tc.older); got != 1 {
			t.Errorf("CompareVersions(%q, %q) = %d, want 1", tc.newer, tc.older, got)
		}
	}
	// Equal, or in an order that nobody can tell from the text alone.
	for _, tc := range [][2]string{
		{"1.0", "1.0.0"}, {"2.3.12.RELEASE", "2.3.12"}, {"1.0.0+build5", "1.0.0"},
		{"32.0-jre", "32.0-android"}, {"32.0-jre", "32.0"}, {"1.0-2", "1.0"},
	} {
		if a, b := CompareVersions(tc[0], tc[1]), CompareVersions(tc[1], tc[0]); a != 0 || b != 0 {
			t.Errorf("CompareVersions(%q, %q) = %d and %d, want 0", tc[0], tc[1], a, b)
		}
	}
}

func TestIsUnpinnedKnowsRanges(t *testing.T) {
	for _, v := range []string{"^1.2.3", "~1.2", "~=1.4", ">=2.0", ">=1,<2", "1.x", "1.2.x", "1 - 2", "^1 || ^2", "!=1.5",
		"*", "1.*", "1.+", "latest.release", "[1.0,2.0)", "LATEST", "1.0-SNAPSHOT"} {
		if !IsUnpinned(v) {
			t.Errorf("%q must count as unpinned", v)
		}
	}
	for _, v := range []string{"", "1.2.3", "1.0.0-rc1", "2.3.12.RELEASE", "1.0.0+build5", "32.0-jre", "0.0.0-20230101120000-abcdef123456"} {
		if IsUnpinned(v) {
			t.Errorf("%q must count as pinned", v)
		}
	}
}

func TestRangeIsUnpinnedOnlyWithoutLockfile(t *testing.T) {
	root := t.TempDir()
	unpinned := func(dep Dependency) string {
		dep.Name = "lib"
		findings, _ := CheckDiff("apps/web/package.json", nil, MarkLocked(root, "apps/web/package.json", []Dependency{dep}))
		for _, f := range findings {
			if f.RuleID == RuleDepUnpinned {
				return f.Message
			}
		}
		return ""
	}
	caret := Dependency{Ecosystem: EcosystemNPM, Version: "1.2.3", Range: "^1.2.3"}
	wide := Dependency{Ecosystem: EcosystemNPM, Version: ">=1 <3"}
	if msg := unpinned(caret); !strings.Contains(msg, `"^1.2.3"`) {
		t.Errorf("no lockfile, ^1.2.3: %q", msg)
	}
	if unpinned(wide) == "" {
		t.Error("no lockfile, >=1 <3: not reported")
	}
	if msg := unpinned(Dependency{Ecosystem: EcosystemNPM, Version: "1.2.3"}); msg != "" {
		t.Errorf("exact version: %q", msg)
	}

	// The lockfile of a workspace is at its root.
	if err := os.WriteFile(filepath.Join(root, "pnpm-lock.yaml"), []byte("lockfileVersion: 9\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if msg := unpinned(caret) + unpinned(wide); msg != "" {
		t.Errorf("with a lockfile: %q", msg)
	}
	if unpinned(Dependency{Ecosystem: EcosystemNPM, Version: "latest"}) == "" {
		t.Error("latest must be reported even with a lockfile")
	}
	if unpinned(Dependency{Ecosystem: EcosystemPyPI, Version: ">=1"}) == "" {
		t.Error("the lockfile of another ecosystem does not count")
	}
}

func TestPreReleaseToReleaseIsNotADowngrade(t *testing.T) {
	downgraded := func(from, to string) bool {
		findings, _ := CheckDiff("pom.xml", []Dependency{{Name: "a:b", Version: from}}, []Dependency{{Name: "a:b", Version: to}})
		for _, f := range findings {
			if f.RuleID == RuleDepDowngraded {
				return true
			}
		}
		return false
	}
	if downgraded("1.0.0-rc1", "1.0.0") {
		t.Error("1.0.0-rc1 -> 1.0.0 is an upgrade")
	}
	if !downgraded("1.0.0", "1.0.0-rc1") || !downgraded("2.0.0", "1.9.0") {
		t.Error("real downgrades must be reported")
	}
}
