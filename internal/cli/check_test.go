package cli

import (
	"path/filepath"
	"strings"
	"testing"
)

const brokenGo = "package x\n\nfunc A( {\n"

func mustExit(t *testing.T, code int, out string, wantCode int, wants ...string) {
	t.Helper()
	if code != wantCode {
		t.Fatalf("expected exit %d, got %d:\n%s", wantCode, code, out)
	}
	for _, want := range wants {
		if !strings.Contains(out, want) {
			t.Fatalf("expected %q in:\n%s", want, out)
		}
	}
}

func TestCheckOutsideGitDoesNotClaimAPass(t *testing.T) {
	t.Parallel()
	s := newSession(t, t.TempDir())
	goModule(s, map[string]string{"pkg/a.go": brokenGo, "node_modules/lib/b.go": brokenGo})

	for _, args := range [][]string{{"check"}, {"check", "--full"}} {
		code, out := s.run("", args...)
		mustExit(t, code, out, ExitEnvironment, "git repository")
		if strings.Contains(out, "PASS") {
			t.Fatalf("%v claims a PASS:\n%s", args, out)
		}
	}
	// Named folders are still checked, every file in them, without the excluded ones.
	code, out := s.run("", "check", ".")
	mustExit(t, code, out, ExitBlock, "AOG-SYN-001", "pkg/a.go")
	if strings.Contains(out, "node_modules") {
		t.Fatalf("an excluded folder was checked:\n%s", out)
	}
}

func TestCheckOnFoldersAndPathsItCannotCheck(t *testing.T) {
	t.Parallel()
	s := newSession(t, t.TempDir())
	good := "package x\n\nfunc A() int { return 1 }\n"
	goModule(s, map[string]string{"pkg/a.go": good, "other/o.go": good, "gone/g.go": good, "README.md": "hi\n"})
	s.commitAll(s.root)

	code, out := s.run("", "check")
	mustExit(t, code, out, ExitOK, "nothing was checked", "no uncommitted changes")
	code, out = s.run("", "check", "--full")
	mustExit(t, code, out, ExitOK, "nothing was checked", "no uncommitted changes")

	s.write("pkg/a.go", brokenGo)
	code, out = s.run("", "check", "pkg")
	mustExit(t, code, out, ExitBlock, "AOG-SYN-001", "pkg/a.go")
	code, out = s.run("", "check", filepath.Join(s.root, "pkg"))
	mustExit(t, code, out, ExitBlock, "AOG-SYN-001")

	code, out = s.run("", "check", "other")
	mustExit(t, code, out, ExitOK, "nothing was checked", "Nothing to check in other")
	s.write("other/q.sql", "SELECT 1;\n")
	code, out = s.run("", "check", "other/q.sql")
	mustExit(t, code, out, ExitOK, "AGENTOMNIGUARD PASS - ")
	code, out = s.run("", "check", "other/q.sql", "README.md")
	mustExit(t, code, out, ExitOK, "PASS, NOT FULLY VERIFIED", "README.md")
	code, out = s.run("", "check", "--format", "json", "README.md")
	mustExit(t, code, out, ExitOK, `"unverified"`)
	code, out = s.run("", "check", "README.md")
	mustExit(t, code, out, ExitOK, "nothing was checked", "README.md (unsupported")
	code, out = s.run("", "check", "--format", "sarif", "README.md")
	mustExit(t, code, out, ExitOK, "Not verified: README.md")

	code, out = s.run("", "check", "no-such.go")
	mustExit(t, code, out, ExitUsage, "no-such.go does not exist")
	code, out = s.run("", "check", "../x.go")
	mustExit(t, code, out, ExitUsage, "outside the project")
}

func TestCheckJSONNamesTheSeverity(t *testing.T) {
	t.Parallel()
	s := newSession(t, t.TempDir())
	goModule(s, map[string]string{"a.go": brokenGo})
	code, out := s.run("", "check", "--format", "json", "a.go")
	mustExit(t, code, out, ExitBlock, `"severity": "BLOCKER"`)
}

func TestInvalidConfigurationIsToldToTheUser(t *testing.T) {
	t.Parallel()
	for name, tc := range map[string]struct{ config, want string }{
		"invalid value": {"fastGate:\n  budgetMillis: -1\ntests:\n  scope: some\n", "fastGate.budgetMillis must be > 0 (got -1); tests.scope must be"},
		"invalid YAML":  {"fastGate: [\n", "parse YAML agentomniguard.yml"},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			s := newSession(t, t.TempDir())
			goModule(s, map[string]string{"a.go": "package x\n\nfunc A() int { return 1 }\n"})
			s.write("agentomniguard.yml", tc.config)
			s.commitAll(s.root)

			s.prompt()
			s.write("a.go", "package x\n\nfunc A() int { return 2 }\n")
			code, out := s.wrote("a.go")
			s.mustAllow(code, out)
			if strings.Contains(out, "configuration") {
				t.Fatalf("the notice must not follow every edit:\n%s", out)
			}
			code, out = s.stop()
			s.mustAllow(code, out)
			for _, want := range []string{"systemMessage", "using its defaults", tc.want} {
				if !strings.Contains(out, want) {
					t.Fatalf("expected %q in:\n%s", want, out)
				}
			}
			if strings.Contains(out, "config-guard") {
				t.Fatalf("the notice names the internal copy of the file:\n%s", out)
			}
		})
	}
}
