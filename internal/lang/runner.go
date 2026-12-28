package lang

import (
	"os"
	"path"
	"path/filepath"
	"regexp"
	"strings"

	"github.com/dev-codeforge-labs/agentomniguard/internal/model"
	"github.com/dev-codeforge-labs/agentomniguard/internal/proc"
	"github.com/dev-codeforge-labs/agentomniguard/internal/project"
	"github.com/dev-codeforge-labs/agentomniguard/internal/relpath"
)

// Helpers shared by the build runners of the languages.

// EnvOr returns env, or the environment of this process when env is nil.
func EnvOr(env map[string]string) map[string]string {
	if env != nil {
		return env
	}
	env = make(map[string]string)
	for _, entry := range os.Environ() {
		if k, v, ok := strings.Cut(entry, "="); ok {
			env[k] = v
		}
	}
	return env
}

// LocateNodeBin finds a tool of a Node project: first the project's own copy, then the PATH.
func LocateNodeBin(stackAbsRoot, name string, env map[string]string, isWindows bool) ([]string, bool) {
	names := []string{name}
	if isWindows {
		names = []string{name + ".cmd", name + ".exe", name + ".bat"}
	}
	for _, n := range names {
		if p := filepath.Join(stackAbsRoot, "node_modules", ".bin", n); isFile(p) {
			return []string{p}, true
		}
	}
	if tool, ok := project.LocateTool(name, env, isWindows); ok {
		return tool.Command, true
	}
	return nil, false
}

var rePlaceholderLiteral = regexp.MustCompile(`(?i)^(todo|fixme|changeme|lorem ipsum.*|foo|bar|your-api-key|xxx)$`)

// IsPlaceholderLiteral reports whether a string of production code was left to be filled in later.
func IsPlaceholderLiteral(value string) bool {
	return rePlaceholderLiteral.MatchString(value) || strings.Contains(strings.ToLower(value), "example.com")
}

// TrimLines returns at most limit lines of s.
func TrimLines(s string, limit int) string {
	lines := splitLines(s)
	return strings.TrimSpace(strings.Join(lines[:min(limit, len(lines))], "\n"))
}

// FailureMessage returns the first line with text of a failed test's output.
func FailureMessage(s string) string {
	for _, l := range splitLines(s) {
		if l = strings.TrimSpace(l); l != "" {
			return l
		}
	}
	return "assertion failed"
}

func splitLines(s string) []string {
	return strings.Split(strings.ReplaceAll(s, "\r\n", "\n"), "\n")
}

// RelocateToWorkspace fixes the path of findings that a tool printed relative to a folder above the
// stack: cargo uses the root of the workspace, and pytest the folder of the settings it found.
func RelocateToWorkspace(findings []model.Finding, stack project.Stack) []model.Finding {
	for i, f := range findings {
		file := relpath.InStack(stack.RelRoot, f.File)
		if file == f.File || isFile(filepath.Join(stack.AbsRoot, filepath.FromSlash(file))) {
			continue
		}
		abs, rel := stack.AbsRoot, relpath.Slash(stack.RelRoot)
		for rel != "." {
			abs, rel = filepath.Dir(abs), path.Dir(rel)
			if isFile(filepath.Join(abs, filepath.FromSlash(file))) {
				findings[i].File = path.Join(rel, file)
				break
			}
		}
	}
	return findings
}

func isFile(p string) bool {
	info, err := os.Stat(p)
	return err == nil && !info.IsDir()
}

// RunProblem says why a tool gave no usable result, or "" when it did.
func RunProblem(tool string, res proc.Result, err error) string {
	switch {
	case err != nil:
		return tool + " failed to start: " + err.Error()
	case res.TimedOut:
		return tool + " timed out."
	}
	return ""
}
