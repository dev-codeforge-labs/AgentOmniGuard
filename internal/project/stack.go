package project

import (
	"path/filepath"
	"sort"
	"strings"
)

// StackKind identifies a language/framework stack inside a repository.
type StackKind string

const (
	StackJava       StackKind = "java"
	StackGo         StackKind = "go"
	StackCSharp     StackKind = "csharp"
	StackPython     StackKind = "python"
	StackRust       StackKind = "rust"
	StackTypeScript StackKind = "typescript"
	StackReact      StackKind = "react"
	StackAngular    StackKind = "angular"
)

// BuildTool identifies the native build/test tool for a stack.
type BuildTool string

const (
	ToolMaven  BuildTool = "maven"
	ToolGradle BuildTool = "gradle"
	ToolGo     BuildTool = "go"
	ToolDotnet BuildTool = "dotnet"
	ToolPytest BuildTool = "pytest"
	ToolCargo  BuildTool = "cargo"
	ToolNPM    BuildTool = "npm"
	ToolPNPM   BuildTool = "pnpm"
	ToolYarn   BuildTool = "yarn"
	ToolBun    BuildTool = "bun"
	ToolNone   BuildTool = "none"
)

// Module describes a single sub-module inside a stack (e.g. a Maven module or Cargo crate).
type Module struct {
	Name        string   `json:"name"`
	RelPath     string   `json:"relPath"` // forward-slash relative to repository root ("" for root)
	AbsPath     string   `json:"absPath"`
	SourceRoots []string `json:"sourceRoots,omitempty"`
	TestRoots   []string `json:"testRoots,omitempty"`
}

// Stack represents one detected language workspace inside a repository.
// A polyglot monorepo can hold multiple Stacks (e.g., backend/ Java + frontend/ Angular).
type Stack struct {
	Kind        StackKind `json:"kind"`
	RelRoot     string    `json:"relRoot"` // forward-slash relative to repository root ("" for root)
	AbsRoot     string    `json:"absRoot"`
	BuildTool   BuildTool `json:"buildTool"`
	Modules     []Module  `json:"modules,omitempty"`
	Frameworks  []string  `json:"frameworks,omitempty"`
	JavaRelease int       `json:"javaRelease,omitempty"`
	References  []string  `json:"references,omitempty"` // RelRoot of the .NET projects it needs, directly or not
}

// HasFramework reports whether the stack uses the given framework (case-insensitive).
func (s Stack) HasFramework(name string) bool {
	want := strings.ToLower(strings.TrimSpace(name))
	for _, fw := range s.Frameworks {
		if strings.ToLower(fw) == want {
			return true
		}
	}
	return false
}

// ContainsFile reports whether relPath (forward slashes) lives under this stack's root.
func (s Stack) ContainsFile(relPath string) bool {
	p := normalizeRel(relPath)
	if s.RelRoot == "" || s.RelRoot == "." {
		return true
	}
	return p == s.RelRoot || strings.HasPrefix(p, s.RelRoot+"/")
}

// CoversFile reports whether relPath is in the stack or in one of the projects it references.
func (s Stack) CoversFile(relPath string) bool {
	if s.ContainsFile(relPath) {
		return true
	}
	for _, ref := range s.References {
		if (Stack{RelRoot: ref}).ContainsFile(relPath) {
			return true
		}
	}
	return false
}

func (s Stack) isDotnetTestProject() bool {
	name := strings.ToLower(filepath.Base(s.RelRoot))
	return s.Kind == StackCSharp && (s.HasFramework("xunit") || s.HasFramework("nunit") || s.HasFramework("mstest") ||
		strings.HasSuffix(name, "tests") || strings.HasSuffix(name, ".test"))
}

// Repository holds all stacks discovered under a project root.
type Repository struct {
	Root   string  `json:"root"`
	Stacks []Stack `json:"stacks"`
}

// StacksForFile returns all stacks whose root contains relPath, ordered deepest-first.
// Multiple stacks can share a root (e.g. TypeScript + React or TypeScript + Angular).
func (r Repository) StacksForFile(relPath string) []Stack {
	p := normalizeRel(relPath)
	var matches []Stack
	for _, st := range r.Stacks {
		if st.ContainsFile(p) {
			matches = append(matches, st)
		}
	}
	sort.SliceStable(matches, func(i, j int) bool {
		return len(matches[i].RelRoot) > len(matches[j].RelRoot)
	})
	return matches
}

// StackForFileAndKind returns the deepest stack of kind containing relPath.
func (r Repository) StackForFileAndKind(relPath string, kind StackKind) (Stack, bool) {
	for _, st := range r.StacksForFile(relPath) {
		if st.Kind == kind {
			return st, true
		}
	}
	return Stack{}, false
}

// AffectedStacks returns the deduplicated set of stacks touched by relPaths.
func (r Repository) AffectedStacks(relPaths []string) []Stack {
	type key struct {
		kind    StackKind
		relRoot string
	}
	seen := make(map[key]bool)
	var out []Stack
	for _, p := range relPaths {
		for _, st := range r.StacksForFile(p) {
			if !fileRelevantToStack(p, st.Kind) {
				continue
			}
			k := key{st.Kind, st.RelRoot}
			if !seen[k] {
				seen[k] = true
				out = append(out, st)
			}
		}
	}
	return out
}

// DependentTestStacks returns the .NET test projects that reference any of the affected stacks and
// are not affected themselves. In .NET the tests live in a project of their own.
func (r Repository) DependentTestStacks(affected []Stack) []Stack {
	roots := make(map[string]bool)
	for _, st := range affected {
		if st.Kind == StackCSharp {
			roots[st.RelRoot] = true
		}
	}
	var out []Stack
	for _, st := range r.Stacks {
		if !st.isDotnetTestProject() || roots[st.RelRoot] {
			continue
		}
		for _, ref := range st.References {
			if roots[ref] {
				out = append(out, st)
				break
			}
		}
	}
	return out
}

func fileRelevantToStack(relPath string, kind StackKind) bool {
	p := strings.ToLower(normalizeRel(relPath))
	base := filepath.Base(p)
	ext := filepath.Ext(p)
	switch kind {
	case StackJava:
		return ext == ".java" || base == "pom.xml" || strings.HasPrefix(base, "build.gradle") || strings.HasPrefix(base, "settings.gradle")
	case StackGo:
		return ext == ".go" || base == "go.mod" || base == "go.sum"
	case StackCSharp:
		return ext == ".cs" || ext == ".csproj" || ext == ".sln" || base == "directory.packages.props"
	case StackPython:
		return ext == ".py" || base == "pyproject.toml" || strings.HasPrefix(base, "requirements") || base == "setup.py"
	case StackRust:
		return ext == ".rs" || base == "cargo.toml" || base == "cargo.lock"
	case StackTypeScript:
		return ext == ".ts" || ext == ".tsx" || ext == ".js" || ext == ".jsx" || ext == ".mjs" || ext == ".cjs" || base == "package.json" || strings.HasPrefix(base, "tsconfig")
	case StackReact:
		return ext == ".tsx" || ext == ".jsx" || ext == ".ts" || ext == ".js" || base == "package.json"
	case StackAngular:
		return ext == ".ts" || ext == ".html" || base == "angular.json" || base == "package.json"
	default:
		return false
	}
}

func normalizeRel(rel string) string {
	s := filepath.ToSlash(filepath.Clean(rel))
	s = strings.TrimPrefix(s, "./")
	if s == "." {
		return ""
	}
	return s
}
