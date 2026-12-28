package golang

import (
	"context"
	"encoding/json"
	"errors"
	"path"
	"path/filepath"
	"sort"
	"strings"

	"github.com/dev-codeforge-labs/agentomniguard/internal/proc"
	"github.com/dev-codeforge-labs/agentomniguard/internal/project"
	"github.com/dev-codeforge-labs/agentomniguard/internal/relpath"
)

type goListPackage struct {
	ImportPath   string
	Dir          string
	Imports      []string
	Deps         []string
	TestImports  []string
	XTestImports []string
	Module       *struct{ Path, Dir string }
}

// dependentPackages holds the packages of the module that an edit can break without touching them.
type dependentPackages struct {
	all    []string // every package that reaches an edited one, tests included
	direct []string // the subset that imports an edited package itself
}

// findDependents asks `go list` which packages of the module use the edited ones ("./dir" patterns).
func (b *BuildRunner) findDependents(ctx context.Context, tool []string, stack project.Stack, edited []string) (dependentPackages, error) {
	args := append([]string{}, tool...)
	args = append(append(args, "list", "-e"), buildFlags(b.extraArgs)...)
	args = append(args, "-json=ImportPath,Dir,Imports,Deps,TestImports,XTestImports,Module", "./...")
	res, err := b.runner.Run(ctx, proc.Request{Command: args, Dir: stack.AbsRoot, MaxOutputBytes: 64 * 1024 * 1024})
	if err != nil {
		return dependentPackages{}, err
	}
	if res.TimedOut || res.Truncated {
		return dependentPackages{}, errors.New("go list did not finish")
	}
	return selectDependents(parseGoList(res.Output), stack.AbsRoot, edited), nil
}

// parseGoList decodes the stream of JSON objects, skipping the stderr lines merged between them.
func parseGoList(output string) []goListPackage {
	var pkgs []goListPackage
	for _, chunk := range strings.Split("\n"+strings.ReplaceAll(output, "\r\n", "\n"), "\n{\n") {
		end := strings.LastIndex("\n"+chunk, "\n}")
		if end < 0 {
			continue
		}
		var p goListPackage
		if json.Unmarshal([]byte("{"+("\n" + chunk)[:end]+"}"), &p) == nil && p.ImportPath != "" {
			pkgs = append(pkgs, p)
		}
	}
	return pkgs
}

func selectDependents(pkgs []goListPackage, moduleDir string, edited []string) dependentPackages {
	// go prints real paths, also when the project was opened through a symbolic link.
	moduleDir = relpath.Real(moduleDir)
	pattern := func(p goListPackage) string {
		rel, err := filepath.Rel(moduleDir, relpath.Real(p.Dir))
		if err != nil || p.Dir == "" || strings.HasPrefix(rel, "..") {
			return ""
		}
		if rel == "." {
			return "."
		}
		return "./" + filepath.ToSlash(rel)
	}
	isEdited := make(map[string]bool, len(edited))
	for _, e := range edited {
		isEdited[strings.ToLower(e)] = true // Windows paths may differ in case
	}
	editedImports := make(map[string]bool)
	for _, p := range pkgs {
		if isEdited[strings.ToLower(pattern(p))] {
			editedImports[p.ImportPath] = true
		}
	}
	// A package that no longer exists is not listed, but others may still import it.
	if len(pkgs) > 0 && pkgs[0].Module != nil {
		for _, e := range edited {
			if rel, err := filepath.Rel(relpath.Real(pkgs[0].Module.Dir), filepath.Join(moduleDir, filepath.FromSlash(e))); err == nil {
				editedImports[path.Join(pkgs[0].Module.Path, filepath.ToSlash(rel))] = true
			}
		}
	}
	containsEdited := func(imports []string) bool {
		for _, imp := range imports {
			if editedImports[imp] {
				return true
			}
		}
		return false
	}
	reaches := make(map[string]bool, len(pkgs)) // import path -> its non-test code uses an edited package
	for _, p := range pkgs {
		reaches[p.ImportPath] = editedImports[p.ImportPath] || containsEdited(p.Deps)
	}
	var out dependentPackages
	for _, p := range pkgs {
		pat := pattern(p)
		if pat == "" || editedImports[p.ImportPath] {
			continue
		}
		testImports := append(append([]string{}, p.TestImports...), p.XTestImports...)
		affected := reaches[p.ImportPath]
		for _, imp := range testImports {
			affected = affected || reaches[imp]
		}
		if affected {
			out.all = append(out.all, pat)
		}
		if containsEdited(p.Imports) || containsEdited(testImports) {
			out.direct = append(out.direct, pat)
		}
	}
	sort.Strings(out.all)
	sort.Strings(out.direct)
	return out
}
