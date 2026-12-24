package golang

import (
	"bufio"
	"context"
	"encoding/json"
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"time"

	"github.com/dev-codeforge-labs/agentomniguard/internal/change"
	"github.com/dev-codeforge-labs/agentomniguard/internal/deps"
	"github.com/dev-codeforge-labs/agentomniguard/internal/lang"
	"github.com/dev-codeforge-labs/agentomniguard/internal/model"
	"github.com/dev-codeforge-labs/agentomniguard/internal/proc"
	"github.com/dev-codeforge-labs/agentomniguard/internal/project"
)

// DeepAnalyzer runs END_OF_TURN Go checks:
// 1. go.mod diff + OSV vulnerability lookup (EcosystemGo)
// 2. Exported Go API compatibility diff (AOG-API-001)
// 3. Optional golangci-lint JSON integration when enabled and on PATH.
type DeepAnalyzer struct {
	Client deps.OSVClient
	Runner proc.Runner
}

// NewDeepAnalyzer constructs the Go END_OF_TURN DeepAnalyzer.
func NewDeepAnalyzer(r proc.Runner) *DeepAnalyzer {
	if r == nil {
		r = proc.NewRunner()
	}
	return &DeepAnalyzer{Runner: r}
}

func (*DeepAnalyzer) Name() string { return "go-deps-api-lint" }

func (a *DeepAnalyzer) Analyze(ctx context.Context, req lang.DeepRequest) ([]model.Finding, []string, error) {
	var findings []model.Finding
	var notes []string

	// 1. go.mod dependency diff + OSV
	osvEnabled := req.Config == nil || req.Config.Deps.OSV.Enabled
	timeout := 5 * time.Second
	if req.Config != nil && req.Config.Deps.OSV.TimeoutSeconds > 0 {
		timeout = time.Duration(req.Config.Deps.OSV.TimeoutSeconds) * time.Second
	}
	client := a.Client
	if client == nil && osvEnabled {
		client = deps.NewOSVClient(timeout)
	}

	for _, rel := range req.ChangedFiles {
		if !strings.EqualFold(filepath.Base(rel), "go.mod") {
			continue
		}
		abs := filepath.Join(req.ProjectRoot, filepath.FromSlash(rel))
		curBytes, err := os.ReadFile(abs)
		if err != nil {
			continue
		}
		baseDeps := ParseGoModDependencies([]byte(req.Baselines[rel]))
		curDeps := ParseGoModDependencies(curBytes)
		diffF, changed := deps.CheckDiff(rel, baseDeps, curDeps)
		findings = append(findings, diffF...)
		if osvEnabled && len(changed) > 0 && client != nil {
			osvF, note := deps.CheckOSV(ctx, client, rel, changed)
			findings = append(findings, osvF...)
			if note != "" {
				notes = append(notes, note)
			}
		}
	}

	// 2. Exported Go API compatibility (AOG-API-001) on non-internal, non-main, non-test Go files
	for _, rel := range req.ChangedFiles {
		if !strings.EqualFold(filepath.Ext(rel), ".go") || strings.HasSuffix(strings.ToLower(rel), "_test.go") {
			continue
		}
		if strings.Contains("/"+filepath.ToSlash(rel)+"/", "/internal/") {
			continue // internal packages are not external public API
		}
		baseText, ok := req.Baselines[rel]
		if !ok || strings.TrimSpace(baseText) == "" {
			continue
		}
		abs := filepath.Join(req.ProjectRoot, filepath.FromSlash(rel))
		curBytes, err := os.ReadFile(abs)
		if err != nil {
			continue
		}
		findings = append(findings, checkGoExportedAPIDiff(rel, []byte(baseText), curBytes)...)
	}

	// 3. Optional golangci-lint when cfg.Linters.External is enabled and tool is on PATH
	if req.Config != nil && req.Config.Linters.External && a.Runner != nil {
		if tool, ok := project.LocateTool("golangci-lint", req.Env, runtime.GOOS == "windows"); ok {
			for _, st := range req.Repo.AffectedStacks(req.ChangedFiles) {
				if st.Kind != project.StackGo {
					continue
				}
				pkgs := affectedGoPackages(st, req.ChangedFiles, 10)
				if len(pkgs) == 0 {
					continue
				}
				args := append([]string{}, tool.Command...)
				args = append(args, "run", "--out-format=json")
				args = append(args, pkgs...)
				res, err := a.Runner.Run(ctx, proc.Request{Command: args, Dir: st.AbsRoot, Timeout: 20 * time.Second})
				if err == nil && !res.TimedOut {
					findings = append(findings, ParseGolangciLintJSON([]byte(res.Output), st.RelRoot)...)
				}
			}
		}
	}

	return findings, notes, nil
}

// --- go.mod parser ---

// ParseGoModDependencies extracts module dependencies from go.mod with 1-based line numbers.
func ParseGoModDependencies(data []byte) []deps.Dependency {
	if len(data) == 0 {
		return nil
	}
	var out []deps.Dependency
	seen := make(map[string]bool)
	inRequire := false
	lineNo := 0

	scanner := bufio.NewScanner(strings.NewReader(string(data)))
	for scanner.Scan() {
		lineNo++
		raw := strings.TrimSpace(scanner.Text())
		// Strip inline comments (`// indirect`)
		if idx := strings.Index(raw, "//"); idx >= 0 {
			raw = strings.TrimSpace(raw[:idx])
		}
		if raw == "" {
			continue
		}
		if strings.HasPrefix(raw, "require (") || raw == "require(" {
			inRequire = true
			continue
		}
		if inRequire {
			if raw == ")" {
				inRequire = false
				continue
			}
			fields := strings.Fields(raw)
			if len(fields) >= 2 && !seen[fields[0]] {
				seen[fields[0]] = true
				out = append(out, deps.Dependency{
					Ecosystem: deps.EcosystemGo,
					Name:      fields[0],
					Version:   strings.TrimPrefix(fields[1], "v"),
					Line:      lineNo,
				})
			}
			continue
		}
		if strings.HasPrefix(raw, "require ") {
			fields := strings.Fields(strings.TrimPrefix(raw, "require "))
			if len(fields) >= 2 && !seen[fields[0]] {
				seen[fields[0]] = true
				out = append(out, deps.Dependency{
					Ecosystem: deps.EcosystemGo,
					Name:      fields[0],
					Version:   strings.TrimPrefix(fields[1], "v"),
					Line:      lineNo,
				})
			}
		}
	}
	return out
}

// --- Exported Go API diff (AOG-API-001) ---

func checkGoExportedAPIDiff(rel string, baseBytes, curBytes []byte) []model.Finding {
	bfset := token.NewFileSet()
	bfile, err := parser.ParseFile(bfset, rel, baseBytes, 0)
	if err != nil || bfile.Name.Name == "main" {
		return nil
	}
	cfset := token.NewFileSet()
	cfile, err := parser.ParseFile(cfset, rel, curBytes, 0)
	if err != nil {
		return nil
	}
	baseSigs := exportedGoSignatures(bfset, bfile, string(baseBytes))
	curSigs := exportedGoSignatures(cfset, cfile, string(curBytes))

	normRel := filepath.ToSlash(rel)
	var out []model.Finding
	for sig, line := range baseSigs {
		if _, ok := curSigs[sig]; !ok {
			msg := fmt.Sprintf("Exported Go API signature removed or changed: %s", sig)
			out = append(out, model.Finding{
				RuleID:      "AOG-API-001",
				Title:       "Public API changed",
				Category:    model.CategoryAPICompatibility,
				Severity:    model.SeverityMajor,
				Engine:      "diff",
				Language:    "go",
				File:        normRel,
				Line:        line,
				Message:     msg,
				Remediation: "Preserve backwards-compatible exported signatures or update all external consumers.",
				Fingerprint: change.ComputeFingerprint("AOG-API-001", normRel, sig),
			})
		}
	}
	return out
}

func exportedGoSignatures(fset *token.FileSet, file *ast.File, src string) map[string]int {
	sigs := make(map[string]int)
	slice := func(n ast.Node) string {
		if n == nil {
			return ""
		}
		s := fset.Position(n.Pos()).Offset
		e := fset.Position(n.End()).Offset
		if s < 0 || e > len(src) || s > e {
			return ""
		}
		return strings.Join(strings.Fields(src[s:e]), " ")
	}
	for _, d := range file.Decls {
		fn, ok := d.(*ast.FuncDecl)
		if !ok || fn.Name == nil || !fn.Name.IsExported() {
			continue
		}
		recv := ""
		if fn.Recv != nil && len(fn.Recv.List) > 0 {
			recv = "(" + slice(fn.Recv.List[0].Type) + ")."
		}
		sig := fmt.Sprintf("func %s%s%s", recv, fn.Name.Name, slice(fn.Type))
		sigs[sig] = fset.Position(fn.Pos()).Line
	}
	return sigs
}

// --- Optional golangci-lint JSON parser ---

type golangciReport struct {
	Issues []struct {
		FromLinter string `json:"FromLinter"`
		Text       string `json:"Text"`
		Pos        struct {
			Filename string `json:"Filename"`
			Line     int    `json:"Line"`
			Column   int    `json:"Column"`
		} `json:"Pos"`
	} `json:"Issues"`
}

// ParseGolangciLintJSON parses `golangci-lint run --out-format=json` into findings.
func ParseGolangciLintJSON(data []byte, stackRelRoot string) []model.Finding {
	var rep golangciReport
	if err := json.Unmarshal(data, &rep); err != nil {
		return nil
	}
	var out []model.Finding
	for _, iss := range rep.Issues {
		file := relOrDefault(stackRelRoot, iss.Pos.Filename)
		ruleID := "GCL:" + iss.FromLinter
		out = append(out, model.Finding{
			RuleID:      ruleID,
			Title:       iss.FromLinter,
			Category:    model.CategoryReliability,
			Severity:    model.SeverityMajor,
			Engine:      "golangci-lint",
			Language:    "go",
			File:        file,
			Line:        iss.Pos.Line,
			Column:      iss.Pos.Column,
			Message:     iss.Text,
			Remediation: fmt.Sprintf("Fix the issue reported by golangci-lint (%s).", iss.FromLinter),
			Fingerprint: change.ComputeFingerprint(ruleID, file, iss.Text),
		})
	}
	return out
}
