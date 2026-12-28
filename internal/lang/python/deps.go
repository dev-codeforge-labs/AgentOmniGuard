package python

import (
	"bufio"
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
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

// DeepAnalyzer runs END_OF_TURN Python checks:
// 1. pyproject.toml & requirements*.txt diff + PyPI OSV vulnerability lookup
// 2. Optional `ruff check --output-format=json` when cfg.Linters.External is enabled and ruff is on PATH.
type DeepAnalyzer struct {
	Client deps.OSVClient
	Runner proc.Runner
}

// NewDeepAnalyzer constructs the Python END_OF_TURN DeepAnalyzer.
func NewDeepAnalyzer(r proc.Runner) *DeepAnalyzer {
	if r == nil {
		r = proc.NewRunner()
	}
	return &DeepAnalyzer{Runner: r}
}

func (*DeepAnalyzer) Name() string { return "python-pypi-osv-ruff" }

func (a *DeepAnalyzer) Analyze(ctx context.Context, req lang.DeepRequest) ([]model.Finding, []string, error) {
	var findings []model.Finding
	var notes []string

	// 1. Python dependency manifest diff + OSV (PyPI)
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
		base := strings.ToLower(filepath.Base(rel))
		if !isPythonManifest(base) {
			continue
		}
		abs := filepath.Join(req.ProjectRoot, filepath.FromSlash(rel))
		curBytes, err := os.ReadFile(abs)
		if err != nil {
			continue
		}
		baseDeps := ParsePythonDependencies(rel, []byte(req.Baselines[rel]))
		curDeps := ParsePythonDependencies(rel, curBytes)
		diffF, changed := deps.CheckDiff(rel, baseDeps, deps.MarkLocked(req.ProjectRoot, rel, curDeps))
		findings = append(findings, diffF...)
		if osvEnabled && len(changed) > 0 && client != nil {
			osvF, note := deps.CheckOSV(ctx, client, rel, changed)
			findings = append(findings, osvF...)
			if note != "" {
				notes = append(notes, note)
			}
		}
	}

	// 2. Optional ruff check --output-format=json when external linters are enabled
	if req.Config != nil && req.Config.Linters.External && a.Runner != nil {
		if tool, ok := project.LocateTool("ruff", req.Env, runtime.GOOS == "windows"); ok {
			for _, st := range req.Repo.AffectedStacks(req.ChangedFiles) {
				if st.Kind != project.StackPython {
					continue
				}
				var pyFiles []string
				for _, f := range req.ChangedFiles {
					if !strings.EqualFold(filepath.Ext(f), ".py") {
						continue
					}
					rel := stripStackRelPrefix(f, st.RelRoot)
					abs := filepath.Join(st.AbsRoot, filepath.FromSlash(rel))
					if info, err := os.Stat(abs); err == nil && !info.IsDir() {
						pyFiles = append(pyFiles, rel)
					}
				}
				if len(pyFiles) == 0 {
					continue
				}
				args := append([]string{}, tool.Command...)
				args = append(args, "check", "--output-format=json")
				args = append(args, pyFiles...)
				res, err := a.Runner.Run(ctx, proc.Request{Command: args, Dir: st.AbsRoot, Timeout: 20 * time.Second})
				if err == nil && !res.TimedOut {
					findings = append(findings, ParseRuffJSON([]byte(res.Output), st.AbsRoot, st.RelRoot)...)
				}
			}
		}
	}

	return findings, notes, nil
}

// --- requirements*.txt & pyproject.toml parsers ---

// ParsePythonDependencies dispatches to pyproject.toml or requirements*.txt parsing.
func ParsePythonDependencies(relPath string, data []byte) []deps.Dependency {
	if len(strings.TrimSpace(string(data))) == 0 {
		return nil
	}
	if strings.EqualFold(filepath.Base(relPath), "pyproject.toml") {
		return ParsePyprojectToml(data)
	}
	return ParseRequirementsTxt(data)
}

var (
	// PEP 508 requirement: name[extras] == 1.2.3 ; python_version >= "3.10"
	rePEP508       = regexp.MustCompile(`^([A-Za-z0-9][A-Za-z0-9._-]*)(?:\[[^\]]*\])?\s*(.*)$`)
	reExactEq      = regexp.MustCompile(`^==\s*([A-Za-z0-9.+_-]+)`)
	reRangeSpec    = regexp.MustCompile(`^(?:>=|<=|~=|>|<|!=|\^)\s*([A-Za-z0-9.*+_-]+)`)
	reQuotedPEP508 = regexp.MustCompile(`['"]([^'"]+)['"]`)
	rePoetrySimple = regexp.MustCompile(`^([A-Za-z0-9][A-Za-z0-9._-]*)\s*=\s*['"]([^'"]+)['"]`)
	rePoetryInline = regexp.MustCompile(`^([A-Za-z0-9][A-Za-z0-9._-]*)\s*=\s*\{[^}]*version\s*=\s*['"]([^'"]+)['"]`)
)

// ParseRequirementsTxt parses pip requirements*.txt files into PyPI dependencies.
func ParseRequirementsTxt(data []byte) []deps.Dependency {
	var out []deps.Dependency
	seen := make(map[string]bool)
	scanner := bufio.NewScanner(strings.NewReader(string(data)))
	lineNo := 0
	for scanner.Scan() {
		lineNo++
		line := strings.TrimSpace(scanner.Text())
		if idx := strings.IndexByte(line, '#'); idx >= 0 {
			line = strings.TrimSpace(line[:idx])
		}
		if line == "" || strings.HasPrefix(line, "-") {
			continue
		}
		if d, ok := parsePEP508Spec(line, lineNo); ok && !seen[d.Name] {
			seen[d.Name] = true
			out = append(out, d)
		}
	}
	return out
}

// ParsePyprojectToml extracts dependencies from PEP 621 `[project]` dependencies = [...]
// and Poetry `[tool.poetry.dependencies]` tables.
func ParsePyprojectToml(data []byte) []deps.Dependency {
	var out []deps.Dependency
	seen := make(map[string]bool)
	scanner := bufio.NewScanner(strings.NewReader(string(data)))
	lineNo := 0
	section := ""
	inDepsArray := false

	addDep := func(d deps.Dependency) {
		if d.Name == "" || strings.EqualFold(d.Name, "python") || seen[d.Name] {
			return
		}
		seen[d.Name] = true
		out = append(out, d)
	}

	for scanner.Scan() {
		lineNo++
		raw := strings.TrimSpace(scanner.Text())
		if idx := strings.IndexByte(raw, '#'); idx >= 0 {
			raw = strings.TrimSpace(raw[:idx])
		}
		if raw == "" {
			continue
		}
		if strings.HasPrefix(raw, "[") && strings.HasSuffix(raw, "]") {
			section = strings.ToLower(strings.TrimSpace(raw[1 : len(raw)-1]))
			inDepsArray = false
			continue
		}

		// PEP 621: [project] dependencies = [ ... ]
		if section == "project" || strings.HasPrefix(section, "project.optional-dependencies") {
			if !inDepsArray && strings.Contains(raw, "=") && strings.Contains(raw, "[") {
				lhs, rhs, _ := strings.Cut(raw, "=")
				key := strings.ToLower(strings.TrimSpace(lhs))
				if section != "project" || key == "dependencies" {
					for _, m := range reQuotedPEP508.FindAllStringSubmatch(rhs, -1) {
						if d, ok := parsePEP508Spec(m[1], lineNo); ok {
							addDep(d)
						}
					}
					if !strings.Contains(rhs, "]") {
						inDepsArray = true
					}
				}
				continue
			}
			if inDepsArray {
				for _, m := range reQuotedPEP508.FindAllStringSubmatch(raw, -1) {
					if d, ok := parsePEP508Spec(m[1], lineNo); ok {
						addDep(d)
					}
				}
				if strings.Contains(raw, "]") {
					inDepsArray = false
				}
				continue
			}
		}

		// Poetry: [tool.poetry.dependencies] or [tool.poetry.group.*.dependencies]
		if section == "tool.poetry.dependencies" || (strings.HasPrefix(section, "tool.poetry.") && strings.HasSuffix(section, ".dependencies")) {
			if m := rePoetrySimple.FindStringSubmatch(raw); m != nil {
				addDep(deps.Dependency{
					Ecosystem: deps.EcosystemPyPI,
					Name:      normalizePyPIName(m[1]),
					Version:   normalizePoetryVersion(m[2]),
					Range:     poetryRange(m[2]),
					Line:      lineNo,
				})
			} else if m := rePoetryInline.FindStringSubmatch(raw); m != nil {
				addDep(deps.Dependency{
					Ecosystem: deps.EcosystemPyPI,
					Name:      normalizePyPIName(m[1]),
					Version:   normalizePoetryVersion(m[2]),
					Range:     poetryRange(m[2]),
					Line:      lineNo,
				})
			}
		}
	}
	return out
}

func parsePEP508Spec(spec string, line int) (deps.Dependency, bool) {
	// Strip environment markers `; python_version < "3.11"`
	if semi := strings.IndexByte(spec, ';'); semi >= 0 {
		spec = strings.TrimSpace(spec[:semi])
	}
	// Strip direct URL `@ https://...`
	if at := strings.Index(spec, " @ "); at >= 0 {
		spec = strings.TrimSpace(spec[:at])
	}
	m := rePEP508.FindStringSubmatch(strings.TrimSpace(spec))
	if m == nil {
		return deps.Dependency{}, false
	}
	name := normalizePyPIName(m[1])
	rest := strings.TrimSpace(m[2])
	ver := ""
	if em := reExactEq.FindStringSubmatch(rest); em != nil && !strings.ContainsAny(rest, "*,") {
		ver = em[1]
	} else if rest != "" {
		if rm := reRangeSpec.FindStringSubmatch(rest); rm != nil {
			// Keep range/wildcard indicator if unpinned, else raw rest
			ver = rest
		} else {
			ver = rest
		}
	}
	return deps.Dependency{
		Ecosystem: deps.EcosystemPyPI,
		Name:      name,
		Version:   ver,
		Line:      line,
	}, true
}

func normalizePyPIName(name string) string {
	return strings.ToLower(strings.ReplaceAll(strings.TrimSpace(name), "_", "-"))
}

func normalizePoetryVersion(v string) string {
	v = strings.TrimSpace(v)
	for _, op := range []string{"==", "^", "~="} {
		v = strings.TrimPrefix(v, op)
	}
	return strings.TrimSpace(strings.TrimPrefix(v, "~"))
}

func poetryRange(v string) string {
	if deps.IsRange(v) {
		return strings.TrimSpace(v)
	}
	return ""
}

// --- Optional Ruff JSON parser ---

type ruffDiagnostic struct {
	Code     string `json:"code"`
	Message  string `json:"message"`
	Filename string `json:"filename"`
	Location struct {
		Row    int `json:"row"`
		Column int `json:"column"`
	} `json:"location"`
}

// ParseRuffJSON parses `ruff check --output-format=json` output into AgentOmniGuard findings.
func ParseRuffJSON(data []byte, stackAbsRoot, stackRelRoot string) []model.Finding {
	var diags []ruffDiagnostic
	if err := json.Unmarshal(data, &diags); err != nil {
		return nil
	}
	var out []model.Finding
	for _, d := range diags {
		file := normalizePyPath(d.Filename, stackAbsRoot, stackRelRoot)
		ruleID := "RUFF:" + d.Code
		cat := model.CategoryReliability
		if strings.HasPrefix(d.Code, "S") {
			cat = model.CategorySecurity
		} else if strings.HasPrefix(d.Code, "PERF") {
			cat = model.CategoryPerformance
		}
		out = append(out, model.Finding{
			RuleID:      ruleID,
			Title:       "Ruff " + d.Code,
			Category:    cat,
			Severity:    model.SeverityMajor,
			Engine:      "ruff",
			Language:    "python",
			File:        file,
			Line:        d.Location.Row,
			Column:      d.Location.Column,
			Message:     d.Message,
			Remediation: fmt.Sprintf("Fix the issue reported by ruff (%s).", d.Code),
			Fingerprint: change.ComputeFingerprint(ruleID, file, d.Message),
		})
	}
	return out
}
