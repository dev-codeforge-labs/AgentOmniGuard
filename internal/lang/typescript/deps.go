package typescript

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"sort"
	"strings"
	"time"

	"github.com/dev-codeforge-labs/agentomniguard/internal/change"
	"github.com/dev-codeforge-labs/agentomniguard/internal/deps"
	"github.com/dev-codeforge-labs/agentomniguard/internal/lang"
	"github.com/dev-codeforge-labs/agentomniguard/internal/model"
	"github.com/dev-codeforge-labs/agentomniguard/internal/proc"
	"github.com/dev-codeforge-labs/agentomniguard/internal/project"
)

// DeepAnalyzer runs END_OF_TURN TypeScript/JS checks:
// 1. package.json diff + npm OSV vulnerability lookup
// 2. Optional `eslint -f json` when cfg.Linters.External is enabled.
type DeepAnalyzer struct {
	Client deps.OSVClient
	Runner proc.Runner
}

// NewDeepAnalyzer constructs the TypeScript/JS END_OF_TURN DeepAnalyzer.
func NewDeepAnalyzer(r proc.Runner) *DeepAnalyzer {
	if r == nil {
		r = proc.NewRunner()
	}
	return &DeepAnalyzer{Runner: r}
}

func (*DeepAnalyzer) Name() string { return "typescript-npm-osv-eslint" }

func (a *DeepAnalyzer) Analyze(ctx context.Context, req lang.DeepRequest) ([]model.Finding, []string, error) {
	var findings []model.Finding
	var notes []string

	// 1. package.json dependency diff + OSV (npm)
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
		if !strings.EqualFold(filepath.Base(rel), "package.json") {
			continue
		}
		abs := filepath.Join(req.ProjectRoot, filepath.FromSlash(rel))
		curBytes, err := os.ReadFile(abs)
		if err != nil {
			continue
		}
		baseDeps := ParsePackageJSON([]byte(req.Baselines[rel]))
		curDeps := ParsePackageJSON(curBytes)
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

	// 2. Optional `eslint -f json` when external linters are enabled
	if req.Config != nil && req.Config.Linters.External && a.Runner != nil {
		isWin := runtime.GOOS == "windows"
		for _, st := range req.Repo.AffectedStacks(req.ChangedFiles) {
			if st.Kind != project.StackTypeScript {
				continue
			}
			eslintCmd, ok := locateNodeBin(st.AbsRoot, "eslint", req.Env, isWin)
			if !ok {
				continue
			}
			var targets []string
			for _, f := range req.ChangedFiles {
				if !isTSJSCodeFile(f) {
					continue
				}
				rel := stripStackRelPrefix(f, st.RelRoot)
				abs := filepath.Join(st.AbsRoot, filepath.FromSlash(rel))
				if info, err := os.Stat(abs); err == nil && !info.IsDir() {
					targets = append(targets, rel)
				}
			}
			if len(targets) == 0 {
				continue
			}
			args := append([]string{}, eslintCmd...)
			args = append(args, "-f", "json")
			args = append(args, targets...)
			res, err := a.Runner.Run(ctx, proc.Request{Command: args, Dir: st.AbsRoot, Timeout: 25 * time.Second})
			if err == nil && !res.TimedOut {
				findings = append(findings, ParseESLintJSON([]byte(res.Output), st.AbsRoot, st.RelRoot)...)
			}
		}
	}

	return findings, notes, nil
}

// --- package.json parser ---

type pkgJSONDeps struct {
	Dependencies         map[string]string `json:"dependencies"`
	DevDependencies      map[string]string `json:"devDependencies"`
	PeerDependencies     map[string]string `json:"peerDependencies"`
	OptionalDependencies map[string]string `json:"optionalDependencies"`
}

// ParsePackageJSON extracts npm dependencies from package.json with 1-based line numbers.
func ParsePackageJSON(data []byte) []deps.Dependency {
	if len(strings.TrimSpace(string(data))) == 0 {
		return nil
	}
	var pkg pkgJSONDeps
	if err := json.Unmarshal(data, &pkg); err != nil {
		return nil
	}
	lines := strings.Split(strings.ReplaceAll(string(data), "\r\n", "\n"), "\n")
	findLine := func(name string) int {
		needle := `"` + name + `"`
		for i, l := range lines {
			if strings.Contains(l, needle) {
				return i + 1
			}
		}
		return 1
	}

	seen := make(map[string]bool)
	var out []deps.Dependency
	addMap := func(m map[string]string) {
		names := make([]string, 0, len(m))
		for k := range m {
			names = append(names, k)
		}
		sort.Strings(names)
		for _, name := range names {
			if seen[name] {
				continue
			}
			seen[name] = true
			ver, rng := normalizeNPMVersion(m[name]), ""
			if ver != "" && deps.IsRange(m[name]) {
				rng = strings.TrimSpace(m[name])
			}
			out = append(out, deps.Dependency{
				Ecosystem: deps.EcosystemNPM,
				Name:      name,
				Version:   ver,
				Range:     rng,
				Line:      findLine(name),
			})
		}
	}
	addMap(pkg.Dependencies)
	addMap(pkg.DevDependencies)
	addMap(pkg.PeerDependencies)
	addMap(pkg.OptionalDependencies)
	return out
}

func normalizeNPMVersion(raw string) string {
	v := strings.TrimSpace(raw)
	low := strings.ToLower(v)
	if v == "*" || low == "latest" || low == "next" || strings.HasPrefix(low, "workspace:") || strings.HasPrefix(low, "file:") || strings.HasPrefix(low, "git") {
		if v == "*" || low == "latest" {
			return v
		}
		return ""
	}
	v = strings.TrimPrefix(v, "^")
	v = strings.TrimPrefix(v, "~")
	v = strings.TrimPrefix(v, "=")
	return strings.TrimSpace(v)
}

// --- Optional ESLint JSON parser ---

type eslintFileResult struct {
	FilePath string `json:"filePath"`
	Messages []struct {
		RuleID   string `json:"ruleId"`
		Severity int    `json:"severity"` // 1 = warn, 2 = error
		Message  string `json:"message"`
		Line     int    `json:"line"`
		Column   int    `json:"column"`
	} `json:"messages"`
}

// ParseESLintJSON parses `eslint -f json` output into AgentOmniGuard findings.
func ParseESLintJSON(data []byte, stackAbsRoot, stackRelRoot string) []model.Finding {
	var results []eslintFileResult
	if err := json.Unmarshal(data, &results); err != nil {
		return nil
	}
	var out []model.Finding
	for _, fr := range results {
		file := normalizeTSPath(fr.FilePath, stackAbsRoot, stackRelRoot)
		for _, m := range fr.Messages {
			if m.Severity < 2 && m.RuleID == "" {
				continue
			}
			ruleID := "ESLINT:" + m.RuleID
			if m.RuleID == "" {
				ruleID = "ESLINT:parse"
			}
			sev := model.SeverityMajor
			if m.Severity == 1 {
				sev = model.SeverityInfo
			}
			out = append(out, model.Finding{
				RuleID:      ruleID,
				Title:       "ESLint " + m.RuleID,
				Category:    model.CategoryReliability,
				Severity:    sev,
				Engine:      "eslint",
				Language:    "typescript",
				File:        file,
				Line:        m.Line,
				Column:      m.Column,
				Message:     m.Message,
				Remediation: fmt.Sprintf("Fix the ESLint diagnostic (%s).", m.RuleID),
				Fingerprint: change.ComputeFingerprint(ruleID, file, m.Message),
			})
		}
	}
	return out
}
