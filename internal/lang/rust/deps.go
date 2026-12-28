package rust

import (
	"bufio"
	"context"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"strings"
	"time"

	"github.com/dev-codeforge-labs/agentomniguard/internal/deps"
	"github.com/dev-codeforge-labs/agentomniguard/internal/lang"
	"github.com/dev-codeforge-labs/agentomniguard/internal/model"
	"github.com/dev-codeforge-labs/agentomniguard/internal/proc"
	"github.com/dev-codeforge-labs/agentomniguard/internal/project"
)

// DeepAnalyzer runs END_OF_TURN Rust checks:
// 1. Cargo.toml dependency diff + crates.io OSV lookup
// 2. Optional `cargo clippy --message-format=json` when cfg.Linters.External is enabled.
type DeepAnalyzer struct {
	Client deps.OSVClient
	Runner proc.Runner
}

// NewDeepAnalyzer constructs the Rust END_OF_TURN DeepAnalyzer.
func NewDeepAnalyzer(r proc.Runner) *DeepAnalyzer {
	if r == nil {
		r = proc.NewRunner()
	}
	return &DeepAnalyzer{Runner: r}
}

func (*DeepAnalyzer) Name() string { return "rust-crates-osv-clippy" }

func (a *DeepAnalyzer) Analyze(ctx context.Context, req lang.DeepRequest) ([]model.Finding, []string, error) {
	var findings []model.Finding
	var notes []string

	// 1. Cargo.toml dependency diff + OSV (crates.io)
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
		if !strings.EqualFold(filepath.Base(rel), "Cargo.toml") {
			continue
		}
		abs := filepath.Join(req.ProjectRoot, filepath.FromSlash(rel))
		curBytes, err := os.ReadFile(abs)
		if err != nil {
			continue
		}
		baseDeps := ParseCargoToml([]byte(req.Baselines[rel]))
		curDeps := ParseCargoToml(curBytes)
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

	// 2. Optional `cargo clippy --message-format=json`
	if req.Config != nil && req.Config.Linters.External && a.Runner != nil {
		if tool, ok := project.LocateTool("cargo", req.Env, runtime.GOOS == "windows"); ok {
			for _, st := range req.Repo.AffectedStacks(req.ChangedFiles) {
				if st.Kind != project.StackRust {
					continue
				}
				args := append([]string{}, tool.Command...)
				args = append(args, "clippy", "--all-targets", "--message-format=json")
				res, err := a.Runner.Run(ctx, proc.Request{Command: args, Dir: st.AbsRoot, Timeout: 30 * time.Second})
				if err == nil && !res.TimedOut {
					findings = append(findings, ParseCargoJSONDiagnostics(res.Output, st.RelRoot, "clippy", true)...)
				}
			}
		}
	}

	return findings, notes, nil
}

// --- Cargo.toml dependency parser ---

var (
	reCargoSimpleDep = regexp.MustCompile(`^([A-Za-z0-9_-]+)\s*=\s*["']([^"']+)["']`)
	reCargoInlineDep = regexp.MustCompile(`^([A-Za-z0-9_-]+)\s*=\s*\{[^}]*version\s*=\s*["']([^"']+)["']`)
	reCargoSubVer    = regexp.MustCompile(`^version\s*=\s*["']([^"']+)["']`)
)

// ParseCargoToml extracts crate dependencies from [dependencies], [dev-dependencies],
// [build-dependencies], [workspace.dependencies], and [dependencies.<crate>] sections.
func ParseCargoToml(data []byte) []deps.Dependency {
	if len(strings.TrimSpace(string(data))) == 0 {
		return nil
	}
	var out []deps.Dependency
	seen := make(map[string]bool)
	scanner := bufio.NewScanner(strings.NewReader(string(data)))
	lineNo := 0
	section := ""
	subCrate := ""

	add := func(name, ver string, line int) {
		name = strings.TrimSpace(name)
		rng := ""
		if deps.IsRange(ver) { // a bare "1.2.3" is one too, but that is how every crate is declared
			rng = strings.TrimSpace(ver)
		}
		ver = normalizeCargoVersion(ver)
		if name == "" || seen[name] {
			return
		}
		seen[name] = true
		out = append(out, deps.Dependency{
			Ecosystem: deps.EcosystemCrates,
			Name:      name,
			Version:   ver,
			Range:     rng,
			Line:      line,
		})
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
			sec := strings.TrimSpace(raw[1 : len(raw)-1])
			section = strings.ToLower(sec)
			subCrate = ""
			for _, pfx := range []string{"dependencies.", "dev-dependencies.", "build-dependencies.", "workspace.dependencies."} {
				if strings.HasPrefix(section, pfx) {
					subCrate = strings.TrimPrefix(sec, sec[:len(pfx)])
					break
				}
			}
			continue
		}

		if subCrate != "" {
			if m := reCargoSubVer.FindStringSubmatch(raw); m != nil {
				add(subCrate, m[1], lineNo)
			}
			continue
		}

		if isCargoDepSection(section) {
			if m := reCargoSimpleDep.FindStringSubmatch(raw); m != nil {
				add(m[1], m[2], lineNo)
			} else if m := reCargoInlineDep.FindStringSubmatch(raw); m != nil {
				add(m[1], m[2], lineNo)
			}
		}
	}
	return out
}

func isCargoDepSection(sec string) bool {
	return sec == "dependencies" || sec == "dev-dependencies" ||
		sec == "build-dependencies" || sec == "workspace.dependencies" ||
		strings.HasSuffix(sec, ".dependencies") || strings.HasSuffix(sec, ".dev-dependencies")
}

func normalizeCargoVersion(v string) string {
	v = strings.TrimSpace(v)
	v = strings.TrimPrefix(v, "=")
	v = strings.TrimPrefix(v, "^")
	v = strings.TrimPrefix(v, "~")
	return strings.TrimSpace(v)
}
