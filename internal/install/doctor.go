package install

import (
	"context"
	"errors"
	"fmt"
	"path/filepath"
	"runtime"
	"strings"
	"time"

	"github.com/dev-codeforge-labs/agentomniguard/internal/change"
	"github.com/dev-codeforge-labs/agentomniguard/internal/config"
	"github.com/dev-codeforge-labs/agentomniguard/internal/consult"
	"github.com/dev-codeforge-labs/agentomniguard/internal/model"
	"github.com/dev-codeforge-labs/agentomniguard/internal/proc"
	"github.com/dev-codeforge-labs/agentomniguard/internal/project"
	"github.com/dev-codeforge-labs/agentomniguard/internal/state"
)

// DoctorRow is one line in the `agentomniguard doctor` diagnostic table.
type DoctorRow struct {
	Check       string
	Status      string // OK | WARN | FAIL
	Detail      string
	Remediation string
}

// RunDoctor inspects runtime, config, git, polyglot stacks/toolchains, index cache, hooks, and consultation CLIs.
func RunDoctor(ctx context.Context, projectRoot, userHome, explicitConfig string, env map[string]string) []DoctorRow {
	windows := runtime.GOOS == "windows"
	paths := state.NewPaths(projectRoot)
	var rows []DoctorRow

	// 1. Runtime
	rows = append(rows, DoctorRow{
		Check:  "Runtime",
		Status: "OK",
		Detail: fmt.Sprintf("Go %s (%s/%s, CGO_ENABLED=0)", runtime.Version(), runtime.GOOS, runtime.GOARCH),
	})

	// 2. Config
	src := config.DefaultSources(projectRoot, userHome, env)
	src.Explicit = explicitConfig
	loaded, cfgErr := config.Load(src)
	cfg := config.Default()
	if cfgErr != nil {
		rows = append(rows, DoctorRow{
			Check:       "Configuration",
			Status:      "FAIL",
			Detail:      cfgErr.Error(),
			Remediation: "Fix invalid keys in agentomniguard.yml.",
		})
	} else if len(loaded.Warnings) > 0 {
		cfg = loaded.Config
		rows = append(rows, DoctorRow{
			Check:       "Configuration",
			Status:      "WARN",
			Detail:      strings.Join(loaded.Warnings, "; "),
			Remediation: "Remove or correct unknown keys in agentomniguard.yml.",
		})
	} else {
		cfg = loaded.Config
		rows = append(rows, DoctorRow{Check: "Configuration", Status: "OK", Detail: "Valid configuration loaded."})
	}

	// 3. Git
	gitClient := change.NewGitClient(proc.NewRunner(), projectRoot, 5*time.Second)
	isRepo, gitErr := gitClient.IsRepo(ctx)
	switch {
	case errors.Is(gitErr, change.ErrGitDubiousOwnership):
		rows = append(rows, DoctorRow{
			Check:       "Git",
			Status:      "WARN",
			Detail:      "Git refused to read repository (dubious ownership).",
			Remediation: "Run 'git config --global --add safe.directory " + filepath.ToSlash(projectRoot) + "'.",
		})
	case gitErr != nil || !isRepo:
		rows = append(rows, DoctorRow{
			Check:       "Git",
			Status:      "WARN",
			Detail:      "Not a git repository (shell edits cannot be detected; use --pre-edit always).",
			Remediation: "Initialize git or run 'agentomniguard install --pre-edit always'.",
		})
	default:
		rows = append(rows, DoctorRow{Check: "Git", Status: "OK", Detail: "Git repository detected (read-only checks ready)."})
	}

	// 4. Polyglot stacks & toolchains
	repo, _ := project.Detect(projectRoot)
	if len(repo.Stacks) == 0 {
		rows = append(rows, DoctorRow{
			Check:  "Project stacks",
			Status: "WARN",
			Detail: "No known build manifests detected in project root.",
		})
	} else {
		for _, st := range repo.Stacks {
			loc := st.RelRoot
			if loc == "" {
				loc = "."
			}
			toolStatus, toolDetail := checkStackToolchain(st, cfg, env, windows)
			rows = append(rows, DoctorRow{
				Check:  fmt.Sprintf("Stack (%s @ %s)", st.Kind, loc),
				Status: toolStatus,
				Detail: toolDetail,
			})
		}
	}

	// 5. Repository index cache (warmup)
	indexPath := filepath.Join(paths.CacheDir(), "index.json")
	if idx, ok := project.LoadIndex(indexPath); ok {
		rows = append(rows, DoctorRow{
			Check:  "Repo index (warmup)",
			Status: "OK",
			Detail: fmt.Sprintf("%d file(s) indexed at %s", len(idx.Files), idx.BuiltAt.Format(time.RFC3339)),
		})
	} else {
		rows = append(rows, DoctorRow{
			Check:       "Repo index (warmup)",
			Status:      "WARN",
			Detail:      "Index cache not built yet.",
			Remediation: "Run 'agentomniguard warmup' for instant multi-file lookups on large repos.",
		})
	}

	// 6. Agent hooks
	for _, agent := range []model.AgentKind{model.AgentClaude, model.AgentGemini, model.AgentCodex} {
		p, _ := SettingsPath(agent, "project", projectRoot, userHome)
		doc, exists, err := ReadSettings(p)
		label := "Hooks (" + agent.DisplayName() + ")"
		if err != nil {
			rows = append(rows, DoctorRow{Check: label, Status: "FAIL", Detail: "Invalid JSON in " + filepath.ToSlash(p)})
			continue
		}
		if !exists {
			rows = append(rows, DoctorRow{Check: label, Status: "WARN", Detail: "Not installed in project.", Remediation: "Run 'agentomniguard install --agent " + string(agent) + "'."})
			continue
		}
		gates := InstalledGates(doc, agent)
		if len(gates) == 0 {
			rows = append(rows, DoctorRow{Check: label, Status: "WARN", Detail: "Config exists but no AgentOmniGuard hooks found."})
			continue
		}
		if windows && HasWindowsCommandWithoutCallOperator(doc, agent) {
			rows = append(rows, DoctorRow{
				Check:       label,
				Status:      "WARN",
				Detail:      "Windows hook command is missing PowerShell '&' call operator.",
				Remediation: "Re-run 'agentomniguard install --agent " + string(agent) + "' to rewrite hooks.",
			})
			continue
		}
		gateNames := make([]string, len(gates))
		for i, g := range gates {
			gateNames[i] = string(g)
		}
		rows = append(rows, DoctorRow{Check: label, Status: "OK", Detail: "Installed gates: " + strings.Join(gateNames, ", ")})
	}

	// 7. Second-model consultation
	if !cfg.Consult.Enabled {
		rows = append(rows, DoctorRow{Check: "Consultation", Status: "OK", Detail: "Disabled (opt-in via consult.enabled: true)."})
	} else if cand, ok := consult.SelectAgent(model.AgentManual, cfg.Consult, env, windows); ok {
		rows = append(rows, DoctorRow{Check: "Consultation", Status: "OK", Detail: "Available CLI: " + cand.Agent.DisplayName()})
	} else {
		rows = append(rows, DoctorRow{Check: "Consultation", Status: "WARN", Detail: "Enabled, but no configured consultation CLI found on PATH."})
	}

	return rows
}

func checkStackToolchain(st project.Stack, cfg config.Config, env map[string]string, windows bool) (string, string) {
	switch st.Kind {
	case project.StackJava:
		if st.BuildTool == project.ToolGradle {
			if exe, ok := project.LocateGradle(st.AbsRoot, env, windows); ok {
				return "OK", fmt.Sprintf("Gradle (%s): %s", exe.Source, exe.Command[0])
			}
			return "WARN", "Gradle wrapper/executable not found on PATH."
		}
		if exe, ok := project.LocateMaven(st.AbsRoot, cfg.Build.Maven.UseDaemon, env, windows); ok {
			return "OK", fmt.Sprintf("Maven (%s): %s", exe.Source, exe.Command[0])
		}
		return "WARN", "Maven wrapper/executable not found on PATH."
	case project.StackGo:
		if exe, ok := project.LocateTool("go", env, windows); ok {
			return "OK", "go: " + exe.Command[0]
		}
		return "WARN", "'go' not found on PATH."
	case project.StackCSharp:
		if exe, ok := project.LocateTool("dotnet", env, windows); ok {
			return "OK", "dotnet: " + exe.Command[0]
		}
		return "WARN", "'dotnet' not found on PATH."
	case project.StackPython:
		if exe, ok := project.LocateTool("pytest", env, windows); ok {
			return "OK", "pytest: " + exe.Command[0]
		}
		if exe, ok := project.LocateTool("python", env, windows); ok {
			return "OK", "python: " + exe.Command[0]
		}
		return "WARN", "Neither 'pytest' nor 'python' found on PATH."
	case project.StackRust:
		if exe, ok := project.LocateTool("cargo", env, windows); ok {
			return "OK", "cargo: " + exe.Command[0]
		}
		return "WARN", "'cargo' not found on PATH."
	case project.StackTypeScript, project.StackReact, project.StackAngular:
		if exe, ok := project.LocateNodeTool(st.AbsRoot, "tsc", env, windows); ok {
			return "OK", fmt.Sprintf("tsc (%s): %s", exe.Source, exe.Command[0])
		}
		return "WARN", "'tsc' not found in node_modules/.bin or PATH."
	default:
		return "OK", string(st.BuildTool)
	}
}
