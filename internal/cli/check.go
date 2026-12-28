package cli

import (
	"context"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/dev-codeforge-labs/agentomniguard/internal/change"
	"github.com/dev-codeforge-labs/agentomniguard/internal/config"
	"github.com/dev-codeforge-labs/agentomniguard/internal/gate"
	"github.com/dev-codeforge-labs/agentomniguard/internal/lang"
	"github.com/dev-codeforge-labs/agentomniguard/internal/model"
	"github.com/dev-codeforge-labs/agentomniguard/internal/proc"
	"github.com/dev-codeforge-labs/agentomniguard/internal/project"
	"github.com/dev-codeforge-labs/agentomniguard/internal/report"
	"github.com/dev-codeforge-labs/agentomniguard/internal/state"
)

func runCheck(global GlobalOptions, args []string, ioStreams IO) int {
	var full bool
	var format string
	var outputPath string

	fs := flag.NewFlagSet("check", flag.ContinueOnError)
	fs.SetOutput(ioStreams.Stderr)
	fs.BoolVar(&full, "full", false, "Run the end-of-turn pipeline (compile + affected tests + deep analysis).")
	fs.StringVar(&format, "format", "text", "Output format: text | md | json | sarif.")
	fs.StringVar(&outputPath, "output", "", "Write the report to this file instead of stdout.")
	fs.Usage = func() {
		fmt.Fprintln(ioStreams.Stdout, "Usage: agentomniguard check [--full] [--format text|md|json|sarif] [--output <file>] [<paths>...]")
	}
	if err := fs.Parse(args); err != nil {
		if err == flag.ErrHelp {
			return ExitOK
		}
		return ExitUsage
	}

	fmtLow := strings.ToLower(strings.TrimSpace(format))
	switch fmtLow {
	case "text", "md", "json", "sarif":
	default:
		fmt.Fprintf(ioStreams.Stderr, "Invalid --format %q (expected text, md, json, or sarif).\n", format)
		return ExitUsage
	}

	root := resolveCommandRoot(global, ioStreams)
	paths := state.NewPaths(root)
	_ = paths.EnsureLayout()

	userHome, _ := os.UserHomeDir()
	src := config.DefaultSources(root, userHome, ioStreams.Env)
	src.Explicit = global.ConfigPath
	loaded, err := config.Load(src)
	if err != nil {
		fmt.Fprintf(ioStreams.Stderr, "Configuration error: %v\n", err)
		return ExitConfig
	}
	cfg := loaded.Config

	gitClient := change.NewGitClient(proc.NewRunner(), root, 5*time.Second)
	tracker := change.NewTracker(paths, gitClient)
	ctx := context.Background()

	var result model.GateResult
	if full {
		eot := &gate.EndOfTurnGate{
			Paths:    paths,
			Config:   &cfg,
			Tracker:  tracker,
			Git:      gitClient,
			Registry: lang.Default(),
			Env:      ioStreams.Env,

			AllUncommitted: true,
		}
		result = eot.Run(ctx, model.HookEvent{
			Agent:     model.AgentManual,
			Gate:      model.GateEndOfTurn,
			SessionID: "manual",
			Cwd:       root,
		})
	} else {
		relPaths := resolveManualCheckPaths(ctx, root, fs.Args(), gitClient)
		repo, _ := project.Detect(root)
		files := make([]gate.FileUnderCheck, 0, len(relPaths))
		for _, rel := range relPaths {
			abs := filepath.Join(root, filepath.FromSlash(rel))
			baseText, found, _ := gitClient.ShowHEAD(ctx, rel)
			_, statErr := os.Stat(abs)
			files = append(files, gate.FileUnderCheck{
				AbsPath:      abs,
				RelPath:      rel,
				BaselineText: baseText,
				Deleted:      os.IsNotExist(statErr),
				Applied:      found,
			})
		}
		start := time.Now()
		fnd, sups, notes := gate.RunFastPipeline(ctx, paths, &cfg, repo, lang.Default(), files)
		blocking, advisory := gate.PartitionPostEdit(fnd, &cfg)
		verdict := gate.DecideVerdict(model.GatePostEdit, blocking, advisory, nil, &cfg)
		result = model.GateResult{
			Gate:            model.GatePostEdit,
			Verdict:         verdict,
			Blocking:        blocking,
			Advisory:        advisory,
			Notes:           notes,
			NewSuppressions: sups,
			Elapsed:         time.Since(start),
		}
	}

	rendered, err := formatManualReport(result, cfg.Report, fmtLow)
	if err != nil {
		fmt.Fprintf(ioStreams.Stderr, "Failed to render report: %v\n", err)
		return ExitInternalError
	}

	if outputPath != "" {
		if err := os.WriteFile(outputPath, []byte(rendered), 0o644); err != nil {
			fmt.Fprintf(ioStreams.Stderr, "Failed to write %s: %v\n", outputPath, err)
			return ExitInternalError
		}
	} else {
		_, _ = io.WriteString(ioStreams.Stdout, rendered)
		if rendered != "" && !strings.HasSuffix(rendered, "\n") {
			_, _ = io.WriteString(ioStreams.Stdout, "\n")
		}
	}

	if result.Verdict == model.VerdictBlock || result.Verdict == model.VerdictHalt {
		return ExitBlock
	}
	return ExitOK
}

func resolveManualCheckPaths(ctx context.Context, root string, args []string, gitClient change.GitClient) []string {
	if len(args) > 0 {
		var out []string
		for _, a := range args {
			abs := a
			if !filepath.IsAbs(abs) {
				abs = filepath.Join(root, a)
			}
			if rel, err := filepath.Rel(root, abs); err == nil && !strings.HasPrefix(rel, "..") {
				out = append(out, filepath.ToSlash(rel))
			}
		}
		return out
	}
	if gitClient != nil {
		if dirty, err := gitClient.DirtyFiles(ctx); err == nil {
			var out []string
			for _, rel := range dirty {
				if gate.IsRelevantFile(rel) {
					out = append(out, rel)
				}
			}
			return out
		}
	}
	return nil
}

func formatManualReport(result model.GateResult, reportCfg config.ReportConfig, format string) (string, error) {
	switch format {
	case "md":
		return report.RenderHumanMarkdown(result), nil
	case "json":
		return report.RenderJSON(result)
	case "sarif":
		all := make([]model.Finding, 0, len(result.Blocking)+len(result.Advisory))
		all = append(all, result.Blocking...)
		all = append(all, result.Advisory...)
		return report.RenderSARIF(all, Version)
	default:
		fb := report.RenderAgent(result, reportCfg)
		if fb.Verdict == model.VerdictPass && fb.Report == "" {
			return fmt.Sprintf("AGENTOMNIGUARD PASS - 0 blocking, 0 advisory - %s\n", result.Gate), nil
		}
		return fb.Report + "\n", nil
	}
}
