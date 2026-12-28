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
	"github.com/dev-codeforge-labs/agentomniguard/internal/relpath"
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

	scope, scopeCode := manualScope(ctx, root, fs.Args(), full, cfg.Exclude, gitClient, ioStreams.Stderr)
	if scopeCode != ExitOK {
		return scopeCode
	}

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
		repo, _ := project.Detect(root)
		files := make([]gate.FileUnderCheck, 0, len(scope.files))
		for _, rel := range scope.files {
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
		fnd, sups, unverified := gate.RunFastPipeline(ctx, paths, &cfg, repo, lang.Default(), files)
		blocking, advisory := gate.PartitionPostEdit(fnd, &cfg)
		verdict := gate.DecideVerdict(model.GatePostEdit, blocking, advisory, nil, &cfg)
		result = model.GateResult{
			Gate:            model.GatePostEdit,
			Verdict:         verdict,
			Blocking:        blocking,
			Advisory:        advisory,
			Unverified:      unverified,
			NewSuppressions: sups,
			Elapsed:         time.Since(start),
		}
	}

	result.Unverified = append(scope.unverified, result.Unverified...)
	if fmtLow == "sarif" { // the format has no place for them
		for _, n := range result.Unverified {
			fmt.Fprintf(ioStreams.Stderr, "Not verified: %s\n", n)
		}
	}

	rendered, err := formatManualReport(result, cfg.Report, fmtLow, len(scope.files))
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

// checkScope lists the files a manual check judges and what the user must know about the rest.
type checkScope struct {
	files      []string // project-relative, forward slashes
	unverified []string
}

// manualScope resolves what to check: the named files and folders, or every uncommitted change.
// It returns an exit code other than ExitOK, after explaining why, when that cannot be known:
// a PASS would claim that something was checked.
func manualScope(ctx context.Context, root string, args []string, full bool, exclude []string,
	gitClient change.GitClient, stderr io.Writer) (checkScope, int) {
	var scope checkScope
	dirty, gitErr := gitClient.DirtyFiles(ctx)
	if full || len(args) == 0 {
		if gitErr != nil {
			hint := "Name the files or folders to check, or run it inside a git repository."
			if full {
				hint = "check --full needs a git repository."
			}
			fmt.Fprintf(stderr, "Cannot list the uncommitted changes: %v\n%s\n", gitErr, hint)
			return scope, ExitEnvironment
		}
		scope.files = checkableFiles(root, dirty, "", exclude)
		if len(scope.files) == 0 {
			scope.unverified = append(scope.unverified, "Nothing to check: no uncommitted changes in supported files.")
		}
		return scope, ExitOK
	}

	seen := make(map[string]bool)
	add := func(rels ...string) {
		for _, rel := range rels {
			if !seen[rel] {
				seen[rel] = true
				scope.files = append(scope.files, rel)
			}
		}
	}
	for _, arg := range args {
		abs := arg
		if !filepath.IsAbs(abs) {
			abs = filepath.Join(root, arg)
		}
		rel, err := filepath.Rel(root, abs)
		if err != nil || relpath.Escapes(rel) {
			fmt.Fprintf(stderr, "%s is outside the project (%s).\n", arg, root)
			return scope, ExitUsage
		}
		rel = filepath.ToSlash(rel)
		info, statErr := os.Stat(abs)
		switch {
		case statErr == nil && info.IsDir():
			inDir, what := walkFiles(root, abs, exclude), "supported files"
			if gitErr == nil { // files equal to HEAD cannot have new problems
				inDir, what = dirty, "uncommitted changes in supported files"
			}
			found := checkableFiles(root, inDir, rel, exclude)
			if len(found) == 0 {
				scope.unverified = append(scope.unverified, fmt.Sprintf("Nothing to check in %s: no %s.", rel, what))
			}
			add(found...)
		case statErr != nil && !isInHEAD(ctx, gitClient, rel):
			fmt.Fprintf(stderr, "%s does not exist.\n", arg)
			return scope, ExitUsage
		case len(checkableFiles(root, []string{rel}, "", exclude)) == 0:
			scope.unverified = append(scope.unverified, fmt.Sprintf("%s (unsupported file type or excluded by the configuration).", rel))
		default:
			add(rel)
		}
	}
	return scope, ExitOK
}

func isInHEAD(ctx context.Context, gitClient change.GitClient, rel string) bool {
	_, found, err := gitClient.ShowHEAD(ctx, rel)
	return err == nil && found
}

// checkableFiles keeps the supported, not excluded files under dir ("" or "." for all).
func checkableFiles(root string, rels []string, dir string, exclude []string) []string {
	var out []string
	for _, rel := range rels {
		inDir := dir == "" || dir == "." || strings.HasPrefix(rel, dir+"/")
		if inDir && gate.IsRelevantFile(rel) && !change.IsExcluded(root, exclude, rel) {
			out = append(out, rel)
		}
	}
	return out
}

func walkFiles(root, dir string, exclude []string) []string {
	var out []string
	_ = filepath.WalkDir(dir, func(path string, d os.DirEntry, err error) error {
		if err != nil {
			return nil
		}
		rel, relErr := filepath.Rel(root, path)
		if relErr != nil {
			return nil
		}
		rel = filepath.ToSlash(rel)
		if !d.IsDir() {
			out = append(out, rel)
		} else if d.Name() == ".git" || (path != dir && change.IsExcluded(root, exclude, rel+"/x")) {
			return filepath.SkipDir
		}
		return nil
	})
	return out
}

func formatManualReport(result model.GateResult, reportCfg config.ReportConfig, format string, checked int) (string, error) {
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
		text := fb.Report
		if fb.Verdict == model.VerdictPass && text == "" {
			headline := "PASS"
			if len(result.Unverified) > 0 {
				headline = "PASS, NOT FULLY VERIFIED"
			}
			text = fmt.Sprintf("AGENTOMNIGUARD %s - 0 blocking, 0 advisory - %s - %d file(s) checked", headline, result.Gate, checked)
			if checked == 0 {
				text = fmt.Sprintf("AGENTOMNIGUARD NOT VERIFIED - nothing was checked - %s", result.Gate)
			}
		}
		if len(result.Unverified) > 0 {
			text += "\n\nNot verified:\n- " + strings.Join(result.Unverified, "\n- ")
		}
		return text + "\n", nil
	}
}
