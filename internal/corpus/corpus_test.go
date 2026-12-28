package corpus

import (
	"context"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strings"
	"testing"
	"time"

	"github.com/dev-codeforge-labs/agentomniguard/internal/config"
	"github.com/dev-codeforge-labs/agentomniguard/internal/gate"
	"github.com/dev-codeforge-labs/agentomniguard/internal/lang"
	"github.com/dev-codeforge-labs/agentomniguard/internal/lang/angular"
	"github.com/dev-codeforge-labs/agentomniguard/internal/lang/csharp"
	"github.com/dev-codeforge-labs/agentomniguard/internal/lang/golang"
	"github.com/dev-codeforge-labs/agentomniguard/internal/lang/java"
	"github.com/dev-codeforge-labs/agentomniguard/internal/lang/python"
	"github.com/dev-codeforge-labs/agentomniguard/internal/lang/react"
	"github.com/dev-codeforge-labs/agentomniguard/internal/lang/rust"
	"github.com/dev-codeforge-labs/agentomniguard/internal/lang/typescript"
	"github.com/dev-codeforge-labs/agentomniguard/internal/model"
	"github.com/dev-codeforge-labs/agentomniguard/internal/project"
	"github.com/dev-codeforge-labs/agentomniguard/internal/state"
)

const (
	batchSize   = 40
	maxFileSize = 512 << 10
)

// TestRealCode checks every source file under the folders of AOG_CORPUS (separated like PATH) or, by
// default, some packages of the Go standard library. AOG_CORPUS_STEP=n takes one file out of n.
func TestRealCode(t *testing.T) {
	for _, register := range []func(){java.Register, golang.Register, csharp.Register, python.Register,
		rust.Register, typescript.Register, react.Register, angular.Register} {
		register()
	}
	roots := filepath.SplitList(os.Getenv("AOG_CORPUS"))
	if len(roots) == 0 {
		goroot, err := exec.Command("go", "env", "GOROOT").Output()
		if err != nil {
			t.Skipf("no Go installation to read: %v", err)
		}
		for _, pkg := range []string{"encoding/json", "go/parser", "net/url", "text/template"} {
			roots = append(roots, filepath.Join(strings.TrimSpace(string(goroot)), "src", filepath.FromSlash(pkg)))
		}
	}
	step := 1
	_, _ = fmt.Sscan(os.Getenv("AOG_CORPUS_STEP"), &step)
	for _, root := range roots {
		t.Run(filepath.Base(root), func(t *testing.T) { checkTree(t, root, max(step, 1)) })
	}
}

func checkTree(t *testing.T, root string, step int) {
	cfg := config.Default()
	cfg.Exclude = nil
	repo, _ := project.Detect(root)
	paths := state.NewPaths(t.TempDir()) // nothing is written into the corpus
	if err := paths.EnsureLayout(); err != nil {
		t.Fatal(err)
	}

	var files []gate.FileUnderCheck
	seen := 0
	err := filepath.WalkDir(root, func(path string, d os.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return err
		}
		rel, _ := filepath.Rel(root, path)
		// An empty file cannot be an unchanged one: an empty baseline means that the file is new.
		if info, err := d.Info(); err != nil || info.Size() == 0 || info.Size() > maxFileSize || !gate.IsRelevantFile(filepath.ToSlash(rel)) {
			return nil
		}
		if seen++; seen%step == 0 {
			files = append(files, gate.FileUnderCheck{AbsPath: path, RelPath: filepath.ToSlash(rel)})
		}
		return nil
	})
	if err != nil || len(files) == 0 {
		t.Fatalf("no source files in %s (%v)", root, err)
	}

	start := time.Now()
	blocking := map[string][]string{}
	for batch := files; len(batch) > 0; batch = batch[min(batchSize, len(batch)):] {
		now := batch[:min(batchSize, len(batch))]
		// Everything is new.
		findings, _, unverified := gate.RunFastPipeline(context.Background(), paths, &cfg, repo, lang.Default(), now)
		for _, u := range unverified {
			t.Errorf("%s", u)
		}
		lines := map[string]int{}
		unchanged := make([]gate.FileUnderCheck, len(now))
		for i, f := range now {
			data, err := os.ReadFile(f.AbsPath)
			if err != nil {
				t.Fatal(err)
			}
			lines[f.RelPath] = strings.Count(string(data), "\n") + 1
			unchanged[i] = f
			unchanged[i].BaselineText = string(data)
		}
		for _, f := range findings {
			if total, known := lines[f.File]; !known || f.Line < 1 || f.Line > total || f.Message == "" || f.Fingerprint == "" {
				t.Errorf("malformed finding (the file has %d lines): %+v", total, f)
			}
			if f.Severity == model.SeverityBlocker || f.Severity == model.SeverityCritical {
				blocking[f.RuleID] = append(blocking[f.RuleID], fmt.Sprintf("%s:%d %s", f.File, f.Line, f.Message))
			}
		}
		// Nothing is new: any finding would blame the agent for old code.
		findings, _, _ = gate.RunFastPipeline(context.Background(), paths, &cfg, repo, lang.Default(), unchanged)
		for _, f := range findings {
			t.Errorf("reported in a file without changes: %s:%d [%s] %s", f.File, f.Line, f.RuleID, f.Message)
		}
	}

	t.Logf("%d files in %s", len(files), time.Since(start).Round(time.Millisecond))
	rules := make([]string, 0, len(blocking))
	for id := range blocking {
		rules = append(rules, id)
	}
	sort.Strings(rules)
	for _, id := range rules {
		t.Logf("%s: %d\n\t%s", id, len(blocking[id]), strings.Join(blocking[id][:min(6, len(blocking[id]))], "\n\t"))
	}
}
