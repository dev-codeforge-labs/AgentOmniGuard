package typescript

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"reflect"
	"runtime"
	"strings"
	"testing"

	"github.com/dev-codeforge-labs/agentomniguard/internal/proc"
	"github.com/dev-codeforge-labs/agentomniguard/internal/project"
)

func writeTree(t *testing.T, files map[string]string) string {
	t.Helper()
	root := t.TempDir()
	for rel, content := range files {
		p := filepath.Join(root, filepath.FromSlash(rel))
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(content), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	return root
}

// scriptedTsc fails only when asked to check tsconfig.app.json, as tsc does with a Vite template.
type scriptedTsc struct{ projects []string }

func (s *scriptedTsc) Run(_ context.Context, req proc.Request) (proc.Result, error) {
	cfg := ""
	for i, a := range req.Command {
		if a == "-p" {
			cfg = req.Command[i+1]
		}
	}
	s.projects = append(s.projects, cfg)
	if cfg == "tsconfig.app.json" {
		return proc.Result{ExitCode: 2, Output: "src/a.ts(1,14): error TS2322: Type 'string' is not assignable to type 'number'.\n"}, nil
	}
	return proc.Result{}, nil
}

func TestReferencedProjectsAreTypeChecked(t *testing.T) {
	bin := "tsc"
	if runtime.GOOS == "windows" {
		bin = "tsc.cmd"
	}
	root := writeTree(t, map[string]string{
		"node_modules/.bin/" + bin: "",
		"tsconfig.json":            "{\n  // solution\n  \"files\": [],\n  \"references\": [{ \"path\": \"./tsconfig.app.json\" }, { \"path\": \"./tsconfig.node.json\" }, { \"path\": \"./app\" },],\n}\n",
		"tsconfig.app.json":        `{"compilerOptions": {"composite": true}, "include": ["src"]}`,
		"tsconfig.node.json":       `{"files": ["vite.config.ts"]}`,
		"app/tsconfig.json":        `{"files": ["m.ts"], "references": [{"path": "../lib"}]}`,
		"lib/tsconfig.json":        `{"files": ["l.ts"]}`,
	})
	tsc := &scriptedTsc{}
	out, err := NewBuildRunner(tsc).Compile(context.Background(), project.Stack{Kind: project.StackTypeScript, AbsRoot: root}, nil)
	if err != nil || out.CompileOK || len(out.Findings) != 1 || out.Findings[0].File != "src/a.ts" {
		t.Fatalf("expected the TS2322 of the referenced project, got %+v (%v)", out, err)
	}
	if want := []string{"", "tsconfig.app.json", "tsconfig.node.json", "lib/tsconfig.json"}; !reflect.DeepEqual(tsc.projects, want) {
		t.Errorf("checked %q, want %q", tsc.projects, want)
	}
	if len(out.Unverified) != 1 || !strings.Contains(out.Unverified[0], "app/tsconfig.json") {
		t.Errorf("a project that needs tsc -b must be noted, got %q", out.Unverified)
	}
}

func TestStripJSONC(t *testing.T) {
	in := "\ufeff{ /* a, */ \"u\": \"http://x/*y*/\\\"//\", // c\n \"l\": [1, 2, ], }"
	var got struct {
		U string
		L []int
	}
	if err := json.Unmarshal(stripJSONC([]byte(in)), &got); err != nil {
		t.Fatalf("%v: %s", err, stripJSONC([]byte(in)))
	}
	if got.U != `http://x/*y*/"//` || len(got.L) != 2 {
		t.Errorf("got %+v", got)
	}
}
