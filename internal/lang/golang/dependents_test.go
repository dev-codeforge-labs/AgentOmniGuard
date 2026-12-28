package golang

import (
	"context"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"github.com/dev-codeforge-labs/agentomniguard/internal/lang"
	"github.com/dev-codeforge-labs/agentomniguard/internal/proc"
	"github.com/dev-codeforge-labs/agentomniguard/internal/project"
)

func writeModule(t *testing.T, files map[string]string) project.Stack {
	t.Helper()
	dir := t.TempDir()
	files["go.mod"] = "module example.com/m\n\ngo 1.21\n"
	for rel, content := range files {
		p := filepath.Join(dir, filepath.FromSlash(rel))
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(content), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	return project.Stack{Kind: project.StackGo, AbsRoot: dir, BuildTool: project.ToolGo}
}

func TestDependentsAreCompiledAndTested(t *testing.T) {
	st := writeModule(t, map[string]string{
		"a/a.go":      "package a\n\ntype T struct{ N int }\n\nfunc F() T { return T{1} }\n",
		"b/b.go":      "package b\n\nimport \"example.com/m/a\"\n\nfunc G() a.T { return a.F() }\n",
		"b/b_test.go": "package b\n\nimport \"testing\"\n\nfunc TestG(t *testing.T) {\n\tif G().N != 2 {\n\t\tt.Error(\"G broke\")\n\t}\n}\n",
		"c/c.go":      "package c\n\nimport \"example.com/m/b\"\n\nfunc H() int { return b.G().N }\n",
		"d/d.go":      "package d\n",
		"d/d_test.go": "package d_test\n\nimport (\n\t\"testing\"\n\n\t\"example.com/m/a\"\n)\n\nfunc TestD(t *testing.T) { _ = a.F() }\n",
		// Unrelated, and with an old vet warning: must not be dragged in.
		"z/z.go": "package z\n\nimport \"fmt\"\n\nfunc Z() { fmt.Printf(\"%d\\n\", \"x\") }\n",
		// Uses a, but its vet warning is older than the edit.
		"y/y.go": "package y\n\nimport (\n\t\"fmt\"\n\n\t\"example.com/m/a\"\n)\n\nfunc Y() { fmt.Printf(\"%s\\n\", a.F().N) }\n",
	})
	br := NewBuildRunner(proc.NewRunner())
	tool, ok := project.LocateTool("go", lang.EnvOr(br.env), filepath.Separator == '\\')
	if !ok {
		t.Skip("go not available on PATH")
	}
	deps, err := br.findDependents(context.Background(), tool.Command, st, []string{"./a"})
	if err != nil {
		t.Fatal(err)
	}
	if want := []string{"./b", "./c", "./d", "./y"}; !reflect.DeepEqual(deps.all, want) {
		t.Errorf("all = %v, want %v", deps.all, want)
	}
	if want := []string{"./b", "./d", "./y"}; !reflect.DeepEqual(deps.direct, want) {
		t.Errorf("direct = %v, want %v", deps.direct, want)
	}

	out, err := br.Compile(context.Background(), st, []string{"a/a.go"})
	if err != nil || !out.CompileOK {
		t.Fatalf("old vet warnings in other packages must not fail the build: %+v (%v)", out, err)
	}
	tests, err := br.RunAffectedTests(context.Background(), st, []string{"a/a.go"}, lang.TestOptions{Scope: "affected"})
	if err != nil || len(tests.Findings) != 1 || !strings.Contains(tests.Findings[0].Message, "G broke") {
		t.Errorf("expected the failing test of the importer, got %+v (%v)", tests, err)
	}

	// c never names package a, but it breaks when T loses its field.
	if err := os.WriteFile(filepath.Join(st.AbsRoot, "a", "a.go"), []byte("package a\n\ntype T struct{ M int }\n\nfunc F() T { return T{1} }\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	_ = os.Remove(filepath.Join(st.AbsRoot, "b", "b_test.go"))
	_ = os.RemoveAll(filepath.Join(st.AbsRoot, "y"))
	out, err = br.Compile(context.Background(), st, []string{"a/a.go"})
	if err != nil || out.CompileOK || len(out.Findings) == 0 || !strings.Contains(out.Findings[0].Message, "undefined") {
		t.Errorf("expected the error of the indirect dependent, got %+v (%v)", out, err)
	}
}
