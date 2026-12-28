package java

import (
	"context"
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/odvcencio/gotreesitter"

	"github.com/dev-codeforge-labs/agentomniguard/internal/config"
	"github.com/dev-codeforge-labs/agentomniguard/internal/lang"
	"github.com/dev-codeforge-labs/agentomniguard/internal/syntax"
)

func bigJavaClass(methods int) string {
	var b strings.Builder
	b.WriteString("package a;\n\nimport java.util.*;\n\npublic class Big {\n")
	for i := range methods {
		fmt.Fprintf(&b, `  public String method%d(String arg, int n) {
    List<String> items = new ArrayList<>();
    for (int j = 0; j < n; j++) {
      if (arg != null && arg.length() > j) { items.add(arg.substring(j) + "v"); }
      else { items.add(String.format("%%s-%%d", arg, j)); }
    }
    return items.isEmpty() ? null : items.get(0);
  }

`, i)
	}
	b.WriteString("}\n")
	return b.String()
}

func TestTreeIndexMatchesAPlainWalk(t *testing.T) {
	tree, err := syntax.Parse(syntax.LangJava, []byte(bigJavaClass(4)))
	if err != nil {
		t.Fatal(err)
	}
	defer tree.Close()
	jf := &javaFile{tree: tree}
	types := []string{"method_invocation", "identifier", "for_statement", "identifier"}
	var check func(n *gotreesitter.Node)
	checked := 0
	check = func(root *gotreesitter.Node) {
		var want []*gotreesitter.Node
		var walk func(n *gotreesitter.Node)
		walk = func(n *gotreesitter.Node) {
			if slices.Contains(types, tree.TypeOf(n)) {
				want = append(want, n)
			}
			for i := 0; i < n.ChildCount(); i++ {
				walk(n.Child(i))
			}
		}
		walk(root)
		if got := jf.descendantsOfType(root, types...); !slices.Equal(got, want) {
			t.Fatalf("%s: got %d nodes, want %d", tree.TypeOf(root), len(got), len(want))
		}
		checked++
		for i := 0; i < root.ChildCount(); i++ {
			check(root.Child(i))
		}
	}
	check(tree.Root())
	if checked < 100 {
		t.Fatalf("only %d nodes checked", checked)
	}
}

func TestLargeClassFitsInTheFastGateBudget(t *testing.T) {
	cfg := config.Default()
	start := time.Now()
	_, err := NewAnalyzer().AnalyzeFile(context.Background(), lang.FileContext{
		RelPath: "src/main/java/a/Big.java", Content: []byte(bigJavaClass(210)), Config: &cfg,
	})
	if err != nil {
		t.Fatal(err)
	}
	if took, budget := time.Since(start), time.Duration(cfg.FastGate.BudgetMillis)*time.Millisecond; took > budget {
		t.Errorf("a 1900-line class took %v, more than the %v budget of a post-edit check", took, budget)
	}
}
