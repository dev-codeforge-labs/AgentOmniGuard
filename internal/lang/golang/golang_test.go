package golang

import (
	"context"
	"maps"
	"os"
	"path/filepath"
	"testing"

	"github.com/dev-codeforge-labs/agentomniguard/internal/config"
	"github.com/dev-codeforge-labs/agentomniguard/internal/deps"
	"github.com/dev-codeforge-labs/agentomniguard/internal/lang"
	"github.com/dev-codeforge-labs/agentomniguard/internal/model"
	"github.com/dev-codeforge-labs/agentomniguard/internal/proc"
	"github.com/dev-codeforge-labs/agentomniguard/internal/project"
)

func TestGoASTRulesBadAndGood(t *testing.T) {
	badSrc := `package service

import (
	"context"
	"crypto/md5"
	"crypto/tls"
	"database/sql"
	"fmt"
	"log"
	"math/rand"
	"net/http"
	"os/exec"
	"regexp"
	"sync"
)

var _ = md5.New

func BadHandler(w http.ResponseWriter, r *http.Request, db *sql.DB, mu *sync.Mutex, user string, items []string) {
	q := "SELECT * FROM users WHERE name = '" + user + "'"
	_, _ = db.Query(q)
	_ = exec.Command("sh", "-c", "ls "+user).Run()
	_ = &tls.Config{InsecureSkipVerify: true}
	apiKey := "ghp_1234567890abcdef1234567890abcdef1234"
	sessionToken := fmt.Sprint(rand.Int())
	log.Println("auth failed", apiKey, sessionToken)

	mu.Lock()
	ctx := context.Background()
	_ = ctx
	client := &http.Client{}
	resp, err := client.Get("http://localhost:9090/api")
	if err == nil {
		_ = resp
	}
	_, _ = http.Get("https://api.service.internal/v1")

	acc := ""
	for _, it := range items {
		defer w.Write([]byte(it))
		acc += it
		_ = regexp.MustCompile("\\d+")
	}
	fmt.Println("debug", acc)
	_ = "changeme"
	panic("not implemented")
}
`
	a := NewAnalyzer()
	cfg := config.Default()
	findings, err := a.AnalyzeFile(context.Background(), lang.FileContext{
		RelPath: "pkg/service/handler.go",
		Content: []byte(badSrc),
		Config:  &cfg,
	})
	if err != nil {
		t.Fatalf("AnalyzeFile(bad): %v", err)
	}
	seen := make(map[string]bool)
	for _, f := range findings {
		seen[f.RuleID] = true
	}
	want := []string{
		"AOG-SEC-001", "AOG-SEC-002", "AOG-SEC-005", "AOG-SEC-006", "AOG-SEC-007", "AOG-SEC-008", "AOG-SEC-010",
		"AOG-GO-001", "AOG-GO-002", "AOG-GO-003", "AOG-GO-004", "AOG-GO-005", "AOG-GO-006",
		"AOG-PERF-001", "AOG-PERF-002", "AOG-AI-001", "AOG-AI-003", "AOG-AI-005", "AOG-CFG-003",
	}
	for _, id := range want {
		if !seen[id] {
			t.Errorf("expected %s on bad Go sample; got %+v", id, findings)
		}
	}

	goodSrc := `package service

import (
	"crypto/rand"
	"database/sql"
	"net/http"
	"os/exec"
	"regexp"
	"strings"
	"sync"
	"time"
)

var digitRe = regexp.MustCompile("\\d+")

func GoodHandler(w http.ResponseWriter, r *http.Request, db *sql.DB, mu *sync.Mutex, user string, items []string, endpoint string) error {
	mu.Lock()
	defer mu.Unlock()

	if _, err := db.QueryContext(r.Context(), "SELECT id FROM users WHERE name = $1", user); err != nil {
		return err
	}
	if err := exec.CommandContext(r.Context(), "git", "status").Run(); err != nil {
		return err
	}
	buf := make([]byte, 16)
	if _, err := rand.Read(buf); err != nil {
		return err
	}
	client := &http.Client{Timeout: 5 * time.Second}
	req, err := http.NewRequestWithContext(r.Context(), http.MethodGet, endpoint, nil)
	if err != nil {
		return err
	}
	resp, err := client.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()

	var sb strings.Builder
	for _, it := range items {
		if digitRe.MatchString(it) {
			sb.WriteString(it)
		}
	}
	_, err = w.Write([]byte(sb.String()))
	return err
}
`
	goodFindings, err := a.AnalyzeFile(context.Background(), lang.FileContext{
		RelPath: "pkg/service/good.go",
		Content: []byte(goodSrc),
		Config:  &cfg,
	})
	if err != nil {
		t.Fatalf("AnalyzeFile(good): %v", err)
	}
	if len(goodFindings) != 0 {
		t.Errorf("expected 0 findings on clean Go code, got %+v", goodFindings)
	}

	// Syntax error -> AOG-SYN-001
	synF, err := a.AnalyzeFile(context.Background(), lang.FileContext{
		RelPath: "pkg/service/broken.go",
		Content: []byte("package service\nfunc Broken( {\n"),
		Config:  &cfg,
	})
	if err != nil || len(synF) != 1 || synF[0].RuleID != "AOG-SYN-001" {
		t.Fatalf("expected AOG-SYN-001 on broken Go, got %+v (err=%v)", synF, err)
	}
}

func TestGoTestIntegrityAndDiffRules(t *testing.T) {
	baseTest := `package calc

import "testing"

func TestAdd(t *testing.T) {
	if 2+2 != 4 {
		t.Fatal("bad math")
	}
	if 1+1 != 2 {
		t.Error("also bad")
	}
}

func TestRemoved(t *testing.T) {
	if 1 != 1 {
		t.Fatal("boom")
	}
}

func TestEmptied(t *testing.T) {
	t.Log("hello")
}

func TestRenamedSameBody(t *testing.T) {
	if 3 != 3 {
		t.Fatal("three")
	}
}
`
	curTest := `package calc

import (
	"testing"
	"github.com/stretchr/testify/assert"
)

func TestAdd(t *testing.T) {
	t.Skip("flaky")
	assert.True(t, true)
}

func TestEmptied(t *testing.T) {
}

func TestRenamedIdentical(t *testing.T) {
	if 3 != 3 {
		t.Fatal("three")
	}
}
`
	a := NewAnalyzer()
	cfg := config.Default()

	astF, err := a.AnalyzeFile(context.Background(), lang.FileContext{
		RelPath: "pkg/calc/calc_test.go",
		IsTest:  true,
		Content: []byte(curTest),
		Config:  &cfg,
	})
	if err != nil {
		t.Fatalf("AnalyzeFile(test): %v", err)
	}
	hasAST := false
	for _, f := range astF {
		if f.RuleID == "AOG-TST-005" {
			hasAST = true
		}
	}
	if !hasAST {
		t.Errorf("expected AOG-TST-005 for assert.True(t, true), got %+v", astF)
	}

	diffF, err := a.AnalyzeDiff(context.Background(), lang.FileContext{
		RelPath:  "pkg/calc/calc_test.go",
		IsTest:   true,
		Baseline: []byte(baseTest),
		Content:  []byte(curTest),
		Config:   &cfg,
	})
	if err != nil {
		t.Fatalf("AnalyzeDiff: %v", err)
	}
	seen := make(map[string]int)
	for _, f := range diffF {
		seen[f.RuleID]++
	}
	for _, want := range []string{"AOG-TST-001", "AOG-TST-002", "AOG-TST-003", "AOG-TST-006"} {
		if seen[want] == 0 {
			t.Errorf("expected %s in Go test diff findings, got %+v", want, diffF)
		}
	}
	if seen["AOG-TST-001"] != 1 {
		t.Errorf("expected exactly 1 AOG-TST-001 (pure rename exempt), got %d", seen["AOG-TST-001"])
	}
}

type stubGoOSV struct {
	vulns map[string][]deps.Vulnerability
}

func (s stubGoOSV) QueryBatch(_ context.Context, _ []deps.Dependency) (map[string][]deps.Vulnerability, error) {
	return s.vulns, nil
}

func TestGoModParserAndDeepAnalyzer(t *testing.T) {
	baseMod := `module example.com/app

go 1.24

require (
	gopkg.in/yaml.v3 v3.0.1
)
`
	curMod := `module example.com/app

go 1.24

require (
	gopkg.in/yaml.v3 v3.0.0
	github.com/gin-gonic/gin v1.7.0
)
`
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "go.mod"), []byte(curMod), 0o644); err != nil {
		t.Fatal(err)
	}
	pkgDir := filepath.Join(dir, "pkg", "api")
	if err := os.MkdirAll(pkgDir, 0o755); err != nil {
		t.Fatal(err)
	}
	baseAPI := "package api\nfunc Compute(x int) int { return x }\n"
	curAPI := "package api\nfunc Compute(x string) string { return x }\n"
	if err := os.WriteFile(filepath.Join(pkgDir, "api.go"), []byte(curAPI), 0o644); err != nil {
		t.Fatal(err)
	}

	da := &DeepAnalyzer{
		Client: stubGoOSV{vulns: map[string][]deps.Vulnerability{
			"github.com/gin-gonic/gin@1.7.0": {
				{ID: "GO-2023-1737", Summary: "Gin header injection", CVSS: 7.5, HasCVSS: true, Severity: model.SeverityCritical},
			},
		}},
	}
	cfg := config.Default()
	findings, _, err := da.Analyze(context.Background(), lang.DeepRequest{
		ProjectRoot:  dir,
		ChangedFiles: []string{"go.mod", "pkg/api/api.go"},
		Baselines: map[string]string{
			"go.mod":         baseMod,
			"pkg/api/api.go": baseAPI,
		},
		Config: &cfg,
	})
	if err != nil {
		t.Fatalf("Analyze: %v", err)
	}
	seen := make(map[string]bool)
	for _, f := range findings {
		seen[f.RuleID] = true
	}
	for _, want := range []string{deps.RuleDepAdded, deps.RuleDepDowngraded, deps.RuleDepVuln, "AOG-API-001"} {
		if !seen[want] {
			t.Errorf("expected %s, got %+v", want, findings)
		}
	}
}

func TestParseGoCompilerTestJSONAndLinter(t *testing.T) {
	vetOut := "# example.com/app/pkg\npkg/foo.go:14:9: undefined: bar\n"
	comp := ParseGoCompilerOutput(vetOut, "")
	if len(comp) != 1 || comp[0].File != "pkg/foo.go" || comp[0].Line != 14 || comp[0].Column != 9 {
		t.Fatalf("unexpected compiler output parse: %+v", comp)
	}

	testJSON := `{"Action":"run","Package":"example.com/app/calc","Test":"TestAdd"}
{"Action":"output","Package":"example.com/app/calc","Test":"TestAdd","Output":"=== RUN   TestAdd\n"}
{"Action":"output","Package":"example.com/app/calc","Test":"TestAdd","Output":"    calc_test.go:11: got 5, want 4\n"}
{"Action":"fail","Package":"example.com/app/calc","Test":"TestAdd","Elapsed":0.01}
{"Action":"fail","Package":"example.com/app/calc","Elapsed":0.02}
`
	tf := ParseGoTestJSON(testJSON, "", "")
	if len(tf) != 1 || tf[0].RuleID != "AOG-TEST-001" || tf[0].Line != 11 {
		t.Fatalf("unexpected go test -json parse: %+v", tf)
	}

	gcl := `{"Issues":[{"FromLinter":"errcheck","Text":"Error return value not checked","Pos":{"Filename":"pkg/a.go","Line":7,"Column":2}}]}`
	gf := ParseGolangciLintJSON([]byte(gcl), "")
	if len(gf) != 1 || gf[0].RuleID != "GCL:errcheck" || gf[0].Line != 7 {
		t.Fatalf("unexpected golangci-lint parse: %+v", gf)
	}
}

func TestGoBuildRunnerRealTempModule(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "go.mod"), []byte("module example.com/tiny\n\ngo 1.24\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "math.go"), []byte("package tiny\nfunc Add(a, b int) int { return a + b }\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "math_test.go"), []byte("package tiny\nimport \"testing\"\nfunc TestAdd(t *testing.T) { if Add(1,2) != 4 { t.Fatalf(\"got %d, want 4\", Add(1,2)) } }\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	br := NewBuildRunner(proc.NewRunner())
	stack := project.Stack{Kind: project.StackGo, AbsRoot: dir, BuildTool: project.ToolGo}

	comp, err := br.Compile(context.Background(), stack, []string{"math.go"})
	if err != nil || !comp.CompileOK {
		t.Fatalf("expected clean go vet compile, got %+v (err=%v)", comp, err)
	}

	tests, err := br.RunAffectedTests(context.Background(), stack, []string{"math.go"}, lang.TestOptions{Scope: "affected", MaxClasses: 5})
	if err != nil {
		t.Fatalf("RunAffectedTests: %v", err)
	}
	if len(tests.Findings) != 1 || tests.Findings[0].RuleID != "AOG-TEST-001" {
		t.Fatalf("expected 1 failing Go test finding, got %+v", tests.Findings)
	}
}

func TestGoTestFailuresAreLocatedInTheirPackage(t *testing.T) {
	const out = `{"Action":"output","Package":"example.com/x/calc","Test":"TestAdd","Output":"    calc_test.go:7: got -1\\n"}
{"Action":"fail","Package":"example.com/x/calc","Test":"TestAdd"}
{"Action":"fail","Package":"example.com/x/calc"}
{"Action":"fail","Package":"example.com/x/broken"}
{"Action":"output","Package":"example.com/x","Test":"TestRoot","Output":"    x_test.go:3: no\\n"}
{"Action":"fail","Package":"example.com/x","Test":"TestRoot"}
`
	got := map[string]int{}
	for _, f := range ParseGoTestJSON(out, "example.com/x", "svc") {
		got[f.File] = f.Line
	}
	want := map[string]int{"svc/calc/calc_test.go": 7, "svc/x_test.go": 3, "svc/broken": 0}
	if !maps.Equal(got, want) {
		t.Errorf("got %v, want %v", got, want)
	}
}
