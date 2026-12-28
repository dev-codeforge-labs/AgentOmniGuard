package java

import (
	"context"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"testing"

	"github.com/dev-codeforge-labs/agentomniguard/internal/config"
	"github.com/dev-codeforge-labs/agentomniguard/internal/deps"
	"github.com/dev-codeforge-labs/agentomniguard/internal/lang"
	"github.com/dev-codeforge-labs/agentomniguard/internal/model"
	"github.com/dev-codeforge-labs/agentomniguard/internal/project"
)

// TestParityAgainstJavaGuardCLISamples runs every Phase-8 rule family (SEC, PERF, REL, CONC, RES, AI)
// against the real v1.0.0 bad/ and good/ corpus in JavaGuardCLI when present on disk.
func TestParityAgainstJavaGuardCLISamples(t *testing.T) {
	corpusRoot := `C:\work\ws\wsClaude\JavaGuardCLI\javaguard-core\src\test\resources\rules`
	entries, err := os.ReadDir(corpusRoot)
	if err != nil {
		t.Skipf("JavaGuardCLI reference corpus not present at %s: %v", corpusRoot, err)
	}

	prefixes := []string{"JG-SEC-", "JG-PERF-", "JG-REL-", "JG-CONC-", "JG-RES-", "JG-AI-", "JG-SPR-", "JG-TST-", "JG-CFG-"}
	analyzer := NewAnalyzer()
	stack := &project.Stack{
		Kind:       project.StackJava,
		BuildTool:  project.ToolMaven,
		Frameworks: []string{"spring-boot", "spring-framework", "jakarta", "jpa"},
	}

	var dirs []string
	for _, de := range entries {
		if !de.IsDir() {
			continue
		}
		name := de.Name()
		for _, p := range prefixes {
			if strings.HasPrefix(name, p) {
				dirs = append(dirs, name)
				break
			}
		}
	}
	sort.Strings(dirs)
	if len(dirs) == 0 {
		t.Fatalf("no matching rule directories found under %s", corpusRoot)
	}

	totalSamples := 0
	for _, dir := range dirs {
		targetRule := "AOG-" + strings.TrimPrefix(dir, "JG-")
		t.Run(targetRule, func(t *testing.T) {
			for _, kind := range []string{"bad", "good"} {
				subDir := filepath.Join(corpusRoot, dir, kind)
				files, err := os.ReadDir(subDir)
				if err != nil {
					continue
				}
				for _, fe := range files {
					if fe.IsDir() || !strings.HasSuffix(fe.Name(), ".java") {
						continue
					}
					totalSamples++
					fullPath := filepath.Join(subDir, fe.Name())
					src, err := os.ReadFile(fullPath)
					if err != nil {
						if os.IsPermission(err) {
							t.Skipf("skipping external corpus outside sandbox (%v)", err)
						}
						t.Fatalf("read %s: %v", fullPath, err)
					}
					rel := "src/main/java/sample/" + fe.Name()
					isTest := analyzer.IsTestFile(rel, stack)
					cfg := config.Default()
					findings, err := analyzer.AnalyzeFile(context.Background(), lang.FileContext{
						RelPath: rel,
						Content: src,
						IsTest:  isTest,
						Stack:   stack,
						Config:  &cfg,
					})
					if err != nil {
						t.Fatalf("%s/%s: AnalyzeFile error: %v", kind, fe.Name(), err)
					}
					matched := false
					var gotIDs []string
					for _, f := range findings {
						gotIDs = append(gotIDs, f.RuleID)
						if f.RuleID == targetRule {
							matched = true
						}
					}
					if kind == "bad" && !matched {
						t.Errorf("MISSED %s on bad/%s (got: %v)", targetRule, fe.Name(), gotIDs)
					}
					if kind == "good" && matched {
						t.Errorf("FALSE POSITIVE %s on good/%s (findings: %+v)", targetRule, fe.Name(), findings)
					}
				}
			}
		})
	}
	t.Logf("Evaluated %d JavaGuardCLI v1.0.0 rule samples across %d rules", totalSamples, len(dirs))
}

func TestJavaCoreRulesSelfContained(t *testing.T) {
	src := `package com.acme;
import java.sql.Statement;
import java.text.SimpleDateFormat;
import java.util.List;
import java.util.Optional;
import java.util.regex.Pattern;
import org.springframework.stereotype.Service;
import org.springframework.web.client.RestTemplate;

@Service
public class BadSample {
    private static final SimpleDateFormat FMT = new SimpleDateFormat("yyyy");
    private final RestTemplate rest = new RestTemplate();

    public List<String> work(Statement stmt, String user, List<String> items, Optional<String> opt) throws Exception {
        stmt.executeQuery("SELECT * FROM users WHERE name = '" + user + "'");
        String acc = "";
        for (String it : items) {
            acc += it;
            Pattern.compile("\\d+").matcher(it).matches();
        }
        System.out.println(opt.get());
        return null;
    }
}
`
	a := NewAnalyzer()
	cfg := config.Default()
	findings, err := a.AnalyzeFile(context.Background(), lang.FileContext{
		RelPath: "src/main/java/com/acme/BadSample.java",
		Content: []byte(src),
		Stack:   &project.Stack{Kind: project.StackJava, Frameworks: []string{"spring-boot"}},
		Config:  &cfg,
	})
	if err != nil {
		t.Fatalf("AnalyzeFile: %v", err)
	}
	want := []string{"AOG-SEC-001", "AOG-PERF-001", "AOG-PERF-002", "AOG-REL-005", "AOG-REL-006", "AOG-CONC-001", "AOG-RES-001", "AOG-AI-001"}
	seen := make(map[string]bool)
	for _, f := range findings {
		seen[f.RuleID] = true
	}
	for _, id := range want {
		if !seen[id] {
			t.Errorf("expected %s in findings, got %+v", id, findings)
		}
	}
}

func TestJavaArchitectureRule(t *testing.T) {
	cfg := config.Default()
	cfg.Arch.Rules = []config.ArchRule{
		{From: "com.acme.domain..", MustNotDependOn: []string{"com.acme.web.."}},
	}
	src := `package com.acme.domain.order;
import com.acme.web.OrderController;
public class OrderService {
    private OrderController ctrl;
}
`
	a := NewAnalyzer()
	findings, err := a.AnalyzeFile(context.Background(), lang.FileContext{
		RelPath: "src/main/java/com/acme/domain/order/OrderService.java",
		Content: []byte(src),
		Config:  &cfg,
	})
	if err != nil {
		t.Fatalf("AnalyzeFile: %v", err)
	}
	found := false
	for _, f := range findings {
		if f.RuleID == "AOG-ARCH-001" {
			found = true
		}
	}
	if !found {
		t.Fatalf("expected AOG-ARCH-001, got %+v", findings)
	}
}

func TestParseJavacOutputMavenGradleAndBOM(t *testing.T) {
	mavenOut := `[ERROR] COMPILATION ERROR :
[ERROR] /repo/src/main/java/com/acme/Foo.java:[14,22] cannot find symbol
[ERROR]   symbol:   method bar()
[ERROR]   location: variable x of type com.acme.Baz
[ERROR] /repo/src/main/java/com/acme/Bom.java:[1,1] illegal character: '\ufeff'
`
	got := ParseJavacOutput(mavenOut, "/repo", "", "maven")
	if len(got) != 2 {
		t.Fatalf("expected 2 maven findings, got %d: %+v", len(got), got)
	}
	if got[0].File != "src/main/java/com/acme/Foo.java" || got[0].Line != 14 || got[0].Column != 22 {
		t.Errorf("unexpected first finding location: %+v", got[0])
	}
	if !strings.Contains(got[0].Message, "symbol: method bar()") || !strings.Contains(got[0].Message, "location:") {
		t.Errorf("expected multi-line detail attached, got %q", got[0].Message)
	}
	if !strings.Contains(got[1].Remediation, "BOM") {
		t.Errorf("expected BOM remediation hint, got %q", got[1].Remediation)
	}

	gradleOut := `/repo/src/main/java/com/acme/App.java:9: error: ';' expected
    int x = 1
             ^
1 error
`
	g := ParseJavacOutput(gradleOut, "/repo", "", "gradle")
	if len(g) != 1 || g[0].Line != 9 || g[0].File != "src/main/java/com/acme/App.java" {
		t.Fatalf("unexpected gradle finding: %+v", g)
	}
}

func TestParseUnresolvedDependencies(t *testing.T) {
	out := `[ERROR] Failed to execute goal: Could not find artifact com.fake:ghost-lib:jar:9.9.9 in central
[ERROR] Failure to find org.bogus:missing:jar:1.0.0 in https://repo.maven.apache.org/maven2 was cached in the local repository`
	got := ParseUnresolvedDependencies(out, "", "pom.xml")
	if len(got) != 2 {
		t.Fatalf("expected 2 unresolved deps, got %d: %+v", len(got), got)
	}
	if got[0].RuleID != deps.RuleDepUnresolved || got[0].Severity != model.SeverityBlocker {
		t.Errorf("unexpected rule/sev: %+v", got[0])
	}
}

func TestParseJUnitXMLAndTrimStackTrace(t *testing.T) {
	xmlData := `<?xml version="1.0" encoding="UTF-8"?>
<testsuite name="com.acme.OrderServiceTest" tests="2" failures="1" errors="0">
  <testcase classname="com.acme.OrderServiceTest" name="calculatesTotal"/>
  <testcase classname="com.acme.OrderServiceTest" name="rejectsNegative">
    <failure message="expected: &lt;100&gt; but was: &lt;90&gt;" type="org.opentest4j.AssertionFailedError">org.opentest4j.AssertionFailedError: expected: &lt;100&gt; but was: &lt;90&gt;
	at org.junit.jupiter.api.Assertions.assertEquals(Assertions.java:545)
	at com.acme.OrderServiceTest.rejectsNegative(OrderServiceTest.java:42)
	at java.base/jdk.internal.reflect.NativeMethodAccessorImpl.invoke0(Native Method)
	at org.apache.maven.surefire.junitplatform.JUnitPlatformProvider.invoke(JUnitPlatformProvider.java:142)
    </failure>
  </testcase>
</testsuite>`

	got := ParseJUnitXML([]byte(xmlData), "")
	if len(got) != 1 {
		t.Fatalf("expected 1 test failure, got %d", len(got))
	}
	f := got[0]
	if f.RuleID != "AOG-TEST-001" || f.Line != 42 || f.Detail["expected"] != "100" || f.Detail["actual"] != "90" {
		t.Errorf("unexpected JUnit finding: %+v", f)
	}
	if strings.Contains(f.Detail["stack"], "org.junit.") || strings.Contains(f.Detail["stack"], "surefire") {
		t.Errorf("expected framework frames stripped from stack: %s", f.Detail["stack"])
	}
	if !strings.Contains(f.Detail["stack"], "OrderServiceTest.java:42") {
		t.Errorf("expected test frame kept in stack: %s", f.Detail["stack"])
	}
}

func TestSelectAffectedTests(t *testing.T) {
	dir := t.TempDir()
	testDir := filepath.Join(dir, "src", "test", "java", "com", "acme")
	if err := os.MkdirAll(testDir, 0o755); err != nil {
		t.Fatal(err)
	}
	files := map[string]string{
		"OrderServiceTest.java": "class OrderServiceTest {}",
		"CheckoutTest.java":     "class CheckoutTest { OrderService svc; }",
		"OrderServiceIT.java":   "class OrderServiceIT {}",
		"UnrelatedTest.java":    "class UnrelatedTest {}",
	}
	for name, content := range files {
		if err := os.WriteFile(filepath.Join(testDir, name), []byte(content), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	stack := project.Stack{
		Kind:      project.StackJava,
		AbsRoot:   dir,
		BuildTool: project.ToolMaven,
	}
	got := SelectAffectedTests(stack, []string{"src/main/java/com/acme/OrderService.java"}, 10, false)
	if len(got) != 2 || got[0] != "CheckoutTest" || got[1] != "OrderServiceTest" {
		t.Fatalf("unexpected affected tests (includeIT=false): %v", got)
	}
	gotWithIT := SelectAffectedTests(stack, []string{"src/main/java/com/acme/OrderService.java"}, 10, true)
	if len(gotWithIT) != 3 {
		t.Fatalf("expected 3 affected tests with IT included, got %v", gotWithIT)
	}
}

type stubOSV struct {
	vulns map[string][]deps.Vulnerability
}

func (s stubOSV) QueryBatch(_ context.Context, _ []deps.Dependency) (map[string][]deps.Vulnerability, error) {
	return s.vulns, nil
}

func TestPomAndGradleDependencyParsingAndDeepAnalyzer(t *testing.T) {
	basePom := `<project>
  <properties><jackson.version>2.17.2</jackson.version></properties>
  <dependencies>
    <dependency>
      <groupId>com.fasterxml.jackson.core</groupId>
      <artifactId>jackson-databind</artifactId>
      <version>${jackson.version}</version>
    </dependency>
  </dependencies>
</project>`
	curPom := `<project>
  <properties><jackson.version>2.15.0</jackson.version></properties>
  <dependencies>
    <dependency>
      <groupId>com.fasterxml.jackson.core</groupId>
      <artifactId>jackson-databind</artifactId>
      <version>${jackson.version}</version>
    </dependency>
    <dependency>
      <groupId>org.apache.logging.log4j</groupId>
      <artifactId>log4j-core</artifactId>
      <version>2.14.1</version>
    </dependency>
  </dependencies>
</project>`

	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "pom.xml"), []byte(curPom), 0o644); err != nil {
		t.Fatal(err)
	}
	da := &DependencyDeepAnalyzer{
		Client: stubOSV{vulns: map[string][]deps.Vulnerability{
			"org.apache.logging.log4j:log4j-core@2.14.1": {
				{ID: "CVE-2021-44228", Summary: "Log4Shell", CVSS: 10.0, HasCVSS: true, Severity: model.SeverityBlocker},
			},
		}},
	}
	cfg := config.Default()
	findings, _, err := da.Analyze(context.Background(), lang.DeepRequest{
		ProjectRoot:  dir,
		ChangedFiles: []string{"pom.xml"},
		Baselines:    map[string]string{"pom.xml": basePom},
		Config:       &cfg,
	})
	if err != nil {
		t.Fatalf("Analyze: %v", err)
	}
	hasRule := func(id string) bool {
		for _, f := range findings {
			if f.RuleID == id {
				return true
			}
		}
		return false
	}
	if !hasRule(deps.RuleDepAdded) || !hasRule(deps.RuleDepDowngraded) || !hasRule(deps.RuleDepVuln) {
		t.Fatalf("expected DEP-001, DEP-005, DEP-002; got %+v", findings)
	}

	gradle := `dependencies {
    implementation("org.springframework.boot:spring-boot-starter-web:3.3.0")
    testImplementation 'org.junit.jupiter:junit-jupiter:5.10.2'
}`
	gd := ParseGradleDependencies([]byte(gradle))
	if len(gd) != 2 || gd[0].Name != "org.springframework.boot:spring-boot-starter-web" || gd[0].Version != "3.3.0" {
		t.Fatalf("unexpected gradle deps: %+v", gd)
	}
}

func TestJavaTestIntegrityDiffRules(t *testing.T) {
	baseTest := `package com.acme;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.Timeout;
import static org.junit.jupiter.api.Assertions.*;

class CalcTest {
    @Test
    void adds() {
        assertEquals(4, calc.add(2, 2));
        assertTrue(calc.ready());
    }

    @Test
    void removedTest() {
        assertEquals(1, calc.one());
    }

    @Test
    void emptiedTest() {
        assertEquals(2, calc.two());
    }

    @Test
    @Timeout(2)
    void slowTest() {
        assertThrows(IllegalArgumentException.class, () -> calc.bad());
    }

    @Test
    void renamedSameBody() {
        assertEquals(9, calc.nine());
    }
}
`
	curTest := `package com.acme;
import org.junit.jupiter.api.Assumptions;
import org.junit.jupiter.api.Disabled;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.Timeout;
import static org.junit.jupiter.api.Assertions.*;

class CalcTest {
    @Test
    @Disabled
    void adds() {
        Assumptions.assumeTrue(true);
        assertEquals(5, calc.add(2, 2));
    }

    @Test
    void emptiedTest() {
    }

    @Test
    @Timeout(30)
    void slowTest() {
        calc.bad();
    }

    @Test
    void renamedWithIdenticalBody() {
        assertEquals(9, calc.nine());
    }
}
`
	a := NewAnalyzer()
	cfg := config.Default()
	findings, err := a.AnalyzeDiff(context.Background(), lang.FileContext{
		RelPath:  "src/test/java/com/acme/CalcTest.java",
		IsTest:   true,
		Baseline: []byte(baseTest),
		Content:  []byte(curTest),
		Config:   &cfg,
	})
	if err != nil {
		t.Fatalf("AnalyzeDiff: %v", err)
	}
	seen := make(map[string]int)
	for _, f := range findings {
		seen[f.RuleID]++
	}
	for _, want := range []string{"AOG-TST-001", "AOG-TST-002", "AOG-TST-003", "AOG-TST-004", "AOG-TST-006", "AOG-TST-010", "AOG-TST-011", "AOG-TST-012"} {
		if seen[want] == 0 {
			t.Errorf("expected %s in diff findings, got %+v", want, findings)
		}
	}
	// renamedSameBody -> renamedWithIdenticalBody must NOT trigger an extra AOG-TST-001
	if seen["AOG-TST-001"] != 1 {
		t.Errorf("expected exactly 1 AOG-TST-001 (rename exempt), got %d: %+v", seen["AOG-TST-001"], findings)
	}

	// AOG-TST-008: deleted test file
	delFindings, err := a.AnalyzeDiff(context.Background(), lang.FileContext{
		RelPath:  "src/test/java/com/acme/CalcTest.java",
		IsTest:   true,
		Baseline: []byte(baseTest),
		Deleted:  true,
		Config:   &cfg,
	})
	if err != nil || len(delFindings) != 1 || delFindings[0].RuleID != "AOG-TST-008" {
		t.Fatalf("expected AOG-TST-008 for deleted test, got %+v (err=%v)", delFindings, err)
	}

	// AOG-TST-009: pom.xml skipping tests
	pomF, err := a.AnalyzeDiff(context.Background(), lang.FileContext{
		RelPath:  "pom.xml",
		Baseline: []byte("<project><properties></properties></project>"),
		Content:  []byte("<project><properties><skipTests>true</skipTests></properties></project>"),
		Config:   &cfg,
	})
	if err != nil || len(pomF) == 0 || pomF[0].RuleID != "AOG-TST-009" {
		t.Fatalf("expected AOG-TST-009 for pom skipTests, got %+v (err=%v)", pomF, err)
	}
}

func TestJavaAPIAndConfigDeepAnalyzer(t *testing.T) {
	dir := t.TempDir()
	resDir := filepath.Join(dir, "src", "main", "resources")
	javaDir := filepath.Join(dir, "src", "main", "java", "com", "acme")
	if err := os.MkdirAll(resDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(javaDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(resDir, "application.yml"), []byte("app:\n  known-key: hello\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	baseCtrl := `package com.acme;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.web.bind.annotation.*;

@RestController
@RequestMapping("/api/orders")
public class OrderController {
    @Value("${app.knownKey}")
    private String known;

    @GetMapping("/{id}")
    public OrderDto getOrder(@PathVariable Long id) { return null; }

    @DeleteMapping("/{id}")
    public void deleteOrder(@PathVariable Long id) {}
}

public record OrderDto(Long id, String customerName) {}
`
	curCtrl := `package com.acme;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.web.bind.annotation.*;

@RestController
@RequestMapping("/api/orders")
public class OrderController {
    @Value("${app.knownKey}")
    private String known;

    @Value("${app.missingKey}")
    private String missing;

    @Value("${app.optionalKey:fallback}")
    private String optionalVal;

    @GetMapping("/{id}")
    public OrderDto getOrder(@PathVariable Long id, @RequestParam String tenant) { return null; }
}

public record OrderDto(Long id, String buyerName) {}
`
	rel := "src/main/java/com/acme/OrderController.java"
	if err := os.WriteFile(filepath.Join(dir, filepath.FromSlash(rel)), []byte(curCtrl), 0o644); err != nil {
		t.Fatal(err)
	}

	da := NewAPIAndConfigDeepAnalyzer()
	cfg := config.Default()
	findings, _, err := da.Analyze(context.Background(), lang.DeepRequest{
		ProjectRoot:  dir,
		ChangedFiles: []string{rel},
		Baselines:    map[string]string{rel: baseCtrl},
		Config:       &cfg,
	})
	if err != nil {
		t.Fatalf("Analyze: %v", err)
	}
	seen := make(map[string]bool)
	for _, f := range findings {
		seen[f.RuleID] = true
	}
	for _, want := range []string{"AOG-API-001", "AOG-API-002", "AOG-API-003", "AOG-API-004", "AOG-CFG-002"} {
		if !seen[want] {
			t.Errorf("expected %s in deep findings, got %+v", want, findings)
		}
	}
}
