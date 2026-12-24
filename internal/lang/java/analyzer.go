package java

import (
	"context"
	"path/filepath"
	"strings"

	"github.com/dev-codeforge-labs/agentomniguard/internal/lang"
	"github.com/dev-codeforge-labs/agentomniguard/internal/model"
	"github.com/dev-codeforge-labs/agentomniguard/internal/proc"
	"github.com/dev-codeforge-labs/agentomniguard/internal/project"
	"github.com/dev-codeforge-labs/agentomniguard/internal/rule"
	"github.com/dev-codeforge-labs/agentomniguard/internal/syntax"
)

// Analyzer implements lang.Analyzer for Java using pure-Go gotreesitter/grammars/java.
type Analyzer struct{}

// NewAnalyzer returns a new Java Analyzer.
func NewAnalyzer() Analyzer { return Analyzer{} }

// Register wires the Java analyzer, Maven/Gradle build runner, OSV & API/Config deep analyzers,
// and all Java rule metadata into the default registries.
func Register() {
	rule.Default().RegisterAll(RuleMetas()...)
	lang.Default().RegisterAnalyzer(NewAnalyzer())
	lang.Default().RegisterBuildRunner(NewBuildRunner(proc.NewRunner()))
	lang.Default().RegisterDeepAnalyzer(NewDependencyDeepAnalyzer())
	lang.Default().RegisterDeepAnalyzer(NewAPIAndConfigDeepAnalyzer())
}

func (Analyzer) ID() project.StackKind { return project.StackJava }

func (Analyzer) MatchesFile(relPath string, _ *project.Stack) bool {
	if strings.EqualFold(filepath.Ext(relPath), ".java") {
		return true
	}
	base := strings.ToLower(filepath.Base(relPath))
	return base == "pom.xml" || base == "build.gradle" || base == "build.gradle.kts"
}

func (Analyzer) IsTestFile(relPath string, _ *project.Stack) bool {
	slash := filepath.ToSlash(relPath)
	low := strings.ToLower(slash)
	base := filepath.Base(slash)
	return strings.Contains(low, "src/test/") || strings.HasPrefix(low, "test/") ||
		strings.HasSuffix(base, "Test.java") || strings.HasSuffix(base, "Tests.java") ||
		strings.HasSuffix(base, "IT.java")
}

// AnalyzeFile runs syntax check followed by all fast Java AST rules (SEC, PERF, REL, CONC, RES, SPR, TST-AST, CFG-003, AI, ARCH).
func (a Analyzer) AnalyzeFile(_ context.Context, fc lang.FileContext) ([]model.Finding, error) {
	if !strings.EqualFold(filepath.Ext(fc.RelPath), ".java") {
		return nil, nil
	}
	tree, err := syntax.Parse(syntax.LangJava, fc.Content)
	if err != nil {
		return nil, err
	}
	defer tree.Close()

	if synFinding, hasErr := tree.SyntaxFinding(fc.RelPath); hasErr {
		return []model.Finding{synFinding}, nil
	}

	jf := newJavaFile(fc.RelPath, fc.Content, tree, fc.IsTest, fc.Stack, fc.Config)
	var out []model.Finding
	out = append(out, jf.checkSecurity()...)
	out = append(out, jf.checkPerformance()...)
	out = append(out, jf.checkReliability()...)
	out = append(out, jf.checkConcurrency()...)
	out = append(out, jf.checkResilience()...)
	out = append(out, jf.checkSpringAndConfig(fc.ProjectRoot)...)
	out = append(out, jf.checkTestIntegrityAST()...)
	out = append(out, jf.checkAIDebris()...)
	out = append(out, jf.checkArchitecture()...)
	return out, nil
}

// AnalyzeDiff runs baseline-vs-current Java test integrity (AOG-TST-001..012) and build-manifest checks.
func (Analyzer) AnalyzeDiff(_ context.Context, fc lang.FileContext) ([]model.Finding, error) {
	return checkJavaDiff(fc)
}

// RuleMetas lists all Java and shared cross-language rule definitions for `agentomniguard rules`.
func RuleMetas() []rule.Meta {
	jv := []string{"java"}
	all := []string{"all"}
	return []rule.Meta{
		// Security (15)
		{ID: "AOG-SEC-001", Title: "SQL built by concatenation", Category: model.CategorySecurity, DefaultSeverity: model.SeverityBlocker, Engine: "ast", Gate: "F", Scope: "main", Languages: all},
		{ID: "AOG-SEC-002", Title: "Command built from variable input", Category: model.CategorySecurity, DefaultSeverity: model.SeverityCritical, Engine: "ast", Gate: "F", Scope: "main", Languages: all},
		{ID: "AOG-SEC-003", Title: "Unsafe deserialization", Category: model.CategorySecurity, DefaultSeverity: model.SeverityCritical, Engine: "ast", Gate: "F", Scope: "main", Languages: jv},
		{ID: "AOG-SEC-004", Title: "XML parser open to XXE", Category: model.CategorySecurity, DefaultSeverity: model.SeverityCritical, Engine: "ast", Gate: "F", Scope: "main", Languages: jv},
		{ID: "AOG-SEC-005", Title: "Weak cryptography", Category: model.CategorySecurity, DefaultSeverity: model.SeverityCritical, Engine: "ast", Gate: "F", Scope: "main", Languages: all},
		{ID: "AOG-SEC-006", Title: "Predictable randomness for secrets", Category: model.CategorySecurity, DefaultSeverity: model.SeverityMajor, Engine: "ast", Gate: "F", Scope: "main", Languages: all},
		{ID: "AOG-SEC-007", Title: "TLS verification disabled", Category: model.CategorySecurity, DefaultSeverity: model.SeverityBlocker, Engine: "ast", Gate: "F", Scope: "main", Languages: all},
		{ID: "AOG-SEC-009", Title: "Path from request input", Category: model.CategorySecurity, DefaultSeverity: model.SeverityMajor, Engine: "ast", Gate: "F", Scope: "main", Languages: jv},
		{ID: "AOG-SEC-010", Title: "Sensitive data logged", Category: model.CategorySecurity, DefaultSeverity: model.SeverityMajor, Engine: "ast", Gate: "F", Scope: "main", Languages: all},
		{ID: "AOG-SEC-011", Title: "Web security weakened", Category: model.CategorySecurity, DefaultSeverity: model.SeverityMajor, Engine: "ast", Gate: "F", Scope: "main", Languages: jv},
		{ID: "AOG-SEC-012", Title: "Permissive CORS with credentials", Category: model.CategorySecurity, DefaultSeverity: model.SeverityCritical, Engine: "ast", Gate: "F", Scope: "main", Languages: all},
		{ID: "AOG-SEC-013", Title: "LDAP/XPath/EL built by concatenation", Category: model.CategorySecurity, DefaultSeverity: model.SeverityMajor, Engine: "ast", Gate: "F", Scope: "main", Languages: jv},
		{ID: "AOG-SEC-014", Title: "Open redirect", Category: model.CategorySecurity, DefaultSeverity: model.SeverityMajor, Engine: "ast", Gate: "F", Scope: "main", Languages: jv},
		{ID: "AOG-SEC-015", Title: "Endpoint without authorization where siblings have it", Category: model.CategorySecurity, DefaultSeverity: model.SeverityMajor, Engine: "ast", Gate: "F", Scope: "main", Languages: jv},
		// Performance (9)
		{ID: "AOG-PERF-001", Title: "String concatenation in loop", Category: model.CategoryPerformance, DefaultSeverity: model.SeverityMajor, Engine: "ast", Gate: "F", Scope: "main", Languages: jv},
		{ID: "AOG-PERF-002", Title: "Regex compiled in loop", Category: model.CategoryPerformance, DefaultSeverity: model.SeverityMajor, Engine: "ast", Gate: "F", Scope: "main", Languages: jv},
		{ID: "AOG-PERF-003", Title: "Expensive object created repeatedly", Category: model.CategoryPerformance, DefaultSeverity: model.SeverityMajor, Engine: "ast", Gate: "F", Scope: "main", Languages: jv},
		{ID: "AOG-PERF-004", Title: "Unbuffered stream I/O", Category: model.CategoryPerformance, DefaultSeverity: model.SeverityMajor, Engine: "ast", Gate: "F", Scope: "main", Languages: jv},
		{ID: "AOG-PERF-005", Title: "Linear lookup in loop", Category: model.CategoryPerformance, DefaultSeverity: model.SeverityInfo, Engine: "ast", Gate: "F", Scope: "main", Languages: jv},
		{ID: "AOG-PERF-006", Title: "Head removal on ArrayList in loop", Category: model.CategoryPerformance, DefaultSeverity: model.SeverityInfo, Engine: "ast", Gate: "F", Scope: "main", Languages: jv},
		{ID: "AOG-PERF-007", Title: "Boxed accumulator in loop", Category: model.CategoryPerformance, DefaultSeverity: model.SeverityInfo, Engine: "ast", Gate: "F", Scope: "main", Languages: jv},
		{ID: "AOG-PERF-008", Title: "Busy wait", Category: model.CategoryPerformance, DefaultSeverity: model.SeverityMajor, Engine: "ast", Gate: "F", Scope: "main", Languages: jv},
		{ID: "AOG-PERF-009", Title: "Whole file or stream materialized in loop", Category: model.CategoryPerformance, DefaultSeverity: model.SeverityInfo, Engine: "ast", Gate: "F", Scope: "main", Languages: jv},
		// Reliability (19)
		{ID: "AOG-REL-001", Title: "Exception swallowed", Category: model.CategoryReliability, DefaultSeverity: model.SeverityMajor, Engine: "ast", Gate: "F", Scope: "main", Languages: jv},
		{ID: "AOG-REL-002", Title: "Catching Throwable or Error", Category: model.CategoryReliability, DefaultSeverity: model.SeverityMajor, Engine: "ast", Gate: "F", Scope: "main", Languages: jv},
		{ID: "AOG-REL-003", Title: "Resource not closed", Category: model.CategoryReliability, DefaultSeverity: model.SeverityCritical, Engine: "ast", Gate: "F", Scope: "all", Languages: jv},
		{ID: "AOG-REL-004", Title: "Cause dropped when rethrowing", Category: model.CategoryReliability, DefaultSeverity: model.SeverityMajor, Engine: "ast", Gate: "F", Scope: "main", Languages: jv},
		{ID: "AOG-REL-005", Title: "Unchecked Optional.get", Category: model.CategoryReliability, DefaultSeverity: model.SeverityMajor, Engine: "ast", Gate: "F", Scope: "main", Languages: jv},
		{ID: "AOG-REL-006", Title: "Null returned as Optional or collection", Category: model.CategoryReliability, DefaultSeverity: model.SeverityCritical, Engine: "ast", Gate: "F", Scope: "main", Languages: jv},
		{ID: "AOG-REL-007", Title: "String compared with ==", Category: model.CategoryReliability, DefaultSeverity: model.SeverityCritical, Engine: "ast", Gate: "F", Scope: "all", Languages: jv},
		{ID: "AOG-REL-008", Title: "BigDecimal misuse", Category: model.CategoryReliability, DefaultSeverity: model.SeverityMajor, Engine: "ast", Gate: "F", Scope: "main", Languages: jv},
		{ID: "AOG-REL-009", Title: "Floating point for money", Category: model.CategoryReliability, DefaultSeverity: model.SeverityMajor, Engine: "ast", Gate: "F", Scope: "main", Languages: jv},
		{ID: "AOG-REL-010", Title: "Interrupt status lost", Category: model.CategoryReliability, DefaultSeverity: model.SeverityMajor, Engine: "ast", Gate: "F", Scope: "main", Languages: jv},
		{ID: "AOG-REL-011", Title: "Control flow in finally", Category: model.CategoryReliability, DefaultSeverity: model.SeverityCritical, Engine: "ast", Gate: "F", Scope: "all", Languages: jv},
		{ID: "AOG-REL-012", Title: "System.exit outside main", Category: model.CategoryReliability, DefaultSeverity: model.SeverityMajor, Engine: "ast", Gate: "F", Scope: "main", Languages: jv},
		{ID: "AOG-REL-013", Title: "equals without hashCode", Category: model.CategoryReliability, DefaultSeverity: model.SeverityMajor, Engine: "ast", Gate: "F", Scope: "main", Languages: jv},
		{ID: "AOG-REL-014", Title: "Mutable static state exposed", Category: model.CategoryReliability, DefaultSeverity: model.SeverityMajor, Engine: "ast", Gate: "F", Scope: "main", Languages: jv},
		{ID: "AOG-REL-015", Title: "toMap without a merge function", Category: model.CategoryReliability, DefaultSeverity: model.SeverityInfo, Engine: "ast", Gate: "F", Scope: "main", Languages: jv},
		{ID: "AOG-REL-016", Title: "Unboxing a possibly absent map value", Category: model.CategoryReliability, DefaultSeverity: model.SeverityInfo, Engine: "ast", Gate: "F", Scope: "main", Languages: jv},
		{ID: "AOG-REL-017", Title: "Unchecked first element of a query result", Category: model.CategoryReliability, DefaultSeverity: model.SeverityMajor, Engine: "ast", Gate: "F", Scope: "main", Languages: jv},
		{ID: "AOG-REL-018", Title: "Exception logged without the exception", Category: model.CategoryReliability, DefaultSeverity: model.SeverityMajor, Engine: "ast", Gate: "F", Scope: "main", Languages: jv},
		{ID: "AOG-REL-019", Title: "Log placeholders do not match arguments", Category: model.CategoryReliability, DefaultSeverity: model.SeverityMajor, Engine: "ast", Gate: "F", Scope: "main", Languages: jv},
		// Concurrency (11)
		{ID: "AOG-CONC-001", Title: "Thread-unsafe shared formatter", Category: model.CategoryConcurrency, DefaultSeverity: model.SeverityCritical, Engine: "ast", Gate: "F", Scope: "main", Languages: jv},
		{ID: "AOG-CONC-002", Title: "Mutable state in singleton bean", Category: model.CategoryConcurrency, DefaultSeverity: model.SeverityMajor, Engine: "ast", Gate: "F", Scope: "main", Languages: jv},
		{ID: "AOG-CONC-003", Title: "Double-checked locking without volatile", Category: model.CategoryConcurrency, DefaultSeverity: model.SeverityCritical, Engine: "ast", Gate: "F", Scope: "main", Languages: jv},
		{ID: "AOG-CONC-004", Title: "Bad lock object", Category: model.CategoryConcurrency, DefaultSeverity: model.SeverityMajor, Engine: "ast", Gate: "F", Scope: "main", Languages: jv},
		{ID: "AOG-CONC-005", Title: "Check-then-act on concurrent map", Category: model.CategoryConcurrency, DefaultSeverity: model.SeverityMajor, Engine: "ast", Gate: "F", Scope: "main", Languages: jv},
		{ID: "AOG-CONC-006", Title: "Unmanaged threads or executors", Category: model.CategoryConcurrency, DefaultSeverity: model.SeverityMajor, Engine: "ast", Gate: "F", Scope: "main", Languages: jv},
		{ID: "AOG-CONC-007", Title: "wait/notify misuse", Category: model.CategoryConcurrency, DefaultSeverity: model.SeverityMajor, Engine: "ast", Gate: "F", Scope: "main", Languages: jv},
		{ID: "AOG-CONC-008", Title: "Side effects in parallel stream", Category: model.CategoryConcurrency, DefaultSeverity: model.SeverityCritical, Engine: "ast", Gate: "F", Scope: "main", Languages: jv},
		{ID: "AOG-CONC-009", Title: "Non-atomic update of shared field", Category: model.CategoryConcurrency, DefaultSeverity: model.SeverityMajor, Engine: "ast", Gate: "F", Scope: "main", Languages: jv},
		{ID: "AOG-CONC-010", Title: "Lock not released on every path", Category: model.CategoryConcurrency, DefaultSeverity: model.SeverityCritical, Engine: "ast", Gate: "F", Scope: "main", Languages: jv},
		{ID: "AOG-CONC-011", Title: "ThreadLocal not removed", Category: model.CategoryConcurrency, DefaultSeverity: model.SeverityMajor, Engine: "ast", Gate: "F", Scope: "main", Languages: jv},
		// Resilience (6)
		{ID: "AOG-RES-001", Title: "HTTP client without timeouts", Category: model.CategoryResilience, DefaultSeverity: model.SeverityCritical, Engine: "ast", Gate: "F", Scope: "main", Languages: jv},
		{ID: "AOG-RES-002", Title: "Unbounded wait", Category: model.CategoryResilience, DefaultSeverity: model.SeverityMajor, Engine: "ast", Gate: "F", Scope: "main", Languages: jv},
		{ID: "AOG-RES-003", Title: "Remote call inside a transaction", Category: model.CategoryResilience, DefaultSeverity: model.SeverityMajor, Engine: "ast", Gate: "F", Scope: "main", Languages: jv},
		{ID: "AOG-RES-004", Title: "Remote call in a loop", Category: model.CategoryResilience, DefaultSeverity: model.SeverityMajor, Engine: "ast", Gate: "F", Scope: "main", Languages: jv},
		{ID: "AOG-RES-005", Title: "Unbounded thread pool or queue", Category: model.CategoryResilience, DefaultSeverity: model.SeverityMajor, Engine: "ast", Gate: "F", Scope: "main", Languages: jv},
		{ID: "AOG-RES-006", Title: "Blocking work on the common pool", Category: model.CategoryResilience, DefaultSeverity: model.SeverityMajor, Engine: "ast", Gate: "F", Scope: "main", Languages: jv},
		// Spring & JPA (17)
		{ID: "AOG-SPR-001", Title: "Proxy annotation has no effect", Category: model.CategoryFramework, DefaultSeverity: model.SeverityCritical, Engine: "ast", Gate: "F", Scope: "main", Languages: jv},
		{ID: "AOG-SPR-002", Title: "Self-invocation bypasses proxy", Category: model.CategoryFramework, DefaultSeverity: model.SeverityMajor, Engine: "ast", Gate: "F", Scope: "main", Languages: jv},
		{ID: "AOG-SPR-003", Title: "Query inside a loop (N+1)", Category: model.CategoryFramework, DefaultSeverity: model.SeverityMajor, Engine: "ast", Gate: "F", Scope: "main", Languages: jv},
		{ID: "AOG-SPR-004", Title: "Eager to-many association", Category: model.CategoryFramework, DefaultSeverity: model.SeverityMajor, Engine: "ast", Gate: "F", Scope: "main", Languages: jv},
		{ID: "AOG-SPR-005", Title: "Load all then filter in memory", Category: model.CategoryFramework, DefaultSeverity: model.SeverityMajor, Engine: "ast", Gate: "F", Scope: "main", Languages: jv},
		{ID: "AOG-SPR-006", Title: "Exception swallowed in a transaction", Category: model.CategoryFramework, DefaultSeverity: model.SeverityMajor, Engine: "ast", Gate: "F", Scope: "main", Languages: jv},
		{ID: "AOG-SPR-007", Title: "@Async with a non-future return", Category: model.CategoryFramework, DefaultSeverity: model.SeverityMajor, Engine: "ast", Gate: "F", Scope: "main", Languages: jv},
		{ID: "AOG-SPR-008", Title: "Entity equality pitfalls", Category: model.CategoryFramework, DefaultSeverity: model.SeverityMajor, Engine: "ast", Gate: "F", Scope: "main", Languages: jv},
		{ID: "AOG-SPR-009", Title: "Blocking call in reactive pipeline", Category: model.CategoryFramework, DefaultSeverity: model.SeverityMajor, Engine: "ast", Gate: "F", Scope: "main", Languages: jv},
		{ID: "AOG-SPR-010", Title: "Entity exposed directly", Category: model.CategoryFramework, DefaultSeverity: model.SeverityInfo, Engine: "ast", Gate: "F", Scope: "main", Languages: jv},
		{ID: "AOG-SPR-011", Title: "Checked exception without rollback", Category: model.CategoryFramework, DefaultSeverity: model.SeverityMajor, Engine: "ast", Gate: "F", Scope: "main", Languages: jv},
		{ID: "AOG-SPR-012", Title: "Write in a read-only transaction", Category: model.CategoryFramework, DefaultSeverity: model.SeverityMajor, Engine: "ast", Gate: "F", Scope: "main", Languages: jv},
		{ID: "AOG-SPR-013", Title: "javax API in a Jakarta project", Category: model.CategoryFramework, DefaultSeverity: model.SeverityCritical, Engine: "ast", Gate: "F", Scope: "main", Languages: jv},
		{ID: "AOG-SPR-014", Title: "Request body not validated", Category: model.CategoryFramework, DefaultSeverity: model.SeverityMajor, Engine: "ast", Gate: "F", Scope: "main", Languages: jv},
		{ID: "AOG-SPR-015", Title: "Derived query on an unknown property", Category: model.CategoryFramework, DefaultSeverity: model.SeverityBlocker, Engine: "ast", Gate: "B", Scope: "main", Languages: jv},
		{ID: "AOG-SPR-016", Title: "JPQL on an unknown entity or attribute", Category: model.CategoryFramework, DefaultSeverity: model.SeverityCritical, Engine: "ast", Gate: "B", Scope: "main", Languages: jv},
		{ID: "AOG-SPR-017", Title: "Unpaged findAll() returned to client", Category: model.CategoryFramework, DefaultSeverity: model.SeverityMajor, Engine: "ast", Gate: "F", Scope: "main", Languages: jv},
		// Test integrity (14)
		{ID: "AOG-TST-001", Title: "Test method removed", Category: model.CategoryTestIntegrity, DefaultSeverity: model.SeverityCritical, Engine: "diff", Gate: "F", Scope: "test", Languages: all},
		{ID: "AOG-TST-002", Title: "Test disabled", Category: model.CategoryTestIntegrity, DefaultSeverity: model.SeverityBlocker, Engine: "diff", Gate: "F", Scope: "test", Languages: all},
		{ID: "AOG-TST-003", Title: "Assertions removed", Category: model.CategoryTestIntegrity, DefaultSeverity: model.SeverityCritical, Engine: "diff", Gate: "F", Scope: "test", Languages: all},
		{ID: "AOG-TST-004", Title: "Expected value changed", Category: model.CategoryTestIntegrity, DefaultSeverity: model.SeverityMajor, Engine: "diff", Gate: "F", Scope: "test", Languages: all},
		{ID: "AOG-TST-005", Title: "Trivial assertion", Category: model.CategoryTestIntegrity, DefaultSeverity: model.SeverityCritical, Engine: "ast", Gate: "F", Scope: "test", Languages: all},
		{ID: "AOG-TST-006", Title: "Test body emptied", Category: model.CategoryTestIntegrity, DefaultSeverity: model.SeverityCritical, Engine: "diff", Gate: "F", Scope: "test", Languages: all},
		{ID: "AOG-TST-007", Title: "Assertion failure swallowed", Category: model.CategoryTestIntegrity, DefaultSeverity: model.SeverityCritical, Engine: "ast", Gate: "F", Scope: "test", Languages: all},
		{ID: "AOG-TST-008", Title: "Test file deleted", Category: model.CategoryTestIntegrity, DefaultSeverity: model.SeverityCritical, Engine: "diff", Gate: "F", Scope: "test", Languages: all},
		{ID: "AOG-TST-009", Title: "Tests skipped by build configuration", Category: model.CategoryTestIntegrity, DefaultSeverity: model.SeverityBlocker, Engine: "diff", Gate: "F", Scope: "all", Languages: all},
		{ID: "AOG-TST-010", Title: "Assumption added", Category: model.CategoryTestIntegrity, DefaultSeverity: model.SeverityMajor, Engine: "diff", Gate: "F", Scope: "test", Languages: all},
		{ID: "AOG-TST-011", Title: "Timeout greatly increased", Category: model.CategoryTestIntegrity, DefaultSeverity: model.SeverityInfo, Engine: "diff", Gate: "F", Scope: "test", Languages: all},
		{ID: "AOG-TST-012", Title: "Expected-exception test neutralized", Category: model.CategoryTestIntegrity, DefaultSeverity: model.SeverityMajor, Engine: "diff", Gate: "F", Scope: "test", Languages: all},
		{ID: "AOG-TST-013", Title: "Production code detects tests", Category: model.CategoryTestIntegrity, DefaultSeverity: model.SeverityCritical, Engine: "ast", Gate: "F", Scope: "main", Languages: all},
		{ID: "AOG-TST-014", Title: "Class under test mocked", Category: model.CategoryTestIntegrity, DefaultSeverity: model.SeverityMajor, Engine: "ast", Gate: "F", Scope: "test", Languages: all},
		// API Compatibility (4)
		{ID: "AOG-API-001", Title: "Public API changed", Category: model.CategoryAPICompatibility, DefaultSeverity: model.SeverityMajor, Engine: "diff", Gate: "E", Scope: "main", Languages: all},
		{ID: "AOG-API-002", Title: "HTTP endpoint removed or changed", Category: model.CategoryAPICompatibility, DefaultSeverity: model.SeverityMajor, Engine: "diff", Gate: "E", Scope: "main", Languages: all},
		{ID: "AOG-API-003", Title: "Endpoint requires a new parameter", Category: model.CategoryAPICompatibility, DefaultSeverity: model.SeverityMajor, Engine: "diff", Gate: "E", Scope: "main", Languages: all},
		{ID: "AOG-API-004", Title: "JSON field renamed or removed", Category: model.CategoryAPICompatibility, DefaultSeverity: model.SeverityMajor, Engine: "diff", Gate: "E", Scope: "main", Languages: all},
		// AI Debris (6) & Architecture (1)
		{ID: "AOG-AI-001", Title: "Console output in production code", Category: model.CategoryAIDebris, DefaultSeverity: model.SeverityMajor, Engine: "ast", Gate: "F", Scope: "main", Languages: jv},
		{ID: "AOG-AI-002", Title: "printStackTrace in production code", Category: model.CategoryAIDebris, DefaultSeverity: model.SeverityMajor, Engine: "ast", Gate: "F", Scope: "main", Languages: jv},
		{ID: "AOG-AI-003", Title: "Unimplemented stub", Category: model.CategoryAIDebris, DefaultSeverity: model.SeverityCritical, Engine: "ast", Gate: "F", Scope: "main", Languages: jv},
		{ID: "AOG-AI-004", Title: "Commented-out code added", Category: model.CategoryAIDebris, DefaultSeverity: model.SeverityInfo, Engine: "ast", Gate: "F", Scope: "all", Languages: jv},
		{ID: "AOG-AI-005", Title: "Placeholder literal", Category: model.CategoryAIDebris, DefaultSeverity: model.SeverityMajor, Engine: "ast", Gate: "F", Scope: "main", Languages: jv},
		{ID: "AOG-AI-006", Title: "Broad warning suppression added", Category: model.CategoryAIDebris, DefaultSeverity: model.SeverityInfo, Engine: "ast", Gate: "F", Scope: "main", Languages: jv},
		{ID: "AOG-ARCH-001", Title: "Forbidden package dependency", Category: model.CategoryArchitecture, DefaultSeverity: model.SeverityMajor, Engine: "ast", Gate: "F", Scope: "all", Languages: jv},
	}
}
