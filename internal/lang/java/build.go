package java

import (
	"bufio"
	"context"
	"encoding/xml"
	"fmt"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"runtime"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/dev-codeforge-labs/agentomniguard/internal/change"
	"github.com/dev-codeforge-labs/agentomniguard/internal/config"
	"github.com/dev-codeforge-labs/agentomniguard/internal/deps"
	"github.com/dev-codeforge-labs/agentomniguard/internal/lang"
	"github.com/dev-codeforge-labs/agentomniguard/internal/model"
	"github.com/dev-codeforge-labs/agentomniguard/internal/proc"
	"github.com/dev-codeforge-labs/agentomniguard/internal/project"
)

// BuildRunner implements lang.BuildRunner for Maven and Gradle Java stacks.
type BuildRunner struct {
	runner     proc.Runner
	env        map[string]string
	maven      config.MavenBuildConfig
	gradleArgs []string
}

// WithConfig returns a copy that follows build.maven and build.gradle.
func (b *BuildRunner) WithConfig(cfg config.BuildConfig) lang.BuildRunner {
	c := *b
	c.maven = cfg.Maven
	c.gradleArgs = cfg.Gradle.ExtraArgs
	return &c
}

// NewBuildRunner constructs a Java BuildRunner backed by r.
func NewBuildRunner(r proc.Runner) *BuildRunner {
	if r == nil {
		r = proc.NewRunner()
	}
	return &BuildRunner{runner: r, maven: config.MavenBuildConfig{UseDaemon: true, OfflineFirst: true}}
}

func (b *BuildRunner) ID() project.StackKind { return project.StackJava }

func (b *BuildRunner) effectiveEnv() map[string]string {
	if b.env != nil {
		return b.env
	}
	env := make(map[string]string)
	for _, entry := range os.Environ() {
		if k, v, ok := strings.Cut(entry, "="); ok {
			env[k] = v
		}
	}
	return env
}

// Compile runs Maven (`test-compile`) or Gradle (`compileJava compileTestJava`) on affected modules.
func (b *BuildRunner) Compile(ctx context.Context, stack project.Stack, changedFiles []string) (lang.BuildOutcome, error) {
	switch stack.BuildTool {
	case project.ToolMaven:
		return b.compileMaven(ctx, stack, changedFiles)
	case project.ToolGradle:
		return b.compileGradle(ctx, stack, changedFiles)
	default:
		return lang.BuildOutcome{
			CompileOK: true,
			Notes:     []string{"No Maven or Gradle build descriptor found for Java stack; native compile skipped."},
		}, nil
	}
}

func (b *BuildRunner) compileMaven(ctx context.Context, stack project.Stack, changedFiles []string) (lang.BuildOutcome, error) {
	isWin := runtime.GOOS == "windows"
	tool, ok := project.LocateMaven(stack.AbsRoot, b.maven.UseDaemon, b.effectiveEnv(), isWin)
	if !ok {
		return lang.BuildOutcome{
			CompileOK: true,
			Notes:     []string{"Maven executable (mvnw/mvnd/mvn) not found; Java compile skipped."},
		}, nil
	}

	res, err := b.runMaven(ctx, stack, tool, affectedModules(stack, changedFiles), "test-compile")
	if err != nil {
		return lang.BuildOutcome{CompileOK: true, Notes: []string{fmt.Sprintf("Maven invocation failed: %v", err)}}, nil
	}
	if res.TimedOut {
		return lang.BuildOutcome{
			CompileOK: false,
			Notes:     []string{"Maven test-compile timed out before finishing."},
		}, nil
	}

	if res.ExitCode == 0 {
		return lang.BuildOutcome{CompileOK: true}, nil
	}

	findings := ParseJavacOutput(res.Output, stack.AbsRoot, stack.RelRoot, "maven")
	findings = append(findings, ParseUnresolvedDependencies(res.Output, stack.RelRoot, "pom.xml")...)
	if len(findings) == 0 {
		findings = append(findings, model.Finding{
			RuleID:      "AOG-COMP-001",
			Title:       "Build compilation failed",
			Category:    model.CategoryCompilation,
			Severity:    model.SeverityBlocker,
			Engine:      "maven",
			Language:    "java",
			File:        relOrDefault(stack.RelRoot, "pom.xml"),
			Message:     summarizeBuildFailure(res.Output),
			Remediation: "Fix the Maven compilation or dependency error shown in the build output.",
			Fingerprint: change.ComputeFingerprint("AOG-COMP-001", relOrDefault(stack.RelRoot, "pom.xml"), "maven-compile-failed"),
		})
	}
	return lang.BuildOutcome{CompileOK: false, Findings: findings}, nil
}

// runMaven runs goals on the given modules and the ones that depend on them.
func (b *BuildRunner) runMaven(ctx context.Context, stack project.Stack, tool project.ToolExecutable, modules []string, goals ...string) (proc.Result, error) {
	run := func(offline, onlyModules bool) (proc.Result, error) {
		args := append([]string{}, tool.Command...)
		args = append(args, "-q", "-B")
		if offline {
			args = append(args, "-o")
		}
		args = append(append(args, goals...), b.maven.ExtraArgs...)
		if onlyModules && len(modules) > 0 {
			args = append(args, "-pl", strings.Join(modules, ","), "-amd")
		}
		return b.runner.Run(ctx, proc.Request{Command: args, Dir: stack.AbsRoot})
	}

	res, err := run(b.maven.OfflineFirst, true)
	if err == nil && res.ExitCode != 0 && b.maven.OfflineFirst && isOfflineCacheMiss(res.Output) {
		res, err = run(false, true)
	}
	// With -pl, Maven looks for the modules they need in the repositories, where they may not be.
	if err == nil && res.ExitCode != 0 && len(modules) > 0 && isUninstalledSiblingModule(res.Output) {
		res, err = run(false, false)
	}
	return res, err
}

func (b *BuildRunner) compileGradle(ctx context.Context, stack project.Stack, changedFiles []string) (lang.BuildOutcome, error) {
	isWin := runtime.GOOS == "windows"
	tool, ok := project.LocateGradle(stack.AbsRoot, b.effectiveEnv(), isWin)
	if !ok {
		return lang.BuildOutcome{
			CompileOK: true,
			Notes:     []string{"Gradle executable (gradlew/gradle) not found; Java compile skipped."},
		}, nil
	}

	args := append([]string{}, tool.Command...)
	args = append(args, "-q", "--console=plain", "compileJava", "compileTestJava")
	args = append(args, b.gradleArgs...)

	res, err := b.runner.Run(ctx, proc.Request{Command: args, Dir: stack.AbsRoot})
	if err != nil {
		return lang.BuildOutcome{CompileOK: true, Notes: []string{fmt.Sprintf("Gradle invocation failed: %v", err)}}, nil
	}
	if res.TimedOut {
		return lang.BuildOutcome{CompileOK: false, Notes: []string{"Gradle compile timed out."}}, nil
	}
	if res.ExitCode == 0 {
		return lang.BuildOutcome{CompileOK: true}, nil
	}

	findings := ParseJavacOutput(res.Output, stack.AbsRoot, stack.RelRoot, "gradle")
	findings = append(findings, ParseUnresolvedDependencies(res.Output, stack.RelRoot, "build.gradle")...)
	if len(findings) == 0 {
		findings = append(findings, model.Finding{
			RuleID:      "AOG-COMP-001",
			Title:       "Build compilation failed",
			Category:    model.CategoryCompilation,
			Severity:    model.SeverityBlocker,
			Engine:      "gradle",
			Language:    "java",
			File:        relOrDefault(stack.RelRoot, "build.gradle"),
			Message:     summarizeBuildFailure(res.Output),
			Remediation: "Fix the Gradle compilation or dependency error.",
			Fingerprint: change.ComputeFingerprint("AOG-COMP-001", relOrDefault(stack.RelRoot, "build.gradle"), "gradle-compile-failed"),
		})
	}
	return lang.BuildOutcome{CompileOK: false, Findings: findings}, nil
}

// RunAffectedTests selects affected JUnit test classes and runs them via Maven Surefire or Gradle.
func (b *BuildRunner) RunAffectedTests(ctx context.Context, stack project.Stack, changedFiles []string, opts lang.TestOptions) (lang.TestOutcome, error) {
	if strings.EqualFold(opts.Scope, "none") {
		return lang.TestOutcome{}, nil
	}
	maxClasses := opts.MaxClasses
	if maxClasses <= 0 {
		maxClasses = 20
	}

	var selected []string
	if strings.EqualFold(opts.Scope, "affected") || opts.Scope == "" {
		selected = SelectAffectedTests(stack, changedFiles, maxClasses, opts.IncludeIntegration)
		if len(selected) == 0 {
			return lang.TestOutcome{Notes: []string{"No affected Java test classes matched the edited files."}}, nil
		}
	}

	startedAt := time.Now().Add(-2 * time.Second)
	switch stack.BuildTool {
	case project.ToolMaven:
		return b.runMavenTests(ctx, stack, changedFiles, selected, startedAt)
	case project.ToolGradle:
		return b.runGradleTests(ctx, stack, selected, startedAt)
	default:
		return lang.TestOutcome{}, nil
	}
}

func (b *BuildRunner) runMavenTests(ctx context.Context, stack project.Stack, changedFiles, selected []string, startedAt time.Time) (lang.TestOutcome, error) {
	tool, ok := project.LocateMaven(stack.AbsRoot, b.maven.UseDaemon, b.effectiveEnv(), runtime.GOOS == "windows")
	if !ok {
		return lang.TestOutcome{Notes: []string{"Maven not found; Java tests skipped."}}, nil
	}
	// The selected classes are only in some of the modules; Surefire 3 has its own option for that.
	goals := []string{"surefire:test", "-DfailIfNoTests=false", "-Dsurefire.failIfNoSpecifiedTests=false"}
	if len(stack.Modules) > 1 {
		// Maven only finds the classes of the other modules when they are compiled in the same run.
		goals = append([]string{"test-compile"}, goals...)
	}
	if len(selected) > 0 {
		goals = append(goals, "-Dtest="+strings.Join(selected, ","))
	}
	res, err := b.runMaven(ctx, stack, tool, affectedModules(stack, changedFiles), goals...)
	if err != nil {
		return lang.TestOutcome{Notes: []string{fmt.Sprintf("Maven test run failed to start: %v", err)}}, nil
	}
	if res.TimedOut {
		return lang.TestOutcome{Notes: []string{"Maven tests timed out."}}, nil
	}
	findings := ParseJUnitReports(stack.AbsRoot, stack.RelRoot, startedAt)
	if res.ExitCode != 0 && len(findings) == 0 {
		findings = append(findings, model.Finding{
			RuleID:      "AOG-TEST-001",
			Title:       "Test execution failed",
			Category:    model.CategoryTestFailure,
			Severity:    model.SeverityBlocker,
			Engine:      "junit",
			Language:    "java",
			File:        relOrDefault(stack.RelRoot, "pom.xml"),
			Message:     summarizeBuildFailure(res.Output),
			Remediation: "Inspect the failing Maven Surefire run and fix the broken test or implementation.",
			Fingerprint: change.ComputeFingerprint("AOG-TEST-001", relOrDefault(stack.RelRoot, "pom.xml"), "surefire-failed"),
		})
	}
	return lang.TestOutcome{Findings: findings}, nil
}

func (b *BuildRunner) runGradleTests(ctx context.Context, stack project.Stack, selected []string, startedAt time.Time) (lang.TestOutcome, error) {
	tool, ok := project.LocateGradle(stack.AbsRoot, b.effectiveEnv(), runtime.GOOS == "windows")
	if !ok {
		return lang.TestOutcome{Notes: []string{"Gradle not found; Java tests skipped."}}, nil
	}
	args := append([]string{}, tool.Command...)
	args = append(args, "-q", "--console=plain", "test")
	for _, cls := range selected {
		args = append(args, "--tests", cls)
	}
	if len(selected) > 0 && len(stack.Modules) > 1 {
		if script, err := writeGradleFilterScript(); err == nil {
			defer func() { _ = os.Remove(script) }()
			args = append(args, "--init-script", script)
		}
	}
	args = append(args, b.gradleArgs...)
	res, err := b.runner.Run(ctx, proc.Request{Command: args, Dir: stack.AbsRoot})
	if err != nil {
		return lang.TestOutcome{Notes: []string{fmt.Sprintf("Gradle test run failed to start: %v", err)}}, nil
	}
	if res.TimedOut {
		return lang.TestOutcome{Notes: []string{"Gradle tests timed out."}}, nil
	}
	findings := ParseJUnitReports(stack.AbsRoot, stack.RelRoot, startedAt)
	if res.ExitCode != 0 && len(findings) == 0 {
		findings = append(findings, model.Finding{
			RuleID:      "AOG-TEST-001",
			Title:       "Test execution failed",
			Category:    model.CategoryTestFailure,
			Severity:    model.SeverityBlocker,
			Engine:      "junit",
			Language:    "java",
			File:        relOrDefault(stack.RelRoot, "build.gradle"),
			Message:     summarizeBuildFailure(res.Output),
			Remediation: "Inspect the failing Gradle test run and fix the broken test or implementation.",
			Fingerprint: change.ComputeFingerprint("AOG-TEST-001", relOrDefault(stack.RelRoot, "build.gradle"), "gradle-test-failed"),
		})
	}
	return lang.TestOutcome{Findings: findings}, nil
}

// writeGradleFilterScript creates an init script that accepts modules without any of the selected
// classes, which otherwise fail the whole build.
func writeGradleFilterScript() (string, error) {
	f, err := os.CreateTemp("", "aog-*.gradle")
	if err != nil {
		return "", err
	}
	_, err = f.WriteString("allprojects { tasks.withType(Test) { filter.failOnNoMatchingTests = false } }\n")
	if closeErr := f.Close(); err == nil {
		err = closeErr
	}
	if err != nil {
		_ = os.Remove(f.Name())
		return "", err
	}
	return f.Name(), nil
}

// --- Affected test selection ---

// SelectAffectedTests maps edited Java files to affected JUnit test simple class names
// (convention match + import/identifier reference scan across test roots, capped at maxClasses).
func SelectAffectedTests(stack project.Stack, changedFiles []string, maxClasses int, includeIT bool) []string {
	if maxClasses <= 0 {
		maxClasses = 20
	}
	selected := make(map[string]bool)
	var changedMainTypes []string

	for _, rel := range changedFiles {
		if !strings.EqualFold(filepath.Ext(rel), ".java") {
			continue
		}
		base := strings.TrimSuffix(filepath.Base(rel), ".java")
		if (Analyzer{}).IsTestFile(rel, &stack) {
			if !includeIT && strings.HasSuffix(base, "IT") {
				continue
			}
			selected[base] = true
		} else if base != "" {
			changedMainTypes = append(changedMainTypes, base)
		}
	}

	if len(changedMainTypes) > 0 {
		testFiles := collectTestFiles(stack)
		// 1. Direct naming convention matches: FooTest, FooTests, TestFoo, FooIT
		for _, tf := range testFiles {
			tBase := strings.TrimSuffix(filepath.Base(tf), ".java")
			if !includeIT && strings.HasSuffix(tBase, "IT") {
				continue
			}
			for _, mt := range changedMainTypes {
				if tBase == mt+"Test" || tBase == mt+"Tests" || tBase == "Test"+mt || (includeIT && tBase == mt+"IT") {
					selected[tBase] = true
				}
			}
		}
		// 2. Reference scan (token/import match) up to maxClasses
		if len(selected) < maxClasses {
			res := make([]*regexp.Regexp, 0, len(changedMainTypes))
			for _, mt := range changedMainTypes {
				res = append(res, regexp.MustCompile(`\b`+regexp.QuoteMeta(mt)+`\b`))
			}
			for _, tf := range testFiles {
				if len(selected) >= maxClasses {
					break
				}
				tBase := strings.TrimSuffix(filepath.Base(tf), ".java")
				if selected[tBase] || (!includeIT && strings.HasSuffix(tBase, "IT")) {
					continue
				}
				data, err := os.ReadFile(tf)
				if err != nil {
					continue
				}
				for _, re := range res {
					if re.Match(data) {
						selected[tBase] = true
						break
					}
				}
			}
		}
	}

	out := make([]string, 0, len(selected))
	for k := range selected {
		out = append(out, k)
	}
	sort.Strings(out)
	if len(out) > maxClasses {
		out = out[:maxClasses]
	}
	return out
}

func collectTestFiles(stack project.Stack) []string {
	var dirs []string
	if len(stack.Modules) > 0 {
		for _, m := range stack.Modules {
			for _, tr := range m.TestRoots {
				dirs = append(dirs, filepath.Join(m.AbsPath, filepath.FromSlash(tr)))
			}
		}
	}
	if len(dirs) == 0 && stack.AbsRoot != "" {
		dirs = append(dirs, filepath.Join(stack.AbsRoot, "src", "test", "java"))
	}
	var out []string
	seen := make(map[string]bool)
	for _, d := range dirs {
		_ = filepath.WalkDir(d, func(path string, de os.DirEntry, err error) error {
			if err != nil || de.IsDir() {
				return nil
			}
			if strings.EqualFold(filepath.Ext(path), ".java") && !seen[path] {
				seen[path] = true
				out = append(out, path)
			}
			return nil
		})
	}
	sort.Strings(out)
	return out
}

func affectedModules(stack project.Stack, changedFiles []string) []string {
	if len(stack.Modules) <= 1 {
		return nil
	}
	seen := make(map[string]bool)
	for _, f := range changedFiles {
		nf := filepath.ToSlash(filepath.Clean(f))
		for _, m := range stack.Modules {
			if m.RelPath == "" || m.RelPath == "." {
				continue
			}
			if strings.HasPrefix(nf, m.RelPath+"/") || nf == m.RelPath {
				// Module path relative to stack root for Maven `-pl`
				rel := m.RelPath
				if stack.RelRoot != "" {
					rel = strings.TrimPrefix(rel, stack.RelRoot+"/")
				}
				if rel != "" {
					seen[rel] = true
				}
			}
		}
	}
	out := make([]string, 0, len(seen))
	for k := range seen {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

// --- Multi-line javac + unresolved dependency output parsers ---

var (
	// Maven: [ERROR] /path/to/Foo.java:[12,34] cannot find symbol
	reMavenJavac = regexp.MustCompile(`^\[ERROR\]\s+(.+?\.java):\[(\d+),(\d+)\]\s*(?:error:\s*)?(.+)$`)
	// Gradle / plain javac: /path/to/Foo.java:12: error: cannot find symbol
	reGradleJavac = regexp.MustCompile(`^(.+?\.java):(\d+):\s*error:\s*(.+)$`)
	// Multi-line javac detail lines (symbol:, location:, required:, found:, reason:)
	reJavacDetail = regexp.MustCompile(`^(?:\[ERROR\]\s+)?\s*(symbol|location|required|found|reason):\s*(.+)$`)
	// Maven unresolved artifact (including cached failure format from second build onward)
	reMavenUnresolved = regexp.MustCompile(`(?i)(?:Could not find artifact|Could not resolve dependencies for project|Failure to find)\s+([^\s:]+:[^\s:]+(?::[^\s:,]+)*)`)
	reGradleUnresolved = regexp.MustCompile(`(?i)Could not find\s+([a-zA-Z0-9_.-]+:[a-zA-Z0-9_.-]+:[a-zA-Z0-9_.-]+)`)
)

// ParseJavacOutput extracts multi-line compiler errors from Maven or Gradle output,
// including UTF-8 BOM diagnostics.
func ParseJavacOutput(output, stackAbsRoot, stackRelRoot, engine string) []model.Finding {
	scanner := bufio.NewScanner(strings.NewReader(output))
	scanner.Buffer(make([]byte, 64*1024), 1024*1024)

	var findings []model.Finding
	for scanner.Scan() {
		line := strings.TrimRight(scanner.Text(), "\r")
		if m := reMavenJavac.FindStringSubmatch(line); m != nil {
			ln, _ := strconv.Atoi(m[2])
			col, _ := strconv.Atoi(m[3])
			findings = append(findings, makeCompileFinding(m[1], ln, col, strings.TrimSpace(m[4]), stackAbsRoot, stackRelRoot, engine))
			continue
		}
		if m := reGradleJavac.FindStringSubmatch(line); m != nil {
			ln, _ := strconv.Atoi(m[2])
			findings = append(findings, makeCompileFinding(m[1], ln, 0, strings.TrimSpace(m[3]), stackAbsRoot, stackRelRoot, engine))
			continue
		}
		// Attach multi-line symbol/location context to the previous compiler finding.
		if len(findings) > 0 {
			if m := reJavacDetail.FindStringSubmatch(line); m != nil {
				last := &findings[len(findings)-1]
				last.Message += fmt.Sprintf(" (%s: %s)", m[1], strings.TrimSpace(m[2]))
				last.Fingerprint = change.ComputeFingerprint(last.RuleID, last.File, last.Message)
			}
		}
	}
	return findings
}

func makeCompileFinding(rawPath string, line, col int, msg, stackAbsRoot, stackRelRoot, engine string) model.Finding {
	rel := normalizeReportedPath(rawPath, stackAbsRoot, stackRelRoot)
	fix := "Fix the Java compilation error at the reported location."
	if strings.Contains(msg, `\ufeff`) || strings.Contains(msg, `'\ufeff'`) || strings.Contains(msg, "illegal character: '\\ufeff'") {
		fix = "Save the file as UTF-8 without a Byte Order Mark (BOM); javac rejects UTF-8 BOM."
	}
	return model.Finding{
		RuleID:      "AOG-COMP-001",
		Title:       "Compilation error",
		Category:    model.CategoryCompilation,
		Severity:    model.SeverityBlocker,
		Engine:      engine,
		Language:    "java",
		File:        rel,
		Line:        line,
		Column:      col,
		Message:     msg,
		Remediation: fix,
		Fingerprint: change.ComputeFingerprint("AOG-COMP-001", rel, msg),
	}
}

// ParseUnresolvedDependencies detects missing/hallucinated Maven or Gradle artifacts (AOG-DEP-003).
func ParseUnresolvedDependencies(output, stackRelRoot, defaultManifest string) []model.Finding {
	seen := make(map[string]bool)
	var out []model.Finding
	file := relOrDefault(stackRelRoot, defaultManifest)

	addCoord := func(coord string) {
		coord = strings.TrimRight(strings.TrimSpace(coord), ".,;)")
		if coord == "" || seen[coord] {
			return
		}
		seen[coord] = true
		msg := fmt.Sprintf("Unresolved artifact %s (may not exist or version is wrong).", coord)
		out = append(out, model.Finding{
			RuleID:      deps.RuleDepUnresolved,
			Title:       "Dependency artifact does not exist",
			Category:    model.CategoryDependency,
			Severity:    model.SeverityBlocker,
			Engine:      "build",
			Language:    "java",
			File:        file,
			Message:     msg,
			Remediation: "Verify the groupId, artifactId, and version exist in Maven Central or your configured repository.",
			Fingerprint: change.ComputeFingerprint(deps.RuleDepUnresolved, file, coord),
		})
	}

	for _, m := range reMavenUnresolved.FindAllStringSubmatch(output, -1) {
		addCoord(m[1])
	}
	for _, m := range reGradleUnresolved.FindAllStringSubmatch(output, -1) {
		addCoord(m[1])
	}
	return out
}

func isOfflineCacheMiss(out string) bool {
	low := strings.ToLower(out)
	return strings.Contains(low, "offline mode") || strings.Contains(low, "has not been downloaded from it before") ||
		strings.Contains(low, "multipleartifactsnotfoundexception") // Surefire 2 looking for its JUnit provider
}

func isUninstalledSiblingModule(out string) bool {
	low := strings.ToLower(out)
	return strings.Contains(low, "could not resolve dependencies for project")
}

func summarizeBuildFailure(output string) string {
	lines := strings.Split(strings.ReplaceAll(output, "\r\n", "\n"), "\n")
	var picked []string
	for _, l := range lines {
		t := strings.TrimSpace(l)
		if t == "" {
			continue
		}
		if strings.HasPrefix(t, "[ERROR]") || strings.Contains(t, "FAILURE:") || strings.Contains(t, "error:") {
			picked = append(picked, t)
			if len(picked) >= 3 {
				break
			}
		}
	}
	if len(picked) == 0 {
		for i := len(lines) - 1; i >= 0 && len(picked) < 3; i-- {
			if t := strings.TrimSpace(lines[i]); t != "" {
				picked = append(picked, t)
			}
		}
	}
	if len(picked) == 0 {
		return "Build failed with no diagnostic output."
	}
	return strings.Join(picked, " | ")
}

// reMavenDrive matches the paths Maven prints on Windows: "/C:/repo/src/Foo.java".
var reMavenDrive = regexp.MustCompile(`^/[A-Za-z]:[/\\]`)

// normalizeReportedPath makes a path printed by the build tool relative to the project root.
func normalizeReportedPath(rawPath, stackAbsRoot, stackRelRoot string) string {
	p := strings.TrimSpace(rawPath)
	if reMavenDrive.MatchString(p) {
		p = p[1:]
	}
	if stackAbsRoot != "" {
		if rel, err := filepath.Rel(stackAbsRoot, p); err == nil && !strings.HasPrefix(rel, "..") {
			return relOrDefault(stackRelRoot, filepath.ToSlash(rel))
		}
	}
	return filepath.ToSlash(p)
}

func relOrDefault(relRoot, file string) string {
	if relRoot == "" || relRoot == "." {
		return file
	}
	return filepath.ToSlash(filepath.Join(relRoot, file))
}

// --- JUnit XML report parser ---

type junitTestSuite struct {
	XMLName   xml.Name        `xml:"testsuite"`
	Name      string          `xml:"name,attr"`
	TestCases []junitTestCase `xml:"testcase"`
}

type junitTestCase struct {
	ClassName string        `xml:"classname,attr"`
	Name      string        `xml:"name,attr"`
	Failure   *junitProblem `xml:"failure"`
	Error     *junitProblem `xml:"error"`
}

type junitProblem struct {
	Type    string `xml:"type,attr"`
	Message string `xml:"message,attr"`
	Body    string `xml:",chardata"`
}

// ParseJUnitReports scans Maven (`target/surefire-reports`) and Gradle (`build/test-results/test`)
// TEST-*.xml files modified at or after since and converts failures/errors into findings.
func ParseJUnitReports(stackAbsRoot, stackRelRoot string, since time.Time) []model.Finding {
	var xmlFiles []string
	_ = filepath.WalkDir(stackAbsRoot, func(path string, de os.DirEntry, err error) error {
		if err != nil {
			return nil
		}
		if de.IsDir() {
			name := de.Name()
			if name == ".git" || name == "node_modules" || name == ".agentomniguard" {
				return filepath.SkipDir
			}
			return nil
		}
		sl := filepath.ToSlash(path)
		if (strings.Contains(sl, "/surefire-reports/") || strings.Contains(sl, "/test-results/")) &&
			strings.HasPrefix(de.Name(), "TEST-") && strings.HasSuffix(de.Name(), ".xml") {
			if !since.IsZero() {
				if info, err := de.Info(); err == nil && info.ModTime().Before(since) {
					return nil
				}
			}
			xmlFiles = append(xmlFiles, path)
		}
		return nil
	})
	sort.Strings(xmlFiles)

	var out []model.Finding
	for _, xf := range xmlFiles {
		data, err := os.ReadFile(xf)
		if err != nil {
			continue
		}
		out = append(out, ParseJUnitXML(data, relOrDefault(stackRelRoot, reportModule(stackAbsRoot, xf)))...)
	}
	return out
}

// reportModule returns the module, relative to the stack, whose build wrote the report:
// <module>/target/surefire-reports/TEST-*.xml or <module>/build/test-results/<task>/TEST-*.xml.
func reportModule(stackAbsRoot, reportFile string) string {
	rel, err := filepath.Rel(stackAbsRoot, reportFile)
	if err != nil {
		return "."
	}
	rel = filepath.ToSlash(rel)
	for _, marker := range []string{"/surefire-reports/", "/test-results/"} {
		if buildDir, _, ok := strings.Cut(rel, marker); ok {
			return path.Dir(buildDir)
		}
	}
	return "."
}

var reExpectedActual = regexp.MustCompile(`(?s)expected:\s*<([^>]*)>\s*but was:\s*<([^>]*)>`)

// ParseJUnitXML parses one JUnit XML testsuite document into BLOCKER test-failure findings.
func ParseJUnitXML(xmlData []byte, stackRelRoot string) []model.Finding {
	var suite junitTestSuite
	if err := xml.Unmarshal(xmlData, &suite); err != nil {
		return nil
	}
	var out []model.Finding
	for _, tc := range suite.TestCases {
		prob := tc.Failure
		kind := "failure"
		if prob == nil {
			prob = tc.Error
			kind = "error"
		}
		if prob == nil {
			continue
		}
		cls := tc.ClassName
		if cls == "" {
			cls = suite.Name
		}
		file := classNameToRelPath(cls, stackRelRoot)
		msg := strings.TrimSpace(prob.Message)
		if msg == "" && prob.Type != "" {
			msg = prob.Type
		}
		detail := map[string]string{
			"test": cls + "#" + tc.Name,
			"kind": kind,
		}
		if m := reExpectedActual.FindStringSubmatch(msg + "\n" + prob.Body); m != nil {
			detail["expected"] = m[1]
			detail["actual"] = m[2]
		}
		if trace := TrimStackTrace(prob.Body, 15); trace != "" {
			detail["stack"] = trace
		}
		fullMsg := fmt.Sprintf("Test %s#%s failed: %s", simpleType(cls), tc.Name, msg)
		out = append(out, model.Finding{
			RuleID:      "AOG-TEST-001",
			Title:       "Failing JUnit test",
			Category:    model.CategoryTestFailure,
			Severity:    model.SeverityBlocker,
			Engine:      "junit",
			Language:    "java",
			File:        file,
			Line:        extractLineFromStack(prob.Body, simpleType(cls)+".java"),
			Message:     fullMsg,
			Remediation: "Fix the production code or test regression causing this JUnit test to fail.",
			Detail:      detail,
			Fingerprint: change.ComputeFingerprint("AOG-TEST-001", file, cls+"#"+tc.Name),
		})
	}
	return out
}

// TrimStackTrace strips noisy JUnit/Surefire/JDK reflection frames and caps to maxFrames.
func TrimStackTrace(raw string, maxFrames int) string {
	if maxFrames <= 0 {
		maxFrames = 15
	}
	noisePrefixes := []string{
		"at org.junit.", "at org.apache.maven.surefire.", "at java.base/jdk.internal.reflect.",
		"at java.base/java.lang.reflect.", "at sun.reflect.", "at worker.org.gradle.",
		"at org.gradle.", "at com.sun.proxy.",
	}
	var kept []string
	frames := 0
	for _, line := range strings.Split(strings.ReplaceAll(raw, "\r\n", "\n"), "\n") {
		t := strings.TrimSpace(line)
		if t == "" {
			continue
		}
		if strings.HasPrefix(t, "at ") {
			noisy := false
			for _, np := range noisePrefixes {
				if strings.HasPrefix(t, np) {
					noisy = true
					break
				}
			}
			if noisy {
				continue
			}
			frames++
			if frames > maxFrames {
				continue
			}
		}
		kept = append(kept, t)
	}
	return strings.Join(kept, "\n")
}

func extractLineFromStack(stack, fileName string) int {
	re := regexp.MustCompile(regexp.QuoteMeta(fileName) + `:(\d+)`)
	if m := re.FindStringSubmatch(stack); m != nil {
		if n, err := strconv.Atoi(m[1]); err == nil {
			return n
		}
	}
	return 0
}

func classNameToRelPath(fqcn, stackRelRoot string) string {
	if fqcn == "" {
		return relOrDefault(stackRelRoot, "src/test/java")
	}
	// Drop inner-class suffix Foo$Bar
	if idx := strings.IndexByte(fqcn, '$'); idx >= 0 {
		fqcn = fqcn[:idx]
	}
	rel := filepath.ToSlash(filepath.Join("src", "test", "java", strings.ReplaceAll(fqcn, ".", "/")+".java"))
	return relOrDefault(stackRelRoot, rel)
}
