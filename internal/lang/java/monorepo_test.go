package java

import (
	"context"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/dev-codeforge-labs/agentomniguard/internal/lang"
	"github.com/dev-codeforge-labs/agentomniguard/internal/project"
)

func TestReportedPathsAreRelativeToTheProject(t *testing.T) {
	stackRoot := filepath.Join(t.TempDir(), "services", "shop")
	source := filepath.ToSlash(filepath.Join(stackRoot, "api", "src", "main", "java", "A.java"))
	const want = "services/shop/api/src/main/java/A.java"

	printed := []string{source}
	if runtime.GOOS == "windows" {
		printed = append(printed, "/"+source) // the way Maven prints it
	}
	for _, p := range printed {
		got := ParseJavacOutput("[ERROR] "+p+":[3,5] cannot find symbol\n", stackRoot, "services/shop", "maven")
		if len(got) != 1 || got[0].File != want {
			t.Errorf("maven %s: %+v", p, got)
		}
	}
	got := ParseJavacOutput(source+":3: error: cannot find symbol\n", stackRoot, "services/shop", "gradle")
	if len(got) != 1 || got[0].File != want {
		t.Errorf("gradle: %+v", got)
	}
}

func TestFailingTestIsReportedInItsModule(t *testing.T) {
	const xml = `<testsuite name="com.x.ATest"><testcase classname="com.x.ATest" name="t"><failure message="boom"/></testcase></testsuite>`
	for report, want := range map[string]string{
		"api/target/surefire-reports/TEST-com.x.ATest.xml":     "services/shop/api/src/test/java/com/x/ATest.java",
		"target/surefire-reports/TEST-com.x.ATest.xml":         "services/shop/src/test/java/com/x/ATest.java",
		"core/db/build/test-results/test/TEST-com.x.ATest.xml": "services/shop/core/db/src/test/java/com/x/ATest.java",
	} {
		stackRoot := filepath.Join(t.TempDir(), "services", "shop")
		mustWriteReport(t, filepath.Join(stackRoot, filepath.FromSlash(report)), xml)
		got := ParseJUnitReports(stackRoot, "services/shop", time.Time{})
		if len(got) != 1 || got[0].File != want {
			t.Errorf("%s: got %+v, want %s", report, got, want)
		}
	}
}

func TestJavaxIsOnlyLegacyFromSpringBoot3(t *testing.T) {
	const source = "package a;\n\nimport javax.persistence.Entity;\n\n@Entity\nclass A {\n}\n"
	for generation, want := range map[string]bool{"jakarta": true, "spring-boot-2": false} {
		findings, err := NewAnalyzer().AnalyzeFile(context.Background(), lang.FileContext{
			RelPath: "src/main/java/a/A.java",
			Content: []byte(source),
			Stack:   &project.Stack{Kind: project.StackJava, Frameworks: []string{"spring-boot", "spring-framework", generation}},
		})
		if err != nil {
			t.Fatal(err)
		}
		var ids []string
		for _, f := range findings {
			ids = append(ids, f.RuleID)
		}
		if got := strings.Contains(strings.Join(ids, ","), "AOG-SPR-013"); got != want {
			t.Errorf("%s: AOG-SPR-013 reported = %v, want %v (%v)", generation, got, want, ids)
		}
	}
}

func mustWriteReport(t *testing.T, path, content string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(content), 0o644); err != nil {
		t.Fatal(err)
	}
}
