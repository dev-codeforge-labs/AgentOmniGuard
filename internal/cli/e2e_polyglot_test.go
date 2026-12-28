package cli

import (
	"bytes"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

func mustWriteFile(t *testing.T, path, content string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatalf("mkdir %s: %v", path, err)
	}
	if err := os.WriteFile(path, []byte(content), 0o644); err != nil {
		t.Fatalf("write %s: %v", path, err)
	}
}

func runGit(t *testing.T, dir string, args ...string) {
	t.Helper()
	cmd := exec.Command("git", args...)
	cmd.Dir = dir
	cmd.Env = append(os.Environ(),
		"GIT_AUTHOR_NAME=Test",
		"GIT_AUTHOR_EMAIL=test@example.org",
		"GIT_COMMITTER_NAME=Test",
		"GIT_COMMITTER_EMAIL=test@example.org",
	)
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("git %v failed: %v\n%s", args, err, string(out))
	}
}

func buildPolyglotFixture(t *testing.T) string {
	t.Helper()
	root := t.TempDir()

	// Disable external build tools & OSV network calls in unit/E2E tests so tests stay deterministic and fast.
	mustWriteFile(t, filepath.Join(root, "agentomniguard.yml"), `version: 1
tests:
  scope: none
deps:
  osv:
    enabled: false
notifications:
  bell: false
  sound: false
  toast: false
loopGuard:
  hintThreshold: 2
  haltThreshold: 3
`)

	// 1. Java stack
	mustWriteFile(t, filepath.Join(root, "backend-java", "pom.xml"), `<project><modelVersion>4.0.0</modelVersion><groupId>com.demo</groupId><artifactId>app</artifactId><version>1.0.0</version></project>`)
	mustWriteFile(t, filepath.Join(root, "backend-java", "src", "main", "java", "com", "demo", "Repo.java"), `package com.demo;
import java.sql.*;
public class Repo {
    public ResultSet find(Connection c, String id) throws SQLException {
        PreparedStatement ps = c.prepareStatement("SELECT * FROM users WHERE id = ?");
        ps.setString(1, id);
        return ps.executeQuery();
    }
}
`)

	// 2. Go stack
	mustWriteFile(t, filepath.Join(root, "backend-go", "go.mod"), "module example.com/demo\n\ngo 1.22\n")
	mustWriteFile(t, filepath.Join(root, "backend-go", "service.go"), "package demo\n\nfunc Ok() int { return 1 }\n")

	// 3. C# / .NET stack
	mustWriteFile(t, filepath.Join(root, "backend-dotnet", "App.csproj"), `<Project Sdk="Microsoft.NET.Sdk"><PropertyGroup><TargetFramework>net8.0</TargetFramework></PropertyGroup></Project>`)
	mustWriteFile(t, filepath.Join(root, "backend-dotnet", "Service.cs"), "public class Service { public int Ok() => 1; }\n")

	// 4. Python stack
	mustWriteFile(t, filepath.Join(root, "backend-py", "pyproject.toml"), "[project]\nname = \"demo\"\ndependencies = [\"requests==2.31.0\"]\n")
	mustWriteFile(t, filepath.Join(root, "backend-py", "app.py"), "import requests\n\ndef fetch(url):\n    return requests.get(url, timeout=5)\n")

	// 5. Rust stack
	mustWriteFile(t, filepath.Join(root, "backend-rs", "Cargo.toml"), "[package]\nname = \"demo\"\nversion = \"0.1.0\"\n")
	mustWriteFile(t, filepath.Join(root, "backend-rs", "src", "lib.rs"), "pub fn ok() -> i32 { 1 }\n")

	// 6. React + TypeScript stack
	mustWriteFile(t, filepath.Join(root, "web-react", "package.json"), `{"name":"web-react","dependencies":{"react":"18.3.0","typescript":"5.5.0"}}`)
	mustWriteFile(t, filepath.Join(root, "web-react", "src", "Banner.tsx"), "import React from 'react';\nexport function Banner({ text }: { text: string }) { return <div>{text}</div>; }\n")

	// 7. Angular stack
	mustWriteFile(t, filepath.Join(root, "web-angular", "package.json"), `{"name":"web-angular","dependencies":{"@angular/core":"18.0.0"}}`)
	mustWriteFile(t, filepath.Join(root, "web-angular", "angular.json"), `{"version":1,"projects":{}}`)
	mustWriteFile(t, filepath.Join(root, "web-angular", "src", "app.component.ts"), "import { Component } from '@angular/core';\n@Component({ selector: 'app-root', template: '<div>OK</div>' })\nexport class AppComponent {}\n")

	return root
}

func TestE2EPolyglotInstallWarmupDoctorUninstall(t *testing.T) {
	root := buildPolyglotFixture(t)

	var stdout, stderr bytes.Buffer
	code := Run([]string{"--project-dir", root, "install", "--agent", "all"}, IO{Stdout: &stdout, Stderr: &stderr, Env: map[string]string{}, Cwd: root})
	if code != ExitOK {
		t.Fatalf("install --agent all failed (code=%d): %s %s", code, stdout.String(), stderr.String())
	}
	for _, rel := range []string{".claude/settings.json", ".gemini/settings.json", ".codex/hooks.json", ".agents/hooks.json"} {
		if _, err := os.Stat(filepath.Join(root, filepath.FromSlash(rel))); err != nil {
			t.Errorf("expected hook config %s to exist: %v", rel, err)
		}
	}

	stdout.Reset()
	stderr.Reset()
	code = Run([]string{"--project-dir", root, "warmup"}, IO{Stdout: &stdout, Stderr: &stderr, Env: map[string]string{}, Cwd: root})
	if code != ExitOK {
		t.Fatalf("warmup failed (code=%d): %s %s", code, stdout.String(), stderr.String())
	}
	idxBytes, err := os.ReadFile(filepath.Join(root, ".agentomniguard", "cache", "index.json"))
	if err != nil {
		t.Fatalf("expected index.json after warmup: %v", err)
	}
	idxStr := string(idxBytes)
	for _, stack := range []string{"java", "go", "csharp", "python", "rust", "typescript", "react", "angular"} {
		if !strings.Contains(idxStr, `"`+stack+`"`) {
			t.Errorf("warmup index missing stack %q: %s", stack, idxStr)
		}
	}

	stdout.Reset()
	stderr.Reset()
	code = Run([]string{"--project-dir", root, "doctor"}, IO{Stdout: &stdout, Stderr: &stderr, Env: map[string]string{}, Cwd: root})
	if code != ExitOK {
		t.Fatalf("doctor failed (code=%d): %s %s", code, stdout.String(), stderr.String())
	}

	stdout.Reset()
	stderr.Reset()
	code = Run([]string{"--project-dir", root, "uninstall", "--agent", "all"}, IO{Stdout: &stdout, Stderr: &stderr, Env: map[string]string{}, Cwd: root})
	if code != ExitOK {
		t.Fatalf("uninstall failed (code=%d): %s %s", code, stdout.String(), stderr.String())
	}
}

func TestE2EClaudeGeminiCodexBlockFixPassAndShellCatchup(t *testing.T) {
	if _, err := exec.LookPath("git"); err != nil {
		t.Skip("git not available on PATH")
	}
	root := buildPolyglotFixture(t)
	// Windows git marks .git/objects/* read-only; make writable before TempDir cleanup.
	t.Cleanup(func() {
		_ = filepath.WalkDir(filepath.Join(root, ".git"), func(p string, d os.DirEntry, err error) error {
			if err == nil {
				_ = os.Chmod(p, 0o700)
			}
			return nil
		})
	})
	runGit(t, root, "init")
	runGit(t, root, "add", ".")
	runGit(t, root, "commit", "-m", "initial polyglot baseline")

	// --- 1. Claude Code: PostToolUse BLOCK (exit 2) -> fix -> PASS (exit 0) ---
	javaFile := filepath.Join(root, "backend-java", "src", "main", "java", "com", "demo", "Repo.java")
	mustWriteFile(t, javaFile, `package com.demo;
import java.sql.*;
public class Repo {
    public ResultSet find(Connection c, String id) throws SQLException {
        return c.createStatement().executeQuery("SELECT * FROM users WHERE id = '" + id + "'");
    }
}
`)
	claudePayload := `{"hook_event_name":"PostToolUse","session_id":"e2e-claude","tool_name":"Edit","tool_input":{"file_path":"backend-java/src/main/java/com/demo/Repo.java"}}`
	var stdout, stderr bytes.Buffer
	code := Run([]string{"hook", "--agent", "claude"}, IO{
		Stdin:  strings.NewReader(claudePayload),
		Stdout: &stdout,
		Stderr: &stderr,
		Env:    map[string]string{"CLAUDE_PROJECT_DIR": root},
		Cwd:    root,
	})
	if code != 2 || !strings.Contains(stderr.String(), "AOG-SEC-001") {
		t.Fatalf("Claude expected exit 2 + AOG-SEC-001 on stderr; got code=%d stdout=%q stderr=%q", code, stdout.String(), stderr.String())
	}

	// Fix SQL injection -> PASS
	mustWriteFile(t, javaFile, `package com.demo;
import java.sql.*;
public class Repo {
    public ResultSet find(Connection c, String id) throws SQLException {
        PreparedStatement ps = c.prepareStatement("SELECT * FROM users WHERE id = ?");
        ps.setString(1, id);
        return ps.executeQuery();
    }
}
`)
	stdout.Reset()
	stderr.Reset()
	code = Run([]string{"hook", "--agent", "claude"}, IO{
		Stdin:  strings.NewReader(claudePayload),
		Stdout: &stdout,
		Stderr: &stderr,
		Env:    map[string]string{"CLAUDE_PROJECT_DIR": root},
		Cwd:    root,
	})
	if code != 0 {
		t.Fatalf("Claude expected exit 0 after fix; got code=%d stderr=%q", code, stderr.String())
	}

	// --- 2. Gemini CLI: AfterTool deny JSON -> fix -> allow ---
	reactFile := filepath.Join(root, "web-react", "src", "Banner.tsx")
	mustWriteFile(t, reactFile, `import React from 'react';
export function Banner({ html }: { html: string }) {
  return <div dangerouslySetInnerHTML={{ __html: html }} />;
}
`)
	geminiPayload := `{"hook_event_name":"AfterTool","session_id":"e2e-gemini","tool_name":"write_file","tool_input":{"file_path":"web-react/src/Banner.tsx"}}`
	stdout.Reset()
	stderr.Reset()
	code = Run([]string{"hook", "--agent", "gemini"}, IO{
		Stdin:  strings.NewReader(geminiPayload),
		Stdout: &stdout,
		Stderr: &stderr,
		Env:    map[string]string{"GEMINI_PROJECT_DIR": root},
		Cwd:    root,
	})
	if code != 0 || !strings.Contains(stdout.String(), `"decision":"deny"`) || !strings.Contains(stdout.String(), "AOG-REACT-001") {
		t.Fatalf("Gemini expected exit 0 + deny + AOG-REACT-001; got code=%d stdout=%q stderr=%q", code, stdout.String(), stderr.String())
	}

	// Fix React XSS -> PASS
	mustWriteFile(t, reactFile, `import React from 'react';
export function Banner({ text }: { text: string }) {
  return <div>{text}</div>;
}
`)
	stdout.Reset()
	stderr.Reset()
	code = Run([]string{"hook", "--agent", "gemini"}, IO{
		Stdin:  strings.NewReader(geminiPayload),
		Stdout: &stdout,
		Stderr: &stderr,
		Env:    map[string]string{"GEMINI_PROJECT_DIR": root},
		Cwd:    root,
	})
	if code != 0 || strings.Contains(stdout.String(), `"deny"`) {
		t.Fatalf("Gemini expected PASS after fix; got code=%d stdout=%q", code, stdout.String())
	}

	// --- 3. Codex: UserPromptSubmit -> shell edit (no edit hook!) -> Stop catches both Python & Angular blockers ---
	stdout.Reset()
	stderr.Reset()
	code = Run([]string{"hook", "--agent", "codex"}, IO{
		Stdin:  strings.NewReader(`{"hook_event_name":"UserPromptSubmit","session_id":"e2e-codex","cwd":` + jsonQuote(root) + `}`),
		Stdout: &stdout,
		Stderr: &stderr,
		Env:    map[string]string{},
		Cwd:    root,
	})
	if code != 0 {
		t.Fatalf("Codex UserPromptSubmit exited %d", code)
	}

	// Simulate shell edits bypassing edit hooks in Python and Angular
	pyFile := filepath.Join(root, "backend-py", "app.py")
	ngFile := filepath.Join(root, "web-angular", "src", "app.component.ts")
	mustWriteFile(t, pyFile, "import requests\n\ndef fetch(url):\n    return requests.get(url, verify=False, timeout=5)\n")
	mustWriteFile(t, ngFile, `import { Component } from '@angular/core';
import { DomSanitizer } from '@angular/platform-browser';
@Component({ selector: 'app-root', template: '<div>OK</div>' })
export class AppComponent {
  constructor(private s: DomSanitizer) {}
  trust(raw: string) { return this.s.bypassSecurityTrustHtml(raw); }
}
`)

	stdout.Reset()
	stderr.Reset()
	code = Run([]string{"hook", "--agent", "codex"}, IO{
		Stdin:  strings.NewReader(`{"hook_event_name":"Stop","session_id":"e2e-codex","cwd":` + jsonQuote(root) + `}`),
		Stdout: &stdout,
		Stderr: &stderr,
		Env:    map[string]string{},
		Cwd:    root,
	})
	if code != 0 || !strings.Contains(stdout.String(), `"decision":"block"`) ||
		!strings.Contains(stdout.String(), "AOG-SEC-007") || !strings.Contains(stdout.String(), "AOG-NG-003") {
		t.Fatalf("Codex Stop expected block with AOG-SEC-007 + AOG-NG-003; got code=%d stdout=%q stderr=%q", code, stdout.String(), stderr.String())
	}

	// Fix both shell-edited files -> Stop returns PASS
	mustWriteFile(t, pyFile, "import requests\n\ndef fetch(url):\n    return requests.get(url, timeout=5)\n")
	mustWriteFile(t, ngFile, "import { Component } from '@angular/core';\n@Component({ selector: 'app-root', template: '<div>OK</div>' })\nexport class AppComponent {}\n")
	stdout.Reset()
	stderr.Reset()
	code = Run([]string{"hook", "--agent", "codex"}, IO{
		Stdin:  strings.NewReader(`{"hook_event_name":"Stop","session_id":"e2e-codex","cwd":` + jsonQuote(root) + `}`),
		Stdout: &stdout,
		Stderr: &stderr,
		Env:    map[string]string{},
		Cwd:    root,
	})
	if code != 0 || strings.Contains(stdout.String(), `"block"`) {
		t.Fatalf("Codex Stop expected PASS after fixing shell edits; got code=%d stdout=%q", code, stdout.String())
	}
}

func TestE2ELoopDetectionEscalatesToHaltAndHandoff(t *testing.T) {
	root := buildPolyglotFixture(t)
	pyFile := filepath.Join(root, "backend-py", "app.py")
	mustWriteFile(t, pyFile, "def query(cur, uid):\n    cur.execute(f\"SELECT * FROM users WHERE id = {uid}\")\n")

	payload := `{"hook_event_name":"PostToolUse","session_id":"e2e-loop","tool_name":"Edit","tool_input":{"file_path":"backend-py/app.py"}}`
	var lastStderr string
	for attempt := 1; attempt <= 3; attempt++ {
		var stdout, stderr bytes.Buffer
		_ = Run([]string{"hook", "--agent", "claude"}, IO{
			Stdin:  strings.NewReader(payload),
			Stdout: &stdout,
			Stderr: &stderr,
			Env:    map[string]string{"CLAUDE_PROJECT_DIR": root},
			Cwd:    root,
		})
		lastStderr = stderr.String()
	}

	handoffPath := filepath.Join(root, "AI_HANDOFF_CONTEXT.md")
	data, err := os.ReadFile(handoffPath)
	if err != nil {
		t.Fatalf("expected AI_HANDOFF_CONTEXT.md to be generated on HALT (lastStderr=%q): %v", lastStderr, err)
	}
	if !strings.Contains(string(data), "AOG-SEC-001") {
		t.Errorf("expected AI_HANDOFF_CONTEXT.md to cite AOG-SEC-001, got:\n%s", string(data))
	}
}

func TestE2EManualCheckJSONAndSARIFPolyglot(t *testing.T) {
	root := buildPolyglotFixture(t)

	// Introduce findings across Go, C#, Rust, and TypeScript
	mustWriteFile(t, filepath.Join(root, "backend-go", "service.go"), "package demo\nimport \"net/http\"\nfunc Fetch(u string) (*http.Response, error) { return http.Get(u) }\n")
	mustWriteFile(t, filepath.Join(root, "backend-dotnet", "Service.cs"), "public class Service { public async void Fire() {} }\n")
	mustWriteFile(t, filepath.Join(root, "backend-rs", "src", "lib.rs"), "pub fn bad(x: Option<i32>) -> i32 { x.unwrap() }\n")
	mustWriteFile(t, filepath.Join(root, "web-react", "src", "Banner.tsx"), "export function B({ h }: { h: string }) { return <div dangerouslySetInnerHTML={{ __html: h }} />; }\n")

	// JSON format
	var stdout, stderr bytes.Buffer
	code := Run([]string{
		"--project-dir", root, "check", "--format", "json",
		"backend-go/service.go", "backend-dotnet/Service.cs", "backend-rs/src/lib.rs", "web-react/src/Banner.tsx",
	}, IO{Stdout: &stdout, Stderr: &stderr, Env: map[string]string{}, Cwd: root})
	if code != ExitBlock {
		t.Fatalf("expected ExitBlock (1), got %d (stderr=%q)", code, stderr.String())
	}
	outJSON := stdout.String()
	for _, ruleID := range []string{"AOG-GO-003", "AOG-CS-001", "AOG-RS-001", "AOG-REACT-001"} {
		if !strings.Contains(outJSON, ruleID) {
			t.Errorf("expected JSON report to include %s; got %s", ruleID, outJSON)
		}
	}

	// SARIF 2.1.0 format
	stdout.Reset()
	stderr.Reset()
	code = Run([]string{
		"--project-dir", root, "check", "--format", "sarif",
		"backend-go/service.go", "backend-dotnet/Service.cs", "backend-rs/src/lib.rs", "web-react/src/Banner.tsx",
	}, IO{Stdout: &stdout, Stderr: &stderr, Env: map[string]string{}, Cwd: root})
	if code != ExitBlock {
		t.Fatalf("expected ExitBlock (1) for SARIF, got %d", code)
	}
	var sarif map[string]any
	if err := json.Unmarshal(stdout.Bytes(), &sarif); err != nil {
		t.Fatalf("invalid SARIF JSON: %v\n%s", err, stdout.String())
	}
	if sarif["version"] != "2.1.0" {
		t.Errorf("expected SARIF version 2.1.0, got %v", sarif["version"])
	}
}

func jsonQuote(s string) string {
	b, _ := json.Marshal(s)
	return string(b)
}
