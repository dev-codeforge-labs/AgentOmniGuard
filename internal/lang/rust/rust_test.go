package rust

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"testing"

	"github.com/dev-codeforge-labs/agentomniguard/internal/config"
	"github.com/dev-codeforge-labs/agentomniguard/internal/deps"
	"github.com/dev-codeforge-labs/agentomniguard/internal/lang"
	"github.com/dev-codeforge-labs/agentomniguard/internal/model"
	"github.com/dev-codeforge-labs/agentomniguard/internal/proc"
	"github.com/dev-codeforge-labs/agentomniguard/internal/project"
)

func hasRule(findings []model.Finding, id string) bool {
	for _, f := range findings {
		if f.RuleID == id {
			return true
		}
	}
	return false
}

func analyzeRs(t *testing.T, relPath, src string) []model.Finding {
	t.Helper()
	an := NewAnalyzer()
	cfg := config.Default()
	findings, err := an.AnalyzeFile(context.Background(), lang.FileContext{
		RelPath: relPath,
		Content: []byte(src),
		IsTest:  an.IsTestFile(relPath, nil),
		Config:  &cfg,
	})
	if err != nil {
		t.Fatalf("AnalyzeFile(%s) error: %v", relPath, err)
	}
	return findings
}

func TestRustSecurityRules(t *testing.T) {
	bad := `use std::process::Command;

pub async fn danger(pool: &PgPool, user_id: &str, cmd_arg: &str, api_token: &str) {
    let q = format!("SELECT * FROM users WHERE id = {}", user_id);
    sqlx::query(&q).execute(pool).await;
    Command::new("sh").arg("-c").arg(format!("ls {}", cmd_arg)).status();
    let _hash = md5::compute(b"secret");
    let _client = reqwest::Client::builder()
        .danger_accept_invalid_certs(true)
        .timeout(std::time::Duration::from_secs(5))
        .build();
    let aws = "AKIAIOSFODNN7EXAMPLE";
    tracing::info!("auth failed: {}", api_token);
}
`
	f := analyzeRs(t, "src/service.rs", bad)
	for _, id := range []string{"AOG-SEC-001", "AOG-SEC-002", "AOG-SEC-005", "AOG-SEC-007", "AOG-SEC-008", "AOG-SEC-010"} {
		if !hasRule(f, id) {
			t.Errorf("expected rule %s to fire, got %+v", id, f)
		}
	}

	safe := `use std::process::Command;

pub async fn safe_ops(pool: &PgPool, user_id: &str) -> Result<(), Error> {
    sqlx::query("SELECT * FROM users WHERE id = $1").bind(user_id).execute(pool).await?;
    Command::new("ls").arg("-la").status()?;
    let _client = reqwest::Client::builder()
        .timeout(std::time::Duration::from_secs(5))
        .build()?;
    tracing::info!("request for user {}", user_id);
    Ok(())
}
`
	sf := analyzeRs(t, "src/safe.rs", safe)
	if len(sf) != 0 {
		t.Errorf("expected 0 findings on safe Rust code, got %+v", sf)
	}
}

func TestRustSafetyAsyncAndResilienceRules(t *testing.T) {
	bad := `use std::sync::Mutex;
use std::time::Duration;

pub fn bad_sync(opt: Option<i32>, ptr: *const i32) -> i32 {
    let v = opt.unwrap();
    let x = unsafe { *ptr };
    let _c = reqwest::Client::new();
    v + x
}

pub async fn bad_async(m: &Mutex<i32>) {
    let mut guard = m.lock().unwrap();
    *guard += 1;
    do_io().await;
    std::thread::sleep(Duration::from_secs(1));
}
`
	f := analyzeRs(t, "src/worker.rs", bad)
	for _, id := range []string{"AOG-RS-001", "AOG-RS-002", "AOG-RS-003", "AOG-RS-004", "AOG-RS-005"} {
		if !hasRule(f, id) {
			t.Errorf("expected rule %s to fire, got %+v", id, f)
		}
	}

	// Clean code: SAFETY comment, dropped mutex guard before .await, async sleep, timeout on builder,
	// and .unwrap() inside #[cfg(test)] must NOT trigger AOG-RS-001.
	clean := `use std::sync::Mutex;
use std::time::Duration;

pub fn safe_ptr(ptr: *const i32) -> i32 {
    // SAFETY: caller guarantees ptr is valid and aligned.
    unsafe { *ptr }
}

pub async fn clean_async(m: &Mutex<i32>) -> Result<(), Error> {
    let guard = m.lock().map_err(|_| Error::Lock)?;
    drop(guard);
    tokio::time::sleep(Duration::from_secs(1)).await;
    let _client = reqwest::Client::builder().timeout(Duration::from_secs(10)).build()?;
    Ok(())
}

#[cfg(test)]
mod tests {
    #[test]
    fn test_unwrap_allowed_in_tests() {
        let v = Some(1).unwrap();
        assert_eq!(v, 1);
    }
}
`
	cf := analyzeRs(t, "src/clean.rs", clean)
	if len(cf) != 0 {
		t.Errorf("expected 0 findings on clean Rust code, got %+v", cf)
	}
}

func TestRustPerformanceAIAndConfig(t *testing.T) {
	bad := `use regex::Regex;

pub fn scan(items: &[&str]) {
    for item in items {
        let re = Regex::new(r"\d+");
        println!("item: {}", item);
        dbg!(re);
    }
    let _dsn = "postgres://admin:pass@localhost:5432/db";
    let _ph = "your-api-key";
    // TODO implement backoff
    todo!();
}
`
	f := analyzeRs(t, "src/scanner.rs", bad)
	for _, id := range []string{"AOG-PERF-002", "AOG-AI-001", "AOG-AI-003", "AOG-AI-005", "AOG-CFG-003"} {
		if !hasRule(f, id) {
			t.Errorf("expected rule %s to fire, got %+v", id, f)
		}
	}

	// println! in main.rs should be exempt from AOG-AI-001
	mainSrc := `fn main() {
    println!("hello cli");
}
`
	mf := analyzeRs(t, "src/main.rs", mainSrc)
	if len(mf) != 0 {
		t.Errorf("expected 0 findings for println! in main.rs, got %+v", mf)
	}
}

func TestRustTestIntegrityASTAndDiff(t *testing.T) {
	// Trivial assertions inside inline #[cfg(test)]
	trivial := `#[cfg(test)]
mod tests {
    #[test]
    fn test_trivial() {
        let x = 1;
        assert!(true);
        assert_eq!(x, x);
    }
}
`
	f := analyzeRs(t, "src/calc.rs", trivial)
	if !hasRule(f, "AOG-TST-005") {
		t.Errorf("expected AOG-TST-005, got %+v", f)
	}

	// Diff checks on inline #[cfg(test)] module inside a regular .rs file!
	base := `pub fn add(a: i32, b: i32) -> i32 { a + b }

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_keep() {
        assert_eq!(add(1, 2), 3);
        assert_eq!(add(2, 2), 4);
    }

    #[test]
    fn test_removed() {
        assert_eq!(add(0, 0), 0);
    }

    #[test]
    fn test_emptied() {
        assert_eq!(add(1, 1), 2);
    }

    #[test]
    fn test_disabled() {
        assert_eq!(add(3, 3), 6);
    }
}
`
	cur := `pub fn add(a: i32, b: i32) -> i32 { a + b }

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_keep() {
        assert_eq!(add(1, 2), 3);
    }

    #[test]
    fn test_emptied() {}

    #[test]
    #[ignore]
    fn test_disabled() {
        assert_eq!(add(3, 3), 6);
    }
}
`
	an := NewAnalyzer()
	df, err := an.AnalyzeDiff(context.Background(), lang.FileContext{
		RelPath:  "src/calc.rs",
		Baseline: []byte(base),
		Content:  []byte(cur),
		IsTest:   false,
	})
	if err != nil {
		t.Fatalf("AnalyzeDiff error: %v", err)
	}
	for _, id := range []string{"AOG-TST-001", "AOG-TST-002", "AOG-TST-003", "AOG-TST-006"} {
		if !hasRule(df, id) {
			t.Errorf("expected diff rule %s, got %+v", id, df)
		}
	}

	// Deleted integration test file -> AOG-TST-008
	delF, err := an.AnalyzeDiff(context.Background(), lang.FileContext{
		RelPath:  "tests/integration.rs",
		Baseline: []byte("#[test] fn it() { assert_eq!(1, 1); }\n"),
		Deleted:  true,
		IsTest:   true,
	})
	if err != nil || !hasRule(delF, "AOG-TST-008") {
		t.Errorf("expected AOG-TST-008 on deleted Rust test file, got %+v (err=%v)", delF, err)
	}

	// Cargo.toml adding test = false -> AOG-TST-009
	skipF, err := an.AnalyzeDiff(context.Background(), lang.FileContext{
		RelPath:  "Cargo.toml",
		Baseline: []byte("[lib]\nname = \"demo\"\n"),
		Content:  []byte("[lib]\nname = \"demo\"\ntest = false\n"),
	})
	if err != nil || !hasRule(skipF, "AOG-TST-009") {
		t.Errorf("expected AOG-TST-009 on Cargo.toml test=false, got %+v (err=%v)", skipF, err)
	}
}

func TestCargoJSONAndTestOutputParsers(t *testing.T) {
	// cargo check JSON diagnostic + clippy warning
	jsonOut := `{"reason":"compiler-message","message":{"level":"error","message":"mismatched types","code":{"code":"E0308"},"spans":[{"file_name":"src/lib.rs","line_start":10,"line_end":10,"column_start":12,"is_primary":true}]}}
{"reason":"compiler-message","message":{"level":"warning","message":"redundant clone","code":{"code":"clippy::redundant_clone"},"spans":[{"file_name":"src/lib.rs","line_start":22,"line_end":22,"column_start":5,"is_primary":true}]}}
`
	errs := ParseCargoJSONDiagnostics(jsonOut, "", "cargo", false)
	if len(errs) != 1 || errs[0].RuleID != "AOG-COMP-001" || errs[0].Line != 10 {
		t.Fatalf("unexpected cargo check errors: %+v", errs)
	}
	clippy := ParseCargoJSONDiagnostics(jsonOut, "", "clippy", true)
	if len(clippy) != 2 || clippy[1].RuleID != "CLIPPY:clippy::redundant_clone" {
		t.Fatalf("unexpected clippy diagnostics: %+v", clippy)
	}

	// Unresolved crate -> AOG-DEP-003
	unres := ParseCargoUnresolvedCrates("error: no matching package named `nonexistent-crate-xyz` found", "")
	if len(unres) != 1 || unres[0].RuleID != deps.RuleDepUnresolved {
		t.Fatalf("expected AOG-DEP-003, got %+v", unres)
	}

	// cargo test failure output
	testOut := `running 2 tests
test tests::test_ok ... ok
test tests::test_add ... FAILED

failures:

---- tests::test_add stdout ----
thread 'tests::test_add' panicked at src/calc.rs:18:9:
assertion left == right failed
  left: 3
 right: 4

failures:
    tests::test_add
`
	tf := ParseCargoTestOutput(testOut, "")
	if len(tf) != 1 || tf[0].RuleID != "AOG-TEST-001" || tf[0].File != "src/calc.rs" || tf[0].Line != 18 {
		t.Fatalf("unexpected cargo test findings: %+v", tf)
	}
}

type fakeOSVClient struct {
	vulns map[string][]deps.Vulnerability
}

func (f fakeOSVClient) QueryBatch(_ context.Context, _ []deps.Dependency) (map[string][]deps.Vulnerability, error) {
	return f.vulns, nil
}

func TestCargoTomlParserAndOSV(t *testing.T) {
	cargo := `[package]
name = "demo"
version = "0.1.0"

[dependencies]
serde = "1.0.197"
tokio = { version = "1.36.0", features = ["full"] }

[dependencies.openssl]
version = "0.10.55"
`
	parsed := ParseCargoToml([]byte(cargo))
	if len(parsed) != 3 || parsed[0].Ecosystem != deps.EcosystemCrates || parsed[2].Name != "openssl" || parsed[2].Version != "0.10.55" {
		t.Fatalf("unexpected Cargo.toml parse: %+v", parsed)
	}

	tmp := t.TempDir()
	_ = os.WriteFile(filepath.Join(tmp, "Cargo.toml"), []byte(cargo), 0o644)
	cfg := config.Default()
	da := &DeepAnalyzer{
		Client: fakeOSVClient{vulns: map[string][]deps.Vulnerability{
			"openssl@0.10.55": {{ID: "RUSTSEC-2023-0044", Summary: "X509 cert validation issue", CVSS: 9.1, HasCVSS: true, Severity: model.SeverityCritical}},
		}},
	}
	df, _, err := da.Analyze(context.Background(), lang.DeepRequest{
		ProjectRoot:  tmp,
		ChangedFiles: []string{"Cargo.toml"},
		Baselines:    map[string]string{"Cargo.toml": "[dependencies]\nserde = \"1.0.197\"\n"},
		Config:       &cfg,
	})
	if err != nil {
		t.Fatalf("DeepAnalyzer error: %v", err)
	}
	if !hasRule(df, deps.RuleDepAdded) || !hasRule(df, deps.RuleDepVuln) {
		t.Errorf("expected AOG-DEP-001 and AOG-DEP-002, got %+v", df)
	}
}

func TestCargoChecksEveryWorkspaceMember(t *testing.T) {
	if _, err := exec.LookPath("cargo"); err != nil {
		t.Skip("cargo not available on PATH")
	}
	root := t.TempDir()
	for rel, content := range map[string]string{
		"Cargo.toml":          "[package]\nname = \"rootpkg\"\nversion = \"0.1.0\"\nedition = \"2021\"\n\n[workspace]\nmembers = [\"crates/*\"]\n",
		"src/lib.rs":          "",
		"crates/m/Cargo.toml": "[package]\nname = \"m\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
		"crates/m/src/lib.rs": "pub fn a() -> i32 { undefined_name }\n",
		"crates/n/Cargo.toml": "[package]\nname = \"n\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
		"crates/n/src/lib.rs": "",
	} {
		p := filepath.Join(root, filepath.FromSlash(rel))
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(content), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	for _, st := range []project.Stack{
		{Kind: project.StackRust, AbsRoot: root},
		{Kind: project.StackRust, AbsRoot: filepath.Join(root, "crates", "n"), RelRoot: "crates/n"},
	} {
		out, err := NewBuildRunner(proc.NewRunner()).Compile(context.Background(), st, nil)
		if err != nil || out.CompileOK || len(out.Findings) == 0 {
			t.Fatalf("stack %q: the error in member m was missed: %+v (%v)", st.RelRoot, out, err)
		}
		if got := out.Findings[0].File; got != "crates/m/src/lib.rs" {
			t.Errorf("stack %q: file = %q, want crates/m/src/lib.rs", st.RelRoot, got)
		}
	}
}

func TestCargoRangesAreKept(t *testing.T) {
	want := map[string][2]string{"usual": {"1.0", ""}, "tilde": {"1.2", "~1.2"}, "exact": {"1.2.3", ""}, "wide": {">=1, <3", ">=1, <3"}}
	got := ParseCargoToml([]byte("[dependencies]\nusual = \"1.0\"\ntilde = \"~1.2\"\nexact = \"=1.2.3\"\nwide = { version = \">=1, <3\" }\n"))
	if len(got) != len(want) {
		t.Fatalf("unexpected dependencies: %+v", got)
	}
	for _, d := range got {
		if w := want[d.Name]; d.Version != w[0] || d.Range != w[1] {
			t.Errorf("%s: version %q, range %q, want %v", d.Name, d.Version, d.Range, w)
		}
	}
}

func TestOnlyTheAssignedLiteralIsASecret(t *testing.T) {
	const value = `"9f8e7d6c5b4a3f2e"`
	for expr, secret := range map[string]bool{
		value: true, "String::from(" + value + ")": true, value + ".to_string()": true, "SecretString::new(" + value + ".into())": true,
		"env::var(" + value + ").unwrap()": false, "config.get(" + value + ")": false, "map[" + value + "]": false, "load!(" + value + ")": false,
	} {
		f := analyzeRs(t, "src/a.rs", "fn f() {\n    let api_key = "+expr+";\n}\n")
		if got := slices.ContainsFunc(f, func(f model.Finding) bool { return f.RuleID == "AOG-SEC-008" }); got != secret {
			t.Errorf("api_key = %s: reported %v, want %v", expr, got, secret)
		}
	}
}
