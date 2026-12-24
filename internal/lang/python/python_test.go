package python

import (
	"context"
	"os"
	"path/filepath"
	"testing"

	"github.com/dev-codeforge-labs/agentomniguard/internal/config"
	"github.com/dev-codeforge-labs/agentomniguard/internal/deps"
	"github.com/dev-codeforge-labs/agentomniguard/internal/lang"
	"github.com/dev-codeforge-labs/agentomniguard/internal/model"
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

func analyzePy(t *testing.T, relPath, src string) []model.Finding {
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

func TestPythonSecurityRules(t *testing.T) {
	bad := `import hashlib, os, pickle, requests, ssl, subprocess, yaml, logging
logger = logging.getLogger(__name__)

def dangerous(cur, user_id, cmd, raw, payload, api_secret):
    cur.execute(f"SELECT * FROM users WHERE id = {user_id}")
    q = "DELETE FROM sessions WHERE id = " + str(user_id)
    cur.execute(q)
    subprocess.run(f"ls {cmd}", shell=True)
    os.system(cmd)
    pickle.loads(raw)
    yaml.load(payload)
    eval(payload)
    hashlib.md5(b"pw")
    requests.get("https://api.example.org/v1", verify=False, timeout=5)
    ctx = ssl.create_default_context()
    ctx.check_hostname = False
    aws_key = "AKIA" + "IOSFODNN7EXAMPLE"
    token_raw = "AKIAIOSFODNN7EXAMPLE"
    logger.info("auth failed for %s", api_secret)
`
	f := analyzePy(t, "app/service.py", bad)
	for _, id := range []string{"AOG-SEC-001", "AOG-SEC-002", "AOG-SEC-003", "AOG-SEC-005", "AOG-SEC-007", "AOG-SEC-008", "AOG-SEC-010"} {
		if !hasRule(f, id) {
			t.Errorf("expected rule %s to fire, got %+v", id, f)
		}
	}

	safe := `import hashlib, subprocess, yaml, requests, logging
logger = logging.getLogger(__name__)

def safe_ops(cur, user_id, payload):
    cur.execute("SELECT * FROM users WHERE id = %s", (user_id,))
    subprocess.run(["ls", "-la"], shell=False, check=True)
    yaml.load(payload, Loader=yaml.SafeLoader)
    hashlib.md5(b"checksum", usedforsecurity=False)
    requests.get("https://api.service.internal/v1", timeout=5)
    logger.info("user %s logged in", user_id)
`
	sf := analyzePy(t, "app/safe.py", safe)
	if len(sf) != 0 {
		t.Errorf("expected 0 findings on safe Python code, got %+v", sf)
	}
}

func TestPythonSpecificReliabilityAsyncAndORM(t *testing.T) {
	bad := `import asyncio, requests, time

def process(items=[], cfg={}):
    r = requests.get("https://api.service.internal/items")
    f = open("data.txt")
    data = f.read()
    try:
        risky()
    except:
        pass
    try:
        risky2()
    except Exception:
        pass
    for uid in items:
        session.query(User).filter_by(id=uid).first()
    return data, r

async def fetch_async(url):
    time.sleep(1)
    return requests.get(url, timeout=5)
`
	f := analyzePy(t, "app/worker.py", bad)
	for _, id := range []string{"AOG-PY-001", "AOG-PY-002", "AOG-PY-003", "AOG-PY-004", "AOG-PY-005", "AOG-PY-006"} {
		if !hasRule(f, id) {
			t.Errorf("expected rule %s to fire, got %+v", id, f)
		}
	}

	safe := `import asyncio, requests

def process_ok(items=None):
    if items is None:
        items = []
    r = requests.get("https://api.service.internal/items", timeout=10)
    with open("data.txt") as f:
        data = f.read()
    try:
        risky()
    except ValueError as exc:
        handle(exc)
    return data, r

async def fetch_ok():
    await asyncio.sleep(1)
`
	sf := analyzePy(t, "app/clean.py", safe)
	if len(sf) != 0 {
		t.Errorf("expected 0 findings on clean Python code, got %+v", sf)
	}
}

func TestPythonPerformanceAIAndConfig(t *testing.T) {
	bad := `import re

def build(lines):
    out = ""
    for line in lines:
        out += line
        pat = re.compile(r"\d+")
        if pat.match(line):
            print("matched")
    dsn = "postgres://admin:pass@localhost:5432/app"
    placeholder = "your-api-key"
    # TODO implement retry logic
    raise NotImplementedError("todo")
`
	f := analyzePy(t, "app/builder.py", bad)
	for _, id := range []string{"AOG-PERF-001", "AOG-PERF-002", "AOG-AI-001", "AOG-AI-003", "AOG-AI-005", "AOG-CFG-003"} {
		if !hasRule(f, id) {
			t.Errorf("expected rule %s to fire, got %+v", id, f)
		}
	}

	// CLI print and @abstractmethod NotImplementedError must be exempt
	cliAndAbstract := `from abc import ABC, abstractmethod

class Repo(ABC):
    @abstractmethod
    def load(self):
        raise NotImplementedError()

if __name__ == "__main__":
    print("running cli")
`
	cf := analyzePy(t, "app/cli.py", cliAndAbstract)
	if len(cf) != 0 {
		t.Errorf("expected 0 findings for CLI print and @abstractmethod, got %+v", cf)
	}
}

func TestPythonTestIntegrityASTAndDiff(t *testing.T) {
	// AST checks: AOG-TST-005 & AOG-TST-007
	badTest := `def test_trivial():
    x = 42
    assert True
    assert x == x
    try:
        assert x == 99
    except Exception:
        pass
`
	f := analyzePy(t, "tests/test_orders.py", badTest)
	if !hasRule(f, "AOG-TST-005") {
		t.Errorf("expected AOG-TST-005, got %+v", f)
	}
	if !hasRule(f, "AOG-TST-007") {
		t.Errorf("expected AOG-TST-007, got %+v", f)
	}

	// Diff checks: AOG-TST-001 (removed), AOG-TST-002 (skip), AOG-TST-003 (lost assertion), AOG-TST-006 (emptied)
	base := `def test_keep():
    assert 1 == 1
    assert 2 == 2

def test_removed():
    assert compute() == 10

def test_emptied():
    assert compute() == 20

def test_disabled():
    assert compute() == 30
`
	cur := `import pytest

def test_keep():
    assert 1 == 1

def test_emptied():
    pass

@pytest.mark.skip(reason="flaky")
def test_disabled():
    assert compute() == 30
`
	an := NewAnalyzer()
	df, err := an.AnalyzeDiff(context.Background(), lang.FileContext{
		RelPath:  "tests/test_orders.py",
		Baseline: []byte(base),
		Content:  []byte(cur),
		IsTest:   true,
	})
	if err != nil {
		t.Fatalf("AnalyzeDiff error: %v", err)
	}
	for _, id := range []string{"AOG-TST-001", "AOG-TST-002", "AOG-TST-003", "AOG-TST-006"} {
		if !hasRule(df, id) {
			t.Errorf("expected diff rule %s, got %+v", id, df)
		}
	}

	// Deleted test file -> AOG-TST-008
	delF, err := an.AnalyzeDiff(context.Background(), lang.FileContext{
		RelPath:  "tests/test_orders.py",
		Baseline: []byte(base),
		Deleted:  true,
		IsTest:   true,
	})
	if err != nil || !hasRule(delF, "AOG-TST-008") {
		t.Errorf("expected AOG-TST-008 on deleted test file, got %+v (err=%v)", delF, err)
	}

	// Pytest config skipping tests -> AOG-TST-009
	skipCfg, err := an.AnalyzeDiff(context.Background(), lang.FileContext{
		RelPath:  "pyproject.toml",
		Baseline: []byte("[tool.pytest.ini_options]\naddopts = '-q'\n"),
		Content:  []byte("[tool.pytest.ini_options]\naddopts = '-q --ignore=tests'\n"),
	})
	if err != nil || !hasRule(skipCfg, "AOG-TST-009") {
		t.Errorf("expected AOG-TST-009 on pytest --ignore=tests, got %+v (err=%v)", skipCfg, err)
	}
}

func TestPythonBuildParsersAndAffectedTests(t *testing.T) {
	// ParsePyCompileOutput
	pyCompileErr := `  File "C:\repo\app\broken.py", line 14
    def foo(
           ^
SyntaxError: '(' was never closed
`
	cf := ParsePyCompileOutput(pyCompileErr, `C:\repo`, "")
	if len(cf) != 1 || cf[0].RuleID != "AOG-COMP-001" || cf[0].Line != 14 {
		t.Fatalf("unexpected py_compile findings: %+v", cf)
	}

	// ParsePytestJUnitXML
	junitXML := `<?xml version="1.0" encoding="utf-8"?>
<testsuites>
  <testsuite name="pytest" tests="2" failures="1">
    <testcase classname="tests.test_calc" name="test_add" file="tests/test_calc.py" line="5">
      <failure message="assert 3 == 4">tests/test_calc.py:6: AssertionError</failure>
    </testcase>
    <testcase classname="tests.test_calc" name="test_ok" file="tests/test_calc.py" line="10"/>
  </testsuite>
</testsuites>`
	tf := ParsePytestJUnitXML([]byte(junitXML), "")
	if len(tf) != 1 || tf[0].RuleID != "AOG-TEST-001" || tf[0].File != "tests/test_calc.py" || tf[0].Line != 5 {
		t.Fatalf("unexpected pytest JUnit findings: %+v", tf)
	}

	// SelectAffectedPythonTests
	tmp := t.TempDir()
	_ = os.MkdirAll(filepath.Join(tmp, "app"), 0o755)
	_ = os.MkdirAll(filepath.Join(tmp, "tests"), 0o755)
	_ = os.WriteFile(filepath.Join(tmp, "app", "billing.py"), []byte("def calc(): return 1\n"), 0o644)
	_ = os.WriteFile(filepath.Join(tmp, "tests", "test_billing.py"), []byte("from app.billing import calc\ndef test_calc(): assert calc() == 1\n"), 0o644)
	_ = os.WriteFile(filepath.Join(tmp, "tests", "test_integration.py"), []byte("import app.billing\ndef test_int(): pass\n"), 0o644)
	_ = os.WriteFile(filepath.Join(tmp, "tests", "test_unrelated.py"), []byte("def test_other(): assert True\n"), 0o644)

	sel := SelectAffectedPythonTests(project.Stack{Kind: project.StackPython, AbsRoot: tmp}, []string{"app/billing.py"}, 20)
	if len(sel) != 2 || sel[0] != "tests/test_billing.py" || sel[1] != "tests/test_integration.py" {
		t.Fatalf("unexpected selected tests: %+v", sel)
	}
}

type fakeOSVClient struct {
	vulns map[string][]deps.Vulnerability
}

func (f fakeOSVClient) QueryBatch(_ context.Context, _ []deps.Dependency) (map[string][]deps.Vulnerability, error) {
	return f.vulns, nil
}

func TestPythonDepsParsersOSVAndRuff(t *testing.T) {
	// requirements.txt
	reqTxt := `# core deps
requests==2.25.0
Flask[async]==3.0.1 ; python_version >= "3.10"
-r base.txt
`
	rd := ParseRequirementsTxt([]byte(reqTxt))
	if len(rd) != 2 || rd[0].Name != "requests" || rd[0].Version != "2.25.0" || rd[0].Ecosystem != deps.EcosystemPyPI {
		t.Fatalf("unexpected requirements.txt parse: %+v", rd)
	}

	// pyproject.toml (PEP 621 + Poetry)
	pyproj := `[project]
name = "demo"
dependencies = [
  "fastapi==0.110.0",
  "pydantic==2.6.0",
]

[tool.poetry.dependencies]
python = "^3.11"
sqlalchemy = "==2.0.28"
urllib3 = { version = "==1.26.5", optional = true }
`
	pd := ParsePyprojectToml([]byte(pyproj))
	if len(pd) != 4 {
		t.Fatalf("expected 4 pyproject.toml deps (excluding python), got %+v", pd)
	}

	// DeepAnalyzer with mocked OSV returning vulnerability for requests@2.25.0
	tmp := t.TempDir()
	_ = os.WriteFile(filepath.Join(tmp, "requirements.txt"), []byte("requests==2.25.0\n"), 0o644)
	cfg := config.Default()
	da := &DeepAnalyzer{
		Client: fakeOSVClient{vulns: map[string][]deps.Vulnerability{
			"requests@2.25.0": {{ID: "GHSA-j8r2-6x86-q33q", Summary: "Proxy-Authorization leak", CVSS: 7.5, HasCVSS: true, Severity: model.SeverityMajor}},
		}},
	}
	df, _, err := da.Analyze(context.Background(), lang.DeepRequest{
		ProjectRoot:  tmp,
		ChangedFiles: []string{"requirements.txt"},
		Baselines:    map[string]string{"requirements.txt": ""},
		Config:       &cfg,
	})
	if err != nil {
		t.Fatalf("DeepAnalyzer error: %v", err)
	}
	if !hasRule(df, deps.RuleDepAdded) || !hasRule(df, deps.RuleDepVuln) {
		t.Errorf("expected AOG-DEP-001 and AOG-DEP-002, got %+v", df)
	}

	// ParseRuffJSON
	ruffJSON := `[{"code":"S608","message":"Possible SQL injection","filename":"app/db.py","location":{"row":12,"column":5}}]`
	rf := ParseRuffJSON([]byte(ruffJSON), tmp, "")
	if len(rf) != 1 || rf[0].RuleID != "RUFF:S608" || rf[0].Category != model.CategorySecurity || rf[0].Line != 12 {
		t.Fatalf("unexpected ruff findings: %+v", rf)
	}
}
