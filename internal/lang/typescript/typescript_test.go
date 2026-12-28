package typescript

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

func analyzeTS(t *testing.T, relPath, src string) []model.Finding {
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

func TestTypeScriptSecurityRules(t *testing.T) {
	bad := `import { exec, spawn } from 'child_process';
import crypto from 'crypto';
import https from 'https';

export async function danger(db: any, userId: string, arg: string, el: HTMLElement, apiSecret: string) {
  await db.query(` + "`SELECT * FROM users WHERE id = ${userId}`" + `);
  exec(` + "`ls ${arg}`" + `);
  spawn('sh', ['-c', arg], { shell: true });
  eval(arg);
  const fn = new Function('return ' + arg);
  el.innerHTML = arg;
  document.write(arg);
  crypto.createHash('md5').update('pw').digest('hex');
  const agent = new https.Agent({ rejectUnauthorized: false });
  const aws = "AKIAIOSFODNN7EXAMPLE";
  logger.info("auth failed", apiSecret);
  return { fn, agent, aws };
}
`
	f := analyzeTS(t, "src/service.ts", bad)
	for _, id := range []string{"AOG-SEC-001", "AOG-SEC-002", "AOG-SEC-003", "AOG-SEC-005", "AOG-SEC-007", "AOG-SEC-008", "AOG-SEC-010", "AOG-TS-004"} {
		if !hasRule(f, id) {
			t.Errorf("expected rule %s to fire, got %+v", id, f)
		}
	}

	safe := `import { execFile } from 'child_process';
import crypto from 'crypto';

export async function safeOps(db: DbClient, userId: string, el: HTMLElement) {
  await db.query('SELECT * FROM users WHERE id = $1', [userId]);
  execFile('ls', ['-la']);
  el.textContent = userId;
  const h = crypto.createHash('sha256').update(userId).digest('hex');
  logger.info('request completed', userId);
  return h;
}
`
	sf := analyzeTS(t, "src/safe.ts", safe)
	if len(sf) != 0 {
		t.Errorf("expected 0 findings on safe TS code, got %+v", sf)
	}
}

func TestTypeScriptReliabilityResilienceAndAI(t *testing.T) {
	bad := `import axios from 'axios';

export async function work(items: string[], raw: unknown) {
  const res = await fetch('https://api.service.internal/items');
  axios.get('https://api.service.internal/ping');
  try {
    await res.json();
  } catch (e) {}
  Promise.resolve().catch(() => {});
  // @ts-ignore
  const casted = raw as any;
  for (const item of items) {
    const re = new RegExp(item);
    console.log(re);
  }
  const dsn = 'postgres://admin:pass@localhost:5432/app';
  const ph = 'your-api-key';
  // TODO implement retry
  throw new Error('Not implemented');
}
`
	f := analyzeTS(t, "src/worker.ts", bad)
	for _, id := range []string{
		"AOG-TS-001", "AOG-TS-002", "AOG-TS-003", "AOG-TS-005", "AOG-TS-006",
		"AOG-PERF-002", "AOG-AI-001", "AOG-AI-003", "AOG-AI-005", "AOG-CFG-003",
	} {
		if !hasRule(f, id) {
			t.Errorf("expected rule %s to fire, got %+v", id, f)
		}
	}

	clean := `import axios from 'axios';

export async function cleanWork(url: string) {
  const res = await fetch(url, { signal: AbortSignal.timeout(5000) });
  const data = await axios.get(url, { timeout: 5000 });
  // @ts-ignore -- third-party SDK lacks generic overloads in v1
  return { res, data };
}
`
	cf := analyzeTS(t, "src/clean.ts", clean)
	if len(cf) != 0 {
		t.Errorf("expected 0 findings on clean TS code, got %+v", cf)
	}
}

func TestTypeScriptTestIntegrityASTAndDiff(t *testing.T) {
	badTest := `describe('math', () => {
  it('trivial', () => {
    const x = 42;
    expect(true).toBe(true);
    expect(x).toEqual(x);
    try {
      expect(x).toBe(99);
    } catch (e) {}
  });
});
`
	f := analyzeTS(t, "src/math.test.ts", badTest)
	if !hasRule(f, "AOG-TST-005") || !hasRule(f, "AOG-TST-007") {
		t.Errorf("expected AOG-TST-005 and AOG-TST-007, got %+v", f)
	}

	base := `describe('orders', () => {
  it('keeps assertions', () => {
    expect(1).toBe(1);
    expect(2).toBe(2);
  });
  it('removed case', () => {
    expect(3).toBe(3);
  });
  it('emptied case', () => {
    expect(4).toBe(4);
  });
  it('skipped case', () => {
    expect(5).toBe(5);
  });
});
`
	cur := `describe('orders', () => {
  it('keeps assertions', () => {
    expect(1).toBe(1);
  });
  it('emptied case', () => {});
  it.skip('skipped case', () => {
    expect(5).toBe(5);
  });
});
`
	an := NewAnalyzer()
	df, err := an.AnalyzeDiff(context.Background(), lang.FileContext{
		RelPath:  "src/orders.test.ts",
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
		RelPath:  "src/orders.test.ts",
		Baseline: []byte(base),
		Deleted:  true,
		IsTest:   true,
	})
	if err != nil || !hasRule(delF, "AOG-TST-008") {
		t.Errorf("expected AOG-TST-008 on deleted test file, got %+v (err=%v)", delF, err)
	}

	// package.json replacing test script with echo -> AOG-TST-009
	skipPkg, err := an.AnalyzeDiff(context.Background(), lang.FileContext{
		RelPath:  "package.json",
		Baseline: []byte(`{"scripts":{"test":"vitest run"}}`),
		Content:  []byte(`{"scripts":{"test":"echo ok"}}`),
	})
	if err != nil || !hasRule(skipPkg, "AOG-TST-009") {
		t.Errorf("expected AOG-TST-009 on no-op test script, got %+v (err=%v)", skipPkg, err)
	}
}

func TestTscVitestJestParsersAndAffectedSelection(t *testing.T) {
	tscOut := `src/app.ts(14,9): error TS2322: Type 'string' is not assignable to type 'number'.
src/util.ts(3,1): error TS2304: Cannot find name 'foo'.
`
	tf := ParseTscOutput(tscOut, "", "")
	if len(tf) != 2 || tf[0].RuleID != "AOG-COMP-001" || tf[0].Line != 14 || tf[0].Column != 9 {
		t.Fatalf("unexpected tsc findings: %+v", tf)
	}

	vitestJSON := `{
  "testResults": [{
    "name": "/repo/src/calc.test.ts",
    "status": "failed",
    "assertionResults": [{
      "fullName": "calc adds numbers",
      "status": "failed",
      "failureMessages": ["AssertionError: expected 3 to be 4"],
      "location": {"line": 8, "column": 5}
    }]
  }]
}`
	vf := ParseVitestJestJSON([]byte(vitestJSON), "/repo", "", "vitest")
	if len(vf) != 1 || vf[0].RuleID != "AOG-TEST-001" || vf[0].Line != 8 {
		t.Fatalf("unexpected vitest findings: %+v", vf)
	}

	tmp := t.TempDir()
	_ = os.MkdirAll(filepath.Join(tmp, "src"), 0o755)
	_ = os.WriteFile(filepath.Join(tmp, "src", "cart.ts"), []byte("export const total = () => 1;\n"), 0o644)
	_ = os.WriteFile(filepath.Join(tmp, "src", "cart.test.ts"), []byte("import { total } from './cart';\n"), 0o644)
	_ = os.WriteFile(filepath.Join(tmp, "src", "other.test.ts"), []byte("it('x', () => {});\n"), 0o644)

	sel := SelectAffectedTSTests(project.Stack{Kind: project.StackTypeScript, AbsRoot: tmp}, []string{"src/cart.ts"}, 20)
	if len(sel) != 1 || sel[0] != "src/cart.test.ts" {
		t.Fatalf("unexpected affected TS tests: %+v", sel)
	}
}

type fakeOSVClient struct {
	vulns map[string][]deps.Vulnerability
}

func (f fakeOSVClient) QueryBatch(_ context.Context, _ []deps.Dependency) (map[string][]deps.Vulnerability, error) {
	return f.vulns, nil
}

func TestPackageJSONParserOSVAndESLint(t *testing.T) {
	pkg := `{
  "name": "web",
  "dependencies": {
    "lodash": "^4.17.15",
    "axios": "1.6.8"
  },
  "devDependencies": {
    "vitest": "*"
  }
}`
	parsed := ParsePackageJSON([]byte(pkg))
	if len(parsed) != 3 || parsed[0].Ecosystem != deps.EcosystemNPM {
		t.Fatalf("unexpected package.json parse: %+v", parsed)
	}

	tmp := t.TempDir()
	_ = os.WriteFile(filepath.Join(tmp, "package.json"), []byte(pkg), 0o644)
	cfg := config.Default()
	da := &DeepAnalyzer{
		Client: fakeOSVClient{vulns: map[string][]deps.Vulnerability{
			"lodash@4.17.15": {{ID: "GHSA-p6mc-m468-83gw", Summary: "Prototype Pollution", CVSS: 7.4, HasCVSS: true, Severity: model.SeverityMajor}},
		}},
	}
	df, _, err := da.Analyze(context.Background(), lang.DeepRequest{
		ProjectRoot:  tmp,
		ChangedFiles: []string{"package.json"},
		Baselines:    map[string]string{"package.json": `{"dependencies":{"axios":"1.6.8"}}`},
		Config:       &cfg,
	})
	if err != nil {
		t.Fatalf("DeepAnalyzer error: %v", err)
	}
	if !hasRule(df, deps.RuleDepAdded) || !hasRule(df, deps.RuleDepVuln) || !hasRule(df, deps.RuleDepUnpinned) {
		t.Errorf("expected AOG-DEP-001, AOG-DEP-002, and AOG-DEP-004, got %+v", df)
	}

	eslintJSON := `[{"filePath":"src/a.ts","messages":[{"ruleId":"no-eval","severity":2,"message":"eval can be harmful.","line":5,"column":3}]}]`
	ef := ParseESLintJSON([]byte(eslintJSON), tmp, "")
	if len(ef) != 1 || ef[0].RuleID != "ESLINT:no-eval" || ef[0].Line != 5 {
		t.Fatalf("unexpected eslint findings: %+v", ef)
	}
}

func TestPackageJSONRangesAreKept(t *testing.T) {
	want := map[string][2]string{"caret": {"1.2.3", "^1.2.3"}, "tilde": {"1.2.3", "~1.2.3"}, "exact": {"1.2.3", ""}, "local": {"", ""}}
	for _, d := range ParsePackageJSON([]byte(`{"dependencies":{"caret":"^1.2.3","tilde":"~1.2.3","exact":"1.2.3","local":"workspace:^1.0.0"}}`)) {
		if w := want[d.Name]; d.Version != w[0] || d.Range != w[1] {
			t.Errorf("%s: version %q, range %q, want %v", d.Name, d.Version, d.Range, w)
		}
	}
}

func TestFailedJSTestIsLocatedFromItsStackTrace(t *testing.T) {
	const trace = "AssertionError: expected -1 to be 5\\n    at helper (/repo/svc/src/util.ts:9:1)\\n    at "
	for _, frame := range []string{"/repo/svc/src/a.test.ts:5:21", "Object.<anonymous> (/repo/svc/src/a.test.ts:5:21)", "file:///repo/svc/src/a.test.ts:5:21"} {
		data := `{"testResults":[{"name":"/repo/svc/src/a.test.ts","status":"failed","assertionResults":[{"status":"failed","title":"adds","failureMessages":["` + trace + frame + `"]}]}]}`
		f := ParseVitestJestJSON([]byte(data), "/repo/svc", "svc", "vitest")
		if len(f) != 1 || f[0].File != "svc/src/a.test.ts" || f[0].Line != 5 || f[0].Column != 21 {
			t.Errorf("%s: got %+v", frame, f)
		}
	}
}
