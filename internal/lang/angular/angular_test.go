package angular

import (
	"context"
	"os"
	"path/filepath"
	"testing"

	"github.com/dev-codeforge-labs/agentomniguard/internal/config"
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

func analyzeNg(t *testing.T, relPath, src string) []model.Finding {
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

func TestAngularTypeScriptAndTemplateRules(t *testing.T) {
	badComp := `import { Component } from '@angular/core';
import { HttpClient } from '@angular/common/http';
import { DomSanitizer } from '@angular/platform-browser';

@Component({
  selector: 'app-orders',
  template: ` + "`<div [innerHTML]=\"userHtml\"></div><li *ngFor=\"let item of items\">{{ item.name }}</li>`" + `
})
export class OrdersComponent {
  constructor(private http: HttpClient, private sanitizer: DomSanitizer, private bus$: any) {}

  ngOnInit() {
    this.bus$.subscribe((ev: any) => {
      this.other$.subscribe((x: any) => console.log(ev, x));
    });
    this.http.get('/api/orders').subscribe();
  }

  trust(raw: string) {
    return this.sanitizer.bypassSecurityTrustHtml(raw);
  }
}
`
	f := analyzeNg(t, "src/app/orders.component.ts", badComp)
	for _, id := range []string{"AOG-NG-001", "AOG-NG-002", "AOG-NG-003", "AOG-NG-004", "AOG-NG-005", "AOG-NG-006"} {
		if !hasRule(f, id) {
			t.Errorf("expected rule %s to fire on bad Angular component, got %+v", id, f)
		}
	}

	cleanComp := `import { Component, DestroyRef, inject } from '@angular/core';
import { HttpClient } from '@angular/common/http';
import { takeUntilDestroyed } from '@angular/core/rxjs-interop';
import { catchError, of, switchMap, timeout } from 'rxjs';

@Component({
  selector: 'app-orders',
  template: ` + "`<div>{{ title }}</div><li *ngFor=\"let item of items; trackBy: trackById\">{{ item.name }}</li>`" + `
})
export class CleanOrdersComponent {
  private destroyRef = inject(DestroyRef);
  constructor(private http: HttpClient, private bus$: any) {}

  ngOnInit() {
    this.bus$.pipe(
      switchMap((ev: any) => this.http.get('/api/orders/' + ev.id).pipe(timeout(5000), catchError(() => of(null)))),
      takeUntilDestroyed(this.destroyRef),
    ).subscribe();
  }
}
`
	cf := analyzeNg(t, "src/app/clean.component.ts", cleanComp)
	if len(cf) != 0 {
		t.Errorf("expected 0 findings on clean Angular component, got %+v", cf)
	}
}

func TestAngularHTMLTemplateFile(t *testing.T) {
	badHTML := `<section>
  <div [innerHTML]="rawComment"></div>
  <a href="javascript:alert(1)">Bad</a>
  <ul>
    <li *ngFor="let row of rows">{{ row.label }}</li>
  </ul>
</section>
`
	f := analyzeNg(t, "src/app/list.component.html", badHTML)
	if !hasRule(f, "AOG-NG-004") || !hasRule(f, "AOG-NG-006") {
		t.Errorf("expected AOG-NG-004 and AOG-NG-006 on HTML template, got %+v", f)
	}

	cleanHTML := `<section>
  <div>{{ comment }}</div>
  <ul>
    <li *ngFor="let row of rows; trackBy: trackRow">{{ row.label }}</li>
  </ul>
</section>
`
	cf := analyzeNg(t, "src/app/clean.component.html", cleanHTML)
	if len(cf) != 0 {
		t.Errorf("expected 0 findings on clean Angular HTML template, got %+v", cf)
	}
}

func TestAngularBuildTestParsersAndAffectedSpecs(t *testing.T) {
	ngBuildOut := `Error: src/app/orders.component.html:4:5 - error NG8001: 'app-unknown' is not a known element.
src/app/orders.component.ts(12,7): error TS2339: Property 'foo' does not exist on type 'OrdersComponent'.
`
	bf := ParseNgBuildOutput(ngBuildOut, "", "")
	if len(bf) != 2 || bf[0].RuleID != "AOG-COMP-001" || bf[0].Line != 4 || bf[1].Line != 12 {
		t.Fatalf("unexpected ng build findings: %+v", bf)
	}

	ngTestOut := `Chrome Headless 122.0.0.0: Executed 1 of 2 (1 FAILED)
OrdersComponent should render total FAILED
	Expected '0' to equal '42'.
	at UserContext.<anonymous> (src/app/orders.component.spec.ts:28:19)
TOTAL: 1 FAILED, 1 SUCCESS
`
	tf := ParseNgTestOutput(ngTestOut, "")
	if len(tf) != 1 || tf[0].RuleID != "AOG-TEST-001" || tf[0].File != "src/app/orders.component.spec.ts" || tf[0].Line != 28 {
		t.Fatalf("unexpected ng test findings: %+v", tf)
	}

	// SelectAffectedAngularTests maps HTML template edit -> sibling component spec
	tmp := t.TempDir()
	_ = os.MkdirAll(filepath.Join(tmp, "src", "app"), 0o755)
	_ = os.WriteFile(filepath.Join(tmp, "src", "app", "orders.component.html"), []byte("<div/>"), 0o644)
	_ = os.WriteFile(filepath.Join(tmp, "src", "app", "orders.component.spec.ts"), []byte("describe('Orders', () => {});"), 0o644)
	_ = os.WriteFile(filepath.Join(tmp, "src", "app", "other.component.spec.ts"), []byte("describe('Other', () => {});"), 0o644)

	sel := SelectAffectedAngularTests(project.Stack{Kind: project.StackAngular, AbsRoot: tmp}, []string{"src/app/orders.component.html"}, 20)
	if len(sel) != 1 || sel[0] != "src/app/orders.component.spec.ts" {
		t.Fatalf("unexpected affected Angular specs: %+v", sel)
	}
}

// testdata/esbuild-errors.txt is the untouched output of "ng build" with @angular/build 18.2, colors included.
func TestParseRealEsbuildOutput(t *testing.T) {
	data, err := os.ReadFile(filepath.Join("testdata", "esbuild-errors.txt"))
	if err != nil {
		t.Fatal(err)
	}
	got := ParseNgBuildOutput(string(data), "", "web")
	want := []struct {
		file      string
		line, col int
		msg       string
	}{
		{"web/src/app/app.html", 1, 1, "NG8001: 'app-foo' is not a known element:"},
		{"web/src/app/app.html", 2, 7, "NG9: Property 'missing' does not exist on type 'App'."},
		{"web/src/app/app.ts", 4, 3, "TS2322: Type 'string' is not assignable to type 'number'."},
		{"web/src/app/app.ts", 5, 3, "TS2322: Type 'number' is not assignable to type 'string'."},
		{"web/src/main.ts", 3, 19, "TS2307: Cannot find module './nope' or its corresponding type declarations."},
	}
	if len(got) != len(want) {
		t.Fatalf("got %d errors, want %d: %+v", len(got), len(want), got)
	}
	for i, w := range want {
		if g := got[i]; g.File != w.file || g.Line != w.line || g.Column != w.col || g.Message != w.msg {
			t.Errorf("error %d = %s:%d:%d %q, want %+v", i, g.File, g.Line, g.Column, g.Message, w)
		}
	}
}

func TestParseEsbuildWarningsAndErrorsWithoutLocation(t *testing.T) {
	out := "\u25b2 [WARNING] NG8113: unused import [plugin angular-compiler]\r\n\r\n    src/a.ts:1:2:\r\n\r\n" +
		"\u2718 [ERROR] Could not resolve \"./styles.css\"\r\n\r\n\u2718 [ERROR] Could not resolve \"./x\"\r\n\r\n    src/my app/b.ts:7:8:\r\n"
	got := ParseNgBuildOutput(out, "", "")
	if len(got) != 2 || got[0].File != "angular.json" || got[1].File != "src/my app/b.ts" || got[1].Line != 7 {
		t.Errorf("got %+v", got)
	}
}

func TestValidTemplatesAreNotSyntaxErrors(t *testing.T) {
	for _, tpl := range []string{
		"<tr mat-row *matRowDef=\"let row; columns: columnIds();\"></tr>\n",
		"<p>{{ 'title' | transloco: { n: count() } }}</p>\n",
		"@if (user(); as u) {\n<b [class.on]=\"u.age > 3 && !u.off\">{{ u.name ?? '-' }}</b>\n} @else {\n<i>none</i>\n}\n",
		"<app-x (saved)=\"items.set([...items(), $event]); close()\" />\n",
	} {
		if f := analyzeNg(t, "src/app/a.component.html", tpl); len(f) != 0 {
			t.Errorf("valid template reported: %+v\n%s", f, tpl)
		}
	}
}
