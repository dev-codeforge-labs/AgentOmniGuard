package syntax

import (
	"testing"
)

func TestAllBundledGrammarsParseValidAndDetectErrors(t *testing.T) {
	cases := []struct {
		lang  Language
		valid string
		bad   string
	}{
		{
			lang:  LangJava,
			valid: "package demo;\npublic class App { int run() { return 42; } }\n",
			bad:   "public class App { int run( { return ; }\n",
		},
		{
			lang:  LangCSharp,
			valid: "namespace Demo { public class App { public int Run() => 42; } }\n",
			bad:   "namespace Demo { public class App { public int Run( => ; } }\n",
		},
		{
			lang:  LangPython,
			valid: "def run(x):\n    return x + 1\n",
			bad:   "def run(x:\n    return\n",
		},
		{
			lang:  LangRust,
			valid: "fn main() { let x: i32 = 42; println!(\"{}\", x); }\n",
			bad:   "fn main( { let x = ; }\n",
		},
		{
			lang:  LangTypeScript,
			valid: "export function add(a: number, b: number): number { return a + b; }\n",
			bad:   "export function add(a: number { return a + ; }\n",
		},
		{
			lang:  LangTSX,
			valid: "export const App = () => <div className=\"ok\">Hello</div>;\n",
			bad:   "export const App = () => <div className=>Hello</;\n",
		},
		{
			lang:  LangJavaScript,
			valid: "export function greet(name) { return `hi ${name}`; }\n",
			bad:   "export function greet( { return; }\n",
		},
		{
			lang:  LangAngular,
			valid: "<div *ngIf=\"ready\">{{ user.name }}</div>\n",
			bad:   "<div *ngIf=\"ready\">{{ user.name\n",
		},
		{
			lang:  LangHTML,
			valid: "<!doctype html><html><body><p>Hello</p></body></html>\n",
			bad:   "<html><body<p>broken",
		},
		{
			lang:  LangSQL,
			valid: "SELECT id, name FROM users WHERE active = 1;\n",
			bad:   "SELECT FROM WHERE === ;\n",
		},
	}

	for _, tc := range cases {
		t.Run(string(tc.lang), func(t *testing.T) {
			tree, err := Parse(tc.lang, []byte(tc.valid))
			if err != nil {
				t.Fatalf("Parse valid %s: %v", tc.lang, err)
			}
			defer tree.Close()
			if tree.Root() == nil {
				t.Fatalf("%s returned nil root", tc.lang)
			}
			if tree.HasError() {
				line, col, detail, _ := tree.FirstError()
				t.Errorf("valid %s unexpectedly had syntax error at %d:%d (%s)", tc.lang, line, col, detail)
			}

			badTree, err := Parse(tc.lang, []byte(tc.bad))
			if err != nil {
				t.Fatalf("Parse bad %s: %v", tc.lang, err)
			}
			defer badTree.Close()
			if !badTree.HasError() {
				t.Errorf("expected syntax error for bad %s snippet", tc.lang)
			}
			finding, ok := badTree.SyntaxFinding("sample." + string(tc.lang))
			if !ok || finding.RuleID != RuleSyntaxError || finding.Line <= 0 {
				t.Errorf("expected AOG-SYN-001 finding for bad %s, got ok=%v finding=%+v", tc.lang, ok, finding)
			}
		})
	}
}
