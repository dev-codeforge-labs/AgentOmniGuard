package python

import (
	"context"
	"strings"
	"testing"

	"github.com/dev-codeforge-labs/agentomniguard/internal/lang"
	"github.com/dev-codeforge-labs/agentomniguard/internal/model"
)

func analyzeSource(t *testing.T, source string) map[string]model.Finding {
	t.Helper()
	findings, err := NewAnalyzer().AnalyzeFile(context.Background(), lang.FileContext{RelPath: "app/a.py", Content: []byte(source)})
	if err != nil {
		t.Fatal(err)
	}
	byRule := make(map[string]model.Finding)
	for _, f := range findings {
		byRule[f.RuleID] = f
	}
	return byRule
}

// PEP 810, Python 3.15.
func TestLazyImportsAreValidPython(t *testing.T) {
	const imports = "lazy import json\nlazy from os import path\nimport re; lazy import requests\nif re:\n    lazy import csv\n"
	got := analyzeSource(t, imports+"\n\ndef f(u):\n    return requests.get(u)\n")
	if f, bad := got["AOG-SYN-001"]; bad {
		t.Fatalf("valid source reported: %s", f.Message)
	}
	// The rest of the file is still checked, and with the right lines.
	if f := got["AOG-PY-001"]; f.Line != 9 || !strings.Contains(f.Snippet, "requests.get") {
		t.Errorf("expected the call without timeout on line 9, got %+v", got)
	}
	if f, ok := analyzeSource(t, imports+"def f(:\n    pass\n")["AOG-SYN-001"]; !ok || f.Line != 6 {
		t.Errorf("a real syntax error must be reported on line 6, got %+v", f)
	}
	if _, ok := analyzeSource(t, "lazy imports json\n")["AOG-SYN-001"]; !ok {
		t.Error("only lazy import and lazy from are valid")
	}
}
