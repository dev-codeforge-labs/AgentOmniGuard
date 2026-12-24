package react

import (
	"context"
	"testing"

	"github.com/dev-codeforge-labs/agentomniguard/internal/config"
	"github.com/dev-codeforge-labs/agentomniguard/internal/lang"
	"github.com/dev-codeforge-labs/agentomniguard/internal/model"
)

func hasRule(findings []model.Finding, id string) bool {
	for _, f := range findings {
		if f.RuleID == id {
			return true
		}
	}
	return false
}

func analyzeReact(t *testing.T, relPath, src string) []model.Finding {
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

func TestReactRulesPositiveAndClean(t *testing.T) {
	bad := `import React, { useEffect, useState } from 'react';

export function BadComponent({ flag, html, items }: { flag: boolean; html: string; items: { id: string; name: string }[] }) {
  const [list, setList] = useState<string[]>([]);

  if (flag) {
    useState(0);
  }

  useEffect(() => {
    setInterval(() => console.log('tick'), 1000);
  }, []);

  useEffect(() => {
    fetch('/api/orders').then(r => r.json()).then(setList);
  }, []);

  function add(x: string) {
    list.push(x);
  }

  return (
    <div>
      <div dangerouslySetInnerHTML={{ __html: html }} />
      <a href="javascript:alert(1)">Click</a>
      {items.map((item, idx) => (
        <span key={idx}>{item.name}</span>
      ))}
    </div>
  );
}
`
	f := analyzeReact(t, "src/BadComponent.tsx", bad)
	for _, id := range []string{
		"AOG-REACT-001", "AOG-REACT-002", "AOG-REACT-003", "AOG-REACT-004",
		"AOG-REACT-005", "AOG-REACT-006", "AOG-REACT-007",
	} {
		if !hasRule(f, id) {
			t.Errorf("expected rule %s to fire, got %+v", id, f)
		}
	}

	clean := `import React, { useEffect, useState } from 'react';
import DOMPurify from 'dompurify';

export function CleanComponent({ html, items }: { html: string; items: { id: string; name: string }[] }) {
  const [list, setList] = useState<string[]>([]);

  useEffect(() => {
    const id = setInterval(() => {}, 1000);
    return () => clearInterval(id);
  }, []);

  useEffect(() => {
    const controller = new AbortController();
    fetch('/api/orders', { signal: controller.signal }).then(r => r.json()).then(setList);
    return () => controller.abort();
  }, []);

  function add(x: string) {
    setList(prev => [...prev, x]);
  }

  return (
    <div>
      <div dangerouslySetInnerHTML={{ __html: DOMPurify.sanitize(html) }} />
      <a href="https://example.org/docs">Docs</a>
      {items.map((item) => (
        <span key={item.id}>{item.name}</span>
      ))}
    </div>
  );
}
`
	cf := analyzeReact(t, "src/CleanComponent.tsx", clean)
	if len(cf) != 0 {
		t.Errorf("expected 0 findings on clean React component, got %+v", cf)
	}
}

func TestReactEmptyWaitFor(t *testing.T) {
	badTest := `import { render, waitFor } from '@testing-library/react';
it('renders', async () => {
  render(<App />);
  await waitFor(() => {});
});
`
	f := analyzeReact(t, "src/App.test.tsx", badTest)
	if !hasRule(f, "AOG-TST-005") {
		t.Errorf("expected AOG-TST-005 on empty waitFor(), got %+v", f)
	}
}
