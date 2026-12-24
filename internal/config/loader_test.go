package config

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestLoadDefaults(t *testing.T) {
	loaded, err := Load(Sources{})
	if err != nil {
		t.Fatalf("Load defaults: %v", err)
	}
	if len(loaded.Warnings) != 0 {
		t.Errorf("unexpected warnings: %v", loaded.Warnings)
	}
	cfg := loaded.Config
	if cfg.FastGate.BudgetMillis != 3000 {
		t.Errorf("FastGate.BudgetMillis = %d, want 3000", cfg.FastGate.BudgetMillis)
	}
	if cfg.FullGate.BudgetSeconds != 540 {
		t.Errorf("FullGate.BudgetSeconds = %d, want 540", cfg.FullGate.BudgetSeconds)
	}
	if !cfg.Report.ASCII {
		t.Error("expected Report.ASCII default true")
	}
	if len(cfg.Languages.Enabled) != 8 {
		t.Errorf("expected 8 enabled languages by default, got %v", cfg.Languages.Enabled)
	}
}

func TestLoadPrecedenceAndEnvOverrides(t *testing.T) {
	dir := t.TempDir()
	userFile := filepath.Join(dir, "user.yml")
	projFile := filepath.Join(dir, "project.yml")

	if err := os.WriteFile(userFile, []byte("fastGate:\n  budgetMillis: 4000\nreport:\n  ascii: false\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(projFile, []byte("fastGate:\n  budgetMillis: 5000\nrules:\n  AOG-PERF-005:\n    enabled: false\nunknownTop: true\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	loaded, err := Load(Sources{
		UserFile:    userFile,
		ProjectFile: projFile,
		Env: map[string]string{
			"AGENTOMNIGUARD_FASTGATE_BUDGETMILLIS":    "6500",
			"AGENTOMNIGUARD_DEPS_OSV_TIMEOUTSECONDS":  "9",
			"AGENTOMNIGUARD_DISABLED":                 "1", // ignored by config loader
		},
	})
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	cfg := loaded.Config
	if cfg.FastGate.BudgetMillis != 6500 {
		t.Errorf("FastGate.BudgetMillis = %d, want 6500 (env wins)", cfg.FastGate.BudgetMillis)
	}
	if cfg.Report.ASCII {
		t.Error("Report.ASCII should remain false from user config")
	}
	if cfg.Deps.OSV.TimeoutSeconds != 9 {
		t.Errorf("Deps.OSV.TimeoutSeconds = %d, want 9", cfg.Deps.OSV.TimeoutSeconds)
	}
	ov, ok := cfg.Rules["AOG-PERF-005"]
	if !ok || ov.Enabled == nil || *ov.Enabled {
		t.Errorf("expected AOG-PERF-005 disabled, got %+v", ov)
	}
	if len(loaded.Warnings) != 1 || !strings.Contains(loaded.Warnings[0], "unknownTop") {
		t.Errorf("expected 1 unknown key warning for unknownTop, got %v", loaded.Warnings)
	}
}

func TestLoadValidationReportsAllErrors(t *testing.T) {
	dir := t.TempDir()
	projFile := filepath.Join(dir, "bad.yml")
	if err := os.WriteFile(projFile, []byte("fastGate:\n  budgetMillis: -1\n  compileErrors: nope\ntests:\n  scope: invalid\nrules:\n  AOG-SEC-001:\n    severity: BOGUS\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	_, err := Load(Sources{ProjectFile: projFile})
	if err == nil {
		t.Fatal("expected validation error, got nil")
	}
	msg := err.Error()
	for _, want := range []string{"fastGate.budgetMillis", "fastGate.compileErrors", "tests.scope", "rules.AOG-SEC-001.severity"} {
		if !strings.Contains(msg, want) {
			t.Errorf("expected error to mention %q, got:\n%s", want, msg)
		}
	}
}
