package loop

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/dev-codeforge-labs/agentomniguard/internal/config"
	"github.com/dev-codeforge-labs/agentomniguard/internal/model"
	"github.com/dev-codeforge-labs/agentomniguard/internal/notify"
	"github.com/dev-codeforge-labs/agentomniguard/internal/state"
)

func TestEscalationMachineTransitionTable(t *testing.T) {
	settings := Settings{
		RepeatThreshold:      3,
		OscillationWindow:    6,
		NoProgressWindow:     5,
		MaxBlockedRuns:       12,
		MaxConsecutiveBlocks: 3,
	}

	makeRun := func(num int64, gate model.GateKind, sig string, count int, hash string, stopActive bool) RunRecord {
		return RunRecord{
			Run:               num,
			Gate:              gate,
			Blocked:           sig != "",
			BlockingSignature: sig,
			BlockingCount:     count,
			Fingerprints:      []string{sig},
			FileHashes:        map[string]string{"a.go": hash},
			StopHookActive:    stopActive,
		}
	}

	// 1. Repeat x3 with changing file contents -> Level 1 HINT
	ep := NoneEpisode()
	var history []RunRecord
	for i, h := range []string{"h1", "h2", "h3"} {
		r := makeRun(int64(i+1), model.GatePostEdit, "sigA", 1, h, false)
		dec := Step(ep, history, r, settings, false)
		history = append(history, r)
		ep = dec.Next
		if i < 2 && dec.Level != 0 {
			t.Fatalf("run %d: expected level 0, got %d", i+1, dec.Level)
		}
		if i == 2 && (dec.Level != 1 || dec.Action != ActionHint || dec.Detector != DetectorRepeat) {
			t.Fatalf("run 3: expected level 1 HINT repeat, got %+v", dec)
		}
	}

	// 2. Oscillation (h2 repeated) at Level 1 with consultation disabled -> skips Level 2 straight to Level 3 HALT
	oscRun := makeRun(4, model.GatePostEdit, "sigA", 1, "h2", false)
	decOsc := Step(ep, history, oscRun, settings, false)
	if decOsc.Level != 3 || decOsc.Action != ActionHalt || decOsc.Detector != DetectorOscillation {
		t.Fatalf("oscillation without consult: expected HALT, got %+v", decOsc)
	}

	// 3. Same oscillation WITH consultation enabled -> Level 2 CONSULT; then consultationFailed -> HALT
	decConsult := Step(ep, history, oscRun, settings, true)
	if decConsult.Level != 2 || decConsult.Action != ActionConsult {
		t.Fatalf("oscillation with consult: expected level 2 CONSULT, got %+v", decConsult)
	}
	failedEp := ConsultationFailed(decConsult.Next)
	decAfterFail := Step(failedEp, append(history, oscRun), makeRun(5, model.GatePostEdit, "sigA", 1, "h5", false), settings, true)
	if decAfterFail.Level != 3 || decAfterFail.Action != ActionHalt || decAfterFail.Detector != DetectorConsultationFailed {
		t.Fatalf("after consultation failed: expected HALT, got %+v", decAfterFail)
	}

	// 4. SolutionConsumed resets level to 1
	resetEp := SolutionConsumed(decConsult.Next, 5)
	if resetEp.Level != 1 || resetEp.Consultation != ConsultNone {
		t.Fatalf("SolutionConsumed = %+v, want level 1 NONE", resetEp)
	}

	// 5. New disjoint signature resets episode to level 0
	decNew := Step(ep, history, makeRun(5, model.GatePostEdit, "sigNEW", 1, "h9", false), settings, false)
	if decNew.Level != 0 || decNew.Attempts != 1 {
		t.Fatalf("new signature should reset episode, got %+v", decNew)
	}

	// 6. Stop guard on END_OF_TURN with stop_hook_active and unchanged signature
	r1 := makeRun(1, model.GateEndOfTurn, "sigEOT", 2, "x1", false)
	d1 := Step(NoneEpisode(), nil, r1, settings, false)
	r2 := makeRun(2, model.GateEndOfTurn, "sigEOT", 2, "x2", true)
	d2 := Step(d1.Next, []RunRecord{r1}, r2, settings, false)
	if d2.Level != 1 || d2.Detector != DetectorStopGuard {
		t.Fatalf("stop-guard expected level 1, got %+v", d2)
	}
}

type recordingNotifier struct {
	events []notify.Event
}

func (r *recordingNotifier) Send(_ context.Context, ev notify.Event) {
	r.events = append(r.events, ev)
}

func TestLoopGuardPersistsAcrossCallsAndWritesHandoffOnHalt(t *testing.T) {
	root := t.TempDir()
	paths := state.NewPaths(root)
	_ = paths.EnsureLayout()
	cfg := config.Default()
	cfg.Loop.RepeatThreshold = 2
	cfg.Loop.MaxBlockedRuns = 5

	srcFile := filepath.Join(root, "app.go")
	notifier := &recordingNotifier{}
	guard := NewGuard(paths, &cfg, notifier, map[string]string{})

	event := model.HookEvent{Agent: model.AgentClaude, Gate: model.GatePostEdit, SessionID: "sess-halt", Cwd: root}
	blocking := []model.Finding{{
		RuleID: "AOG-SEC-001", Title: "SQL injection", Category: model.CategorySecurity,
		Severity: model.SeverityBlocker, File: "app.go", Line: 10, Message: "concat sql", Fingerprint: "fp-sql",
	}}

	// Run 1 & 2 (different contents) -> Level 1 HINT
	_ = os.WriteFile(srcFile, []byte("v1"), 0o644)
	r1 := guard.Apply(context.Background(), model.GateResult{Gate: model.GatePostEdit, Verdict: model.VerdictBlock, Blocking: blocking}, event, map[string]string{"app.go": srcFile})
	if r1.Verdict != model.VerdictBlock || r1.Escalation != nil {
		t.Fatalf("run 1 unexpected: %+v", r1)
	}

	_ = os.WriteFile(srcFile, []byte("v2"), 0o644)
	r2 := guard.Apply(context.Background(), model.GateResult{Gate: model.GatePostEdit, Verdict: model.VerdictBlock, Blocking: blocking}, event, map[string]string{"app.go": srcFile})
	if r2.Escalation == nil || r2.Escalation.Level != 1 || r2.Escalation.Guidance == "" {
		t.Fatalf("run 2 expected level 1 hint, got %+v", r2.Escalation)
	}

	// Run 3 oscillates back to v1 -> Level 3 HALT + AI_HANDOFF_CONTEXT.md + notification
	_ = os.WriteFile(srcFile, []byte("v1"), 0o644)
	r3 := guard.Apply(context.Background(), model.GateResult{Gate: model.GatePostEdit, Verdict: model.VerdictBlock, Blocking: blocking}, event, map[string]string{"app.go": srcFile})
	if r3.Verdict != model.VerdictHalt || r3.Escalation == nil || r3.Escalation.HandoffPath == "" {
		t.Fatalf("run 3 expected HALT with handoff, got %+v", r3)
	}
	if _, err := os.Stat(filepath.Join(root, "AI_HANDOFF_CONTEXT.md")); err != nil {
		t.Fatalf("expected AI_HANDOFF_CONTEXT.md in project root: %v", err)
	}
	if len(notifier.events) != 1 || !strings.Contains(notifier.events[0].Message, "halted") {
		t.Errorf("expected 1 halt notification, got %+v", notifier.events)
	}
}

func TestOscillationNeedsContentToComeBack(t *testing.T) {
	record := func(hashes ...string) RunRecord {
		files := map[string]string{}
		for i, h := range hashes {
			if h != "" {
				files[string(rune('a'+i))+".go"] = h
			}
		}
		return RunRecord{FileHashes: files}
	}
	cases := []struct {
		name string
		runs []RunRecord
		want bool
	}{
		{"one file improves, the other is untouched", []RunRecord{record("a1", "b"), record("a2", "b"), record("a3", "b")}, false},
		{"A -> B -> A", []RunRecord{record("a1", "b"), record("a2", "b"), record("a1", "b")}, true},
		{"came back earlier, now moving on", []RunRecord{record("a1", "b1"), record("a2", "b1"), record("a1", "b1"), record("a1", "b2")}, false},
		{"file absent from the runs in between", []RunRecord{record("a1", "b1"), record("", "b2"), record("a1", "b3")}, false},
	}
	for _, c := range cases {
		if got := isOscillation(c.runs, 6); got != c.want {
			t.Errorf("%s: isOscillation = %v, want %v", c.name, got, c.want)
		}
	}
}

func TestNoOpRetryIsStagnation(t *testing.T) {
	run := RunRecord{BlockingSignature: "s", FileHashes: map[string]string{"a.go": "h"}}
	other := RunRecord{BlockingSignature: "s2", FileHashes: run.FileHashes}
	if !isNoOpRetry([]RunRecord{run, run}) {
		t.Error("same content and same findings twice in a row is a no-op retry")
	}
	if isNoOpRetry([]RunRecord{run, other}) || isNoOpRetry([]RunRecord{run}) {
		t.Error("different findings, or a first run, are not a no-op retry")
	}
}

func TestConsultationThatCannotStartIsNotAnnounced(t *testing.T) {
	root := t.TempDir()
	paths := state.NewPaths(root)
	_ = paths.EnsureLayout()
	cfg := config.Default()
	cfg.Loop.RepeatThreshold = 2
	cfg.Consult.Enabled = true
	cfg.Consult.Commands = map[string]string{"gemini": "x"}
	src := filepath.Join(root, "app.go")
	blocking := []model.Finding{{RuleID: "AOG-SEC-001", Title: "SQL injection", Severity: model.SeverityBlocker, File: "app.go", Fingerprint: "fp"}}

	guard := NewGuard(paths, &cfg, nil, map[string]string{})
	starts := 0
	guard.Consult = func(ConsultRequest) error { starts++; return errors.New("cannot start") }
	apply := func(content string) model.GateResult {
		_ = os.WriteFile(src, []byte(content), 0o644)
		return guard.Apply(context.Background(), model.GateResult{Gate: model.GatePostEdit, Verdict: model.VerdictBlock, Blocking: blocking},
			model.HookEvent{Agent: model.AgentClaude, Gate: model.GatePostEdit, SessionID: "s", Cwd: root}, map[string]string{"app.go": src})
	}
	apply("1")
	apply("2")
	apply("3")
	res := apply("4")
	if starts != 1 || res.Escalation == nil || res.Escalation.Level != 2 {
		t.Fatalf("expected one attempt to consult at level 2, got %d and %+v", starts, res.Escalation)
	}
	if strings.Contains(res.Escalation.Guidance, "second opinion") {
		t.Errorf("the agent was told to wait for an answer that will not come: %s", res.Escalation.Guidance)
	}
	if res = apply("5"); res.Verdict != model.VerdictHalt {
		t.Errorf("expected HALT after the failed consultation, got %+v", res)
	}
}
