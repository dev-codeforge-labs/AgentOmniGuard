package loop

import (
	"bufio"
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/dev-codeforge-labs/agentomniguard/internal/change"
	"github.com/dev-codeforge-labs/agentomniguard/internal/config"
	"github.com/dev-codeforge-labs/agentomniguard/internal/consult"
	"github.com/dev-codeforge-labs/agentomniguard/internal/gate"
	"github.com/dev-codeforge-labs/agentomniguard/internal/handoff"
	"github.com/dev-codeforge-labs/agentomniguard/internal/model"
	"github.com/dev-codeforge-labs/agentomniguard/internal/notify"
	"github.com/dev-codeforge-labs/agentomniguard/internal/project"
	"github.com/dev-codeforge-labs/agentomniguard/internal/state"
)

type escalationState struct {
	Version       int                        `json:"version"`
	NextRun       int64                      `json:"nextRun"`
	LatestHandoff time.Time                  `json:"latestHandoff,omitempty"`
	Episodes      map[model.GateKind]Episode `json:"episodes"`
}

// Guard persists session history and escalation state, injects solutions,
// writes handoffs on HALT, and triggers user notifications.
type Guard struct {
	Paths    state.Paths
	Config   *config.Config
	Notifier notify.Notifier
	Env      map[string]string
	Now      func() time.Time
}

// NewGuard constructs a LoopGuard for the given project paths and config.
func NewGuard(paths state.Paths, cfg *config.Config, notifier notify.Notifier, env map[string]string) *Guard {
	return &Guard{
		Paths:    paths,
		Config:   cfg,
		Notifier: notifier,
		Env:      env,
		Now:      time.Now,
	}
}

// Hook returns a gate.LoopHook suitable for PostEditGate and EndOfTurnGate.
func (g *Guard) Hook() gate.LoopHook {
	return func(res model.GateResult, event model.HookEvent, touched map[string]string) model.GateResult {
		return g.Apply(context.Background(), res, event, touched)
	}
}

// Apply evaluates stagnation, updates persisted history/escalation, picks up
// pending solutions, and escalates to HINT / CONSULT / HALT as required.
func (g *Guard) Apply(ctx context.Context, res model.GateResult, event model.HookEvent, touched map[string]string) model.GateResult {
	lockPath := filepath.Join(g.Paths.SessionDir(event.SessionID), ".loop.lock")
	lock, err := change.AcquireLock(lockPath, change.DefaultLockTimeout)
	if err != nil {
		return res // fail-open: proceed without updating loop state
	}
	defer lock.Release()

	st := g.loadEscalation(event.SessionID)
	st.NextRun++
	runNum := st.NextRun
	now := g.now()

	// Check for a newly arrived second-opinion solution (auto-consult or manual AI_SOLUTION.md).
	if sol, ok := handoff.PickupSolution(g.Paths, event.SessionID, st.LatestHandoff); ok {
		res.Solution = sol
		if ep, has := st.Episodes[event.Gate]; has && ep.Active {
			st.Episodes[event.Gate] = SolutionConsumed(ep, runNum)
		}
	}

	blocked := res.Verdict == model.VerdictBlock || res.Verdict == model.VerdictHalt
	sig, fps := BlockingSignature(res.Blocking)

	fileHashes := make(map[string]string, len(touched))
	for rel, abs := range touched {
		fileHashes[rel] = gate.HashFile(abs)
	}

	record := RunRecord{
		Run:               runNum,
		Timestamp:         now,
		Gate:              event.Gate,
		Blocked:           blocked,
		BlockingSignature: sig,
		BlockingCount:     len(res.Blocking),
		Fingerprints:      fps,
		FileHashes:        fileHashes,
		StopHookActive:    event.StopHookActive,
	}

	earlier := g.loadHistory(event.SessionID, event.Gate)
	g.appendHistory(event.SessionID, record)

	ep := st.Episodes[event.Gate]
	settings := SettingsFromConfig(g.Config)

	consultAvail := false
	if g.Config != nil && g.Config.Consult.Enabled {
		_, consultAvail = consult.SelectAgent(event.Agent, g.Config.Consult, g.Env, consult.IsWindows())
	}

	dec := Step(ep, earlier, record, settings, consultAvail)
	st.Episodes[event.Gate] = dec.Next

	switch dec.Action {
	case ActionHint:
		res.Escalation = &model.Escalation{
			Level:    dec.Level,
			Detector: dec.Detector,
			Attempts: dec.Attempts,
			Guidance: StrategyHint(dec.Detector, dec.Attempts, res.Blocking),
		}
	case ActionConsult:
		res.Escalation = &model.Escalation{
			Level:    dec.Level,
			Detector: dec.Detector,
			Attempts: dec.Attempts,
			Guidance: "A second opinion has been requested in the background. Wait or try a genuinely different approach rather than repeating the same edit.",
		}
	case ActionHalt:
		repo, _ := project.Detect(g.Paths.ProjectRoot())
		handoffPath, _ := handoff.BuildAndWrite(handoff.Request{
			Paths:          g.Paths,
			Config:         g.Config,
			SessionID:      event.SessionID,
			AgentName:      event.Agent.DisplayName(),
			Gate:           event.Gate,
			Detector:       dec.Detector,
			Attempts:       dec.Attempts,
			Blocking:       res.Blocking,
			TouchedFiles:   touched,
			TranscriptPath: event.TranscriptPath,
			Repo:           repo,
			Now:            now,
		})
		st.LatestHandoff = now
		res.Verdict = model.VerdictHalt
		res.Escalation = &model.Escalation{
			Level:       3,
			Detector:    dec.Detector,
			Attempts:    dec.Attempts,
			HandoffPath: handoffPath,
		}
		if g.Notifier != nil {
			headline := "repeated blocking findings"
			if len(res.Blocking) > 0 {
				headline = res.Blocking[0].RuleID + " " + res.Blocking[0].Title
			}
			msg := fmt.Sprintf("AgentOmniGuard halted %s in %s: %s. Handoff: %s",
				event.Agent.DisplayName(), filepath.Base(g.Paths.ProjectRoot()), headline, filepath.ToSlash(handoffPath))
			g.Notifier.Send(ctx, notify.Event{Title: "AgentOmniGuard HALT", Message: msg})
		}
	}

	g.saveEscalation(event.SessionID, st)
	return res
}

func (g *Guard) escalationFile(sessionID string) string {
	return filepath.Join(g.Paths.SessionDir(sessionID), "escalation.json")
}

func (g *Guard) historyFile(sessionID string) string {
	return filepath.Join(g.Paths.SessionDir(sessionID), "history.jsonl")
}

func (g *Guard) loadEscalation(sessionID string) escalationState {
	data, err := os.ReadFile(g.escalationFile(sessionID))
	if err != nil {
		return escalationState{Version: 1, Episodes: map[model.GateKind]Episode{}}
	}
	var st escalationState
	if json.Unmarshal(data, &st) != nil || st.Episodes == nil {
		return escalationState{Version: 1, Episodes: map[model.GateKind]Episode{}}
	}
	return st
}

func (g *Guard) saveEscalation(sessionID string, st escalationState) {
	if st.Version == 0 {
		st.Version = 1
	}
	data, err := json.MarshalIndent(st, "", "  ")
	if err != nil {
		return
	}
	_ = os.MkdirAll(filepath.Dir(g.escalationFile(sessionID)), 0o755)
	_ = os.WriteFile(g.escalationFile(sessionID), append(data, '\n'), 0o644)
}

func (g *Guard) loadHistory(sessionID string, gateKind model.GateKind) []RunRecord {
	f, err := os.Open(g.historyFile(sessionID))
	if err != nil {
		return nil
	}
	defer func() { _ = f.Close() }()

	var out []RunRecord
	scanner := bufio.NewScanner(f)
	scanner.Buffer(make([]byte, 64*1024), 2*1024*1024)
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if line == "" {
			continue
		}
		var rec RunRecord
		if json.Unmarshal([]byte(line), &rec) == nil && rec.Gate == gateKind {
			out = append(out, rec)
		}
	}
	return out
}

func (g *Guard) appendHistory(sessionID string, rec RunRecord) {
	p := g.historyFile(sessionID)
	_ = os.MkdirAll(filepath.Dir(p), 0o755)
	data, err := json.Marshal(rec)
	if err != nil {
		return
	}
	f, err := os.OpenFile(p, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o644)
	if err != nil {
		return
	}
	defer func() { _ = f.Close() }()
	_, _ = f.Write(append(data, '\n'))
}

func (g *Guard) now() time.Time {
	if g.Now != nil {
		return g.Now().UTC()
	}
	return time.Now().UTC()
}
