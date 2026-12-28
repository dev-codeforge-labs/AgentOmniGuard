package loop

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"sort"
	"strings"
	"time"

	"github.com/dev-codeforge-labs/agentomniguard/internal/config"
	"github.com/dev-codeforge-labs/agentomniguard/internal/model"
)

// Action is the escalation action chosen by EscalationMachine.Step.
type Action string

const (
	ActionNone    Action = "NONE"
	ActionHint    Action = "HINT"
	ActionConsult Action = "CONSULT"
	ActionHalt    Action = "HALT"
)

// ConsultationState tracks second-model consultation within an episode.
type ConsultationState string

const (
	ConsultNone      ConsultationState = "NONE"
	ConsultRequested ConsultationState = "REQUESTED"
	ConsultFailed    ConsultationState = "FAILED"
)

const (
	DetectorRepeat             = "repeat"
	DetectorOscillation        = "oscillation"
	DetectorNoProgress         = "no-progress"
	DetectorStopGuard          = "stop-guard"
	DetectorMaxBlockedRuns     = "max-blocked-runs"
	DetectorConsultationFailed = "consultation-failed"
)

// Settings holds the loop detection thresholds (from config.LoopConfig + fullGate.maxConsecutiveBlocks).
type Settings struct {
	RepeatThreshold      int
	OscillationWindow    int
	NoProgressWindow     int
	MaxBlockedRuns       int
	MaxConsecutiveBlocks int
	MaxSnapshots         int
}

// SettingsFromConfig builds loop Settings from AgentOmniGuard's Config.
func SettingsFromConfig(cfg *config.Config) Settings {
	if cfg == nil {
		d := config.Default()
		cfg = &d
	}
	return Settings{
		RepeatThreshold:      cfg.Loop.RepeatThreshold,
		OscillationWindow:    cfg.Loop.OscillationWindow,
		NoProgressWindow:     cfg.Loop.NoProgressWindow,
		MaxBlockedRuns:       cfg.Loop.MaxBlockedRuns,
		MaxConsecutiveBlocks: cfg.FullGate.MaxConsecutiveBlocks,
		MaxSnapshots:         cfg.Loop.MaxSnapshots,
	}
}

// Episode stores persisted escalation state for one GateKind.
type Episode struct {
	Active            bool              `json:"active"`
	Level             int               `json:"level"`
	Fingerprints      []string          `json:"fingerprints,omitempty"`
	BlockedRuns       int               `json:"blockedRuns"`
	StartRun          int64             `json:"startRun"`
	LastEscalationRun int64             `json:"lastEscalationRun"`
	LastDetector      string            `json:"lastDetector,omitempty"`
	Consultation      ConsultationState `json:"consultation"`
}

// NoneEpisode returns an inactive empty episode.
func NoneEpisode() Episode {
	return Episode{Consultation: ConsultNone}
}

// RunRecord is one line persisted in history.jsonl.
type RunRecord struct {
	Run               int64             `json:"run"`
	Timestamp         time.Time         `json:"ts"`
	Gate              model.GateKind    `json:"gate"`
	Blocked           bool              `json:"blocked"`
	BlockingSignature string            `json:"blockingSignature,omitempty"`
	BlockingCount     int               `json:"blockingCount"`
	Fingerprints      []string          `json:"fingerprints,omitempty"`
	FileHashes        map[string]string `json:"fileHashes,omitempty"`
	StopHookActive    bool              `json:"stopHookActive,omitempty"`
	SnapshotID        string            `json:"snapshotId,omitempty"`
}

// Decision is the pure output of Step.
type Decision struct {
	Next      Episode
	Level     int
	Action    Action
	Detector  string
	Attempts  int
	Escalated bool
}

// BlockingSignature computes a stable hash over the sorted unique blocking fingerprints.
func BlockingSignature(findings []model.Finding) (sig string, fps []string) {
	if len(findings) == 0 {
		return "", nil
	}
	seen := make(map[string]bool, len(findings))
	for _, f := range findings {
		fp := string(f.Fingerprint)
		if fp == "" {
			fp = f.RuleID + "|" + f.File + "|" + f.Message
		}
		if !seen[fp] {
			seen[fp] = true
			fps = append(fps, fp)
		}
	}
	sort.Strings(fps)
	sum := sha256.Sum256([]byte(strings.Join(fps, "\n")))
	return hex.EncodeToString(sum[:])[:16], fps
}

// Step implements the §13.3 escalation ladder as a pure function (no I/O, no clock).
func Step(ep Episode, earlierRuns []RunRecord, run RunRecord, settings Settings, consultationAvailable bool) Decision {
	if !run.Blocked || len(run.Fingerprints) == 0 {
		return Decision{Next: NoneEpisode(), Level: 0, Action: ActionNone}
	}

	cur := ep
	if !cur.Active || disjoint(cur.Fingerprints, run.Fingerprints) {
		cur = Episode{
			Active:            true,
			Level:             0,
			Fingerprints:      copySorted(run.Fingerprints),
			BlockedRuns:       0,
			StartRun:          run.Run,
			LastEscalationRun: run.Run - 1,
			Consultation:      ConsultNone,
		}
	}

	attempts := cur.BlockedRuns + 1

	if cur.Level == 2 && cur.Consultation == ConsultFailed {
		return haltDecision(attempts, DetectorConsultationFailed)
	}
	if settings.MaxBlockedRuns > 0 && attempts >= settings.MaxBlockedRuns {
		return haltDecision(attempts, DetectorMaxBlockedRuns)
	}

	win := episodeWindow(cur, earlierRuns, run)
	allEpRuns := episodeAllBlocked(cur, earlierRuns, run)
	fired := detectStagnation(win, allEpRuns, run, settings)

	level := cur.Level
	lastEsc := cur.LastEscalationRun
	detector := cur.LastDetector
	consult := cur.Consultation

	if fired != "" {
		level++
		if level > 3 {
			level = 3
		}
		if level == 2 && !consultationAvailable {
			level = 3
		}
		lastEsc = run.Run
		detector = fired
		if level == 2 {
			consult = ConsultRequested
		}
	}

	if level >= 3 {
		return haltDecision(attempts, detector)
	}

	next := Episode{
		Active:            true,
		Level:             level,
		Fingerprints:      copySorted(run.Fingerprints),
		BlockedRuns:       attempts,
		StartRun:          cur.StartRun,
		LastEscalationRun: lastEsc,
		LastDetector:      detector,
		Consultation:      consult,
	}
	action := ActionNone
	switch level {
	case 1:
		action = ActionHint
	case 2:
		action = ActionConsult
	}
	detOut := ""
	if level > 0 {
		detOut = detector
	}
	return Decision{
		Next:      next,
		Level:     level,
		Action:    action,
		Detector:  detOut,
		Attempts:  attempts,
		Escalated: fired != "",
	}
}

// SolutionConsumed resets level to 1 so the agent gets a fresh chance after receiving a second opinion.
func SolutionConsumed(ep Episode, runNum int64) Episode {
	ep.Level = 1
	ep.LastEscalationRun = runNum
	ep.Consultation = ConsultNone
	return ep
}

// ConsultationFailed records a failed/timed-out consultation so the next blocked run escalates to HALT.
func ConsultationFailed(ep Episode) Episode {
	ep.Consultation = ConsultFailed
	return ep
}

func haltDecision(attempts int, detector string) Decision {
	return Decision{
		Next:      NoneEpisode(),
		Level:     3,
		Action:    ActionHalt,
		Detector:  detector,
		Attempts:  attempts,
		Escalated: true,
	}
}

func episodeWindow(ep Episode, earlier []RunRecord, current RunRecord) []RunRecord {
	var win []RunRecord
	for _, r := range earlier {
		if r.Run >= ep.StartRun && r.Run > ep.LastEscalationRun && r.Blocked {
			win = append(win, r)
		}
	}
	win = append(win, current)
	return win
}

func episodeAllBlocked(ep Episode, earlier []RunRecord, current RunRecord) []RunRecord {
	var all []RunRecord
	for _, r := range earlier {
		if r.Run >= ep.StartRun && r.Blocked {
			all = append(all, r)
		}
	}
	all = append(all, current)
	return all
}

func detectStagnation(postEscWin, allEpRuns []RunRecord, run RunRecord, s Settings) string {
	if isRepeat(postEscWin, s.RepeatThreshold) || isNoOpRetry(allEpRuns) {
		return DetectorRepeat
	}
	if isOscillation(allEpRuns, s.OscillationWindow) {
		return DetectorOscillation
	}
	if isNoProgress(postEscWin, s.NoProgressWindow) {
		return DetectorNoProgress
	}
	if run.Gate == model.GateEndOfTurn && isStopGuard(postEscWin, run, s.MaxConsecutiveBlocks) {
		return DetectorStopGuard
	}
	return ""
}

// repeat: last threshold runs share identical BlockingSignature with file contents changing between runs.
func isRepeat(win []RunRecord, threshold int) bool {
	if threshold <= 1 || len(win) < threshold {
		return false
	}
	tail := win[len(win)-threshold:]
	sig := tail[0].BlockingSignature
	if sig == "" {
		return false
	}
	for i := 1; i < len(tail); i++ {
		if tail[i].BlockingSignature != sig {
			return false
		}
		if sameFileHashes(tail[i-1].FileHashes, tail[i].FileHashes) {
			return false
		}
	}
	return true
}

// no-op retry: the current run has the same file contents and the same findings as the previous one.
func isNoOpRetry(win []RunRecord) bool {
	if len(win) < 2 {
		return false
	}
	prev, cur := win[len(win)-2], win[len(win)-1]
	return len(cur.FileHashes) > 0 && cur.BlockingSignature != "" &&
		prev.BlockingSignature == cur.BlockingSignature && sameFileHashes(prev.FileHashes, cur.FileHashes)
}

// oscillation (A -> B -> A): the current run returns a file to content seen within oscillationWindow
// after it had held different content. A file that simply stays unchanged is not oscillating.
func isOscillation(win []RunRecord, windowSize int) bool {
	if windowSize <= 1 || len(win) < 2 {
		return false
	}
	start := len(win) - windowSize
	if start < 0 {
		start = 0
	}
	cur := win[len(win)-1]
	for path, curHash := range cur.FileHashes {
		if curHash == "" {
			continue
		}
		leftSince := false // walking back: the file held other content right before this run
		for i := len(win) - 2; i >= start; i-- {
			prevHash, ok := win[i].FileHashes[path]
			if !ok {
				continue
			}
			if prevHash != curHash {
				leftSince = true
				continue
			}
			if leftSince {
				return true
			}
			break // unchanged since the previous run that touched it
		}
	}
	return false
}

// no-progress: blocking count did not decrease over the last noProgressWindow blocked runs.
func isNoProgress(win []RunRecord, windowSize int) bool {
	if windowSize <= 1 || len(win) < windowSize {
		return false
	}
	tail := win[len(win)-windowSize:]
	return tail[len(tail)-1].BlockingCount >= tail[0].BlockingCount
}

// stop-guard (END_OF_TURN): consecutive blocks without count reduction, or stop_hook_active with unchanged signature.
func isStopGuard(win []RunRecord, run RunRecord, maxConsec int) bool {
	if run.StopHookActive && len(win) >= 2 {
		prev := win[len(win)-2]
		if prev.BlockingSignature != "" && prev.BlockingSignature == run.BlockingSignature {
			return true
		}
	}
	if maxConsec <= 1 || len(win) < maxConsec {
		return false
	}
	tail := win[len(win)-maxConsec:]
	for i := 1; i < len(tail); i++ {
		if tail[i].BlockingCount < tail[i-1].BlockingCount {
			return false
		}
	}
	return true
}

func sameFileHashes(a, b map[string]string) bool {
	if len(a) != len(b) {
		return false
	}
	for k, v := range a {
		if b[k] != v {
			return false
		}
	}
	return true
}

func disjoint(a, b []string) bool {
	set := make(map[string]bool, len(a))
	for _, x := range a {
		set[x] = true
	}
	for _, y := range b {
		if set[y] {
			return false
		}
	}
	return true
}

func copySorted(in []string) []string {
	out := make([]string, len(in))
	copy(out, in)
	sort.Strings(out)
	return out
}

// StrategyHint builds an actionable level-1 guidance message tailored to the blocking category.
func StrategyHint(detector string, attempts int, blocking []model.Finding) string {
	var files []string
	seenFiles := make(map[string]bool)
	primaryCat := model.CategoryReliability
	if len(blocking) > 0 {
		primaryCat = blocking[0].Category
	}
	for _, f := range blocking {
		if f.File != "" && !seenFiles[f.File] {
			seenFiles[f.File] = true
			files = append(files, f.File)
		}
	}
	fileList := "the affected files"
	if len(files) > 0 {
		if len(files) > 3 {
			files = files[:3]
		}
		fileList = strings.Join(files, ", ")
	}
	catAdvice := "re-read the full context and verify your assumptions instead of repeating similar edits"
	switch primaryCat {
	case model.CategoryCompilation:
		catAdvice = "read the exact declaring type/imports instead of guessing signatures"
	case model.CategoryTestFailure:
		catAdvice = "read the failing test setup and trace the production code path; never weaken the test"
	case model.CategorySecurity, model.CategorySecret:
		catAdvice = "use parameterized APIs or configuration/env lookup rather than working around the check"
	case model.CategoryTestIntegrity:
		catAdvice = "restore the original test assertions and fix the production bug instead"
	case model.CategoryMigration:
		catAdvice = "restore the committed migration untouched and add a new migration file"
	}
	return fmt.Sprintf("You have hit the same blocking issue %d times (%s). Stop repeating that approach: re-read %s and %s.",
		attempts, detector, fileList, catAdvice)
}
