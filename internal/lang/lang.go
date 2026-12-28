package lang

import (
	"context"
	"sync"

	"github.com/dev-codeforge-labs/agentomniguard/internal/config"
	"github.com/dev-codeforge-labs/agentomniguard/internal/model"
	"github.com/dev-codeforge-labs/agentomniguard/internal/project"
)

// FileContext provides content, baseline, and stack metadata for analyzing one file.
type FileContext struct {
	ProjectRoot string
	RelPath     string
	AbsPath     string
	Language    project.StackKind
	IsTest      bool
	Content     []byte
	Baseline    []byte
	Deleted     bool
	MovedFrom   string
	Stack       *project.Stack
	Config      *config.Config
}

// Analyzer performs fast, deterministic, in-process checks (POST_EDIT & END_OF_TURN catch-up).
type Analyzer interface {
	ID() project.StackKind
	MatchesFile(relPath string, stack *project.Stack) bool
	IsTestFile(relPath string, stack *project.Stack) bool
	AnalyzeFile(ctx context.Context, fc FileContext) ([]model.Finding, error)
	AnalyzeDiff(ctx context.Context, fc FileContext) ([]model.Finding, error)
}

// BuildOutcome is returned by a stack's native compilation step.
type BuildOutcome struct {
	CompileOK  bool
	Findings   []model.Finding
	Unverified []string // what could not be checked and why; it is shown to the user
}

// TestOptions controls affected-test execution during END_OF_TURN.
type TestOptions struct {
	Scope              string // affected | module | all | none
	MaxClasses         int
	IncludeIntegration bool
}

// TestOutcome is returned by a stack's native test runner.
type TestOutcome struct {
	Findings   []model.Finding
	Unverified []string // what could not be checked and why; it is shown to the user
}

// BuildRunner invokes native compilation and affected tests for one stack during END_OF_TURN.
type BuildRunner interface {
	ID() project.StackKind
	Compile(ctx context.Context, stack project.Stack, changedFiles []string) (BuildOutcome, error)
	RunAffectedTests(ctx context.Context, stack project.Stack, changedFiles []string, opts TestOptions) (TestOutcome, error)
}

// ConfigurableRunner is a BuildRunner that follows the build.* settings.
type ConfigurableRunner interface {
	BuildRunner
	WithConfig(cfg config.BuildConfig) BuildRunner
}

// DeepRequest carries repository-wide context for cross-file END_OF_TURN analyzers.
type DeepRequest struct {
	ProjectRoot  string
	Repo         project.Repository
	ChangedFiles []string
	Baselines    map[string]string
	Config       *config.Config
	Env          map[string]string
}

// DeepAnalyzer runs cross-file checks during END_OF_TURN (OSV, API/HTTP contracts, config keys, optional linters).
// Besides the findings, Analyze returns what it could not check and why, which is shown to the user.
type DeepAnalyzer interface {
	Name() string
	Analyze(ctx context.Context, req DeepRequest) ([]model.Finding, []string, error)
}

// Registry holds all registered language analyzers, build runners, and deep analyzers.
type Registry struct {
	mu            sync.RWMutex
	analyzers     []Analyzer
	buildRunners  map[project.StackKind]BuildRunner
	deepAnalyzers []DeepAnalyzer
}

var defaultRegistry = NewRegistry()

// Default returns the global polyglot registry.
func Default() *Registry { return defaultRegistry }

// NewRegistry constructs an empty Registry (useful for isolated tests).
func NewRegistry() *Registry {
	return &Registry{
		buildRunners: make(map[project.StackKind]BuildRunner),
	}
}

func (r *Registry) RegisterAnalyzer(a Analyzer) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.analyzers = append(r.analyzers, a)
}

func (r *Registry) RegisterBuildRunner(br BuildRunner) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.buildRunners[br.ID()] = br
}

func (r *Registry) RegisterDeepAnalyzer(da DeepAnalyzer) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.deepAnalyzers = append(r.deepAnalyzers, da)
}

// AnalyzersForFile returns all registered analyzers matching relPath (respecting cfg.Languages.Enabled).
func (r *Registry) AnalyzersForFile(relPath string, stack *project.Stack, cfg *config.Config) []Analyzer {
	r.mu.RLock()
	defer r.mu.RUnlock()
	var out []Analyzer
	for _, a := range r.analyzers {
		if !isLanguageEnabled(a.ID(), cfg) {
			continue
		}
		if a.MatchesFile(relPath, stack) {
			out = append(out, a)
		}
	}
	return out
}

// BuildRunnerFor returns the native BuildRunner for kind if registered and enabled.
func (r *Registry) BuildRunnerFor(kind project.StackKind, cfg *config.Config) (BuildRunner, bool) {
	if !isLanguageEnabled(kind, cfg) {
		return nil, false
	}
	r.mu.RLock()
	defer r.mu.RUnlock()
	br, ok := r.buildRunners[kind]
	if c, configurable := br.(ConfigurableRunner); configurable && cfg != nil {
		br = c.WithConfig(cfg.Build)
	}
	return br, ok
}

// DeepAnalyzers returns a snapshot of all registered cross-file deep analyzers.
func (r *Registry) DeepAnalyzers() []DeepAnalyzer {
	r.mu.RLock()
	defer r.mu.RUnlock()
	out := make([]DeepAnalyzer, len(r.deepAnalyzers))
	copy(out, r.deepAnalyzers)
	return out
}

func isLanguageEnabled(kind project.StackKind, cfg *config.Config) bool {
	if cfg == nil || len(cfg.Languages.Enabled) == 0 {
		return true
	}
	for _, e := range cfg.Languages.Enabled {
		if project.StackKind(e) == kind {
			return true
		}
	}
	return false
}
