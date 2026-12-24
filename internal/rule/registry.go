package rule

import (
	"sort"
	"strings"
	"sync"

	"github.com/dev-codeforge-labs/agentomniguard/internal/config"
	"github.com/dev-codeforge-labs/agentomniguard/internal/model"
)

// Meta describes one registered AgentOmniGuard rule.
type Meta struct {
	ID              string
	Title           string
	Category        model.Category
	DefaultSeverity model.Severity
	Engine          string   // "ast", "diff", "config", "db", "osv", "build", ...
	Gate            string   // "F" (post-edit + end-of-turn) | "E" (end-of-turn only)
	Scope           string   // "main" | "test" | "all" | "build" | "config"
	Languages       []string // e.g. ["all"] or ["java", "csharp"]
}

// EffectiveRule pairs a Meta with its resolved enabled state and severity for a given Config.
type EffectiveRule struct {
	Meta
	Severity model.Severity
	Enabled  bool
}

// Registry stores all registered rule metadata across the core and language packs.
type Registry struct {
	mu    sync.RWMutex
	rules map[string]Meta
}

var defaultRegistry = newDefaultRegistry()

// Default returns the global rule registry pre-populated with cross-language core rules.
func Default() *Registry {
	return defaultRegistry
}

// NewRegistry creates an empty rule registry (useful for isolated tests).
func NewRegistry() *Registry {
	return &Registry{rules: make(map[string]Meta)}
}

func newDefaultRegistry() *Registry {
	r := NewRegistry()
	r.RegisterAll(CoreRules()...)
	return r
}

// Register adds or updates a rule's metadata.
func (r *Registry) Register(m Meta) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.rules[m.ID] = m
}

// RegisterAll registers multiple rule metadata entries.
func (r *Registry) RegisterAll(metas ...Meta) {
	r.mu.Lock()
	defer r.mu.Unlock()
	for _, m := range metas {
		r.rules[m.ID] = m
	}
}

// Get looks up a rule by ID.
func (r *Registry) Get(id string) (Meta, bool) {
	r.mu.RLock()
	defer r.mu.RUnlock()
	m, ok := r.rules[id]
	return m, ok
}

// Filter controls which rules List returns.
type Filter struct {
	Category    string
	Language    string
	EnabledOnly bool
}

// List returns rules sorted by ID with effective severity and enabled state resolved from cfg.
func (r *Registry) List(cfg *config.Config, f Filter) []EffectiveRule {
	r.mu.RLock()
	all := make([]Meta, 0, len(r.rules))
	for _, m := range r.rules {
		all = append(all, m)
	}
	r.mu.RUnlock()

	sort.Slice(all, func(i, j int) bool { return all[i].ID < all[j].ID })

	wantCat := strings.ToUpper(strings.TrimSpace(f.Category))
	wantLang := strings.ToLower(strings.TrimSpace(f.Language))

	var out []EffectiveRule
	for _, m := range all {
		eff := EffectiveRule{
			Meta:     m,
			Severity: m.DefaultSeverity,
			Enabled:  true,
		}
		if cfg != nil {
			if ov, ok := cfg.Rules[m.ID]; ok {
				if ov.Enabled != nil {
					eff.Enabled = *ov.Enabled
				}
				if ov.Severity != "" {
					if sev, valid := model.ParseSeverity(ov.Severity); valid {
						eff.Severity = sev
					}
				}
			}
		}
		if f.EnabledOnly && !eff.Enabled {
			continue
		}
		if wantCat != "" && strings.ToUpper(string(m.Category)) != wantCat {
			continue
		}
		if wantLang != "" && !matchesLang(m.Languages, wantLang) {
			continue
		}
		out = append(out, eff)
	}
	return out
}

func matchesLang(langs []string, want string) bool {
	for _, l := range langs {
		low := strings.ToLower(l)
		if low == "all" || low == want {
			return true
		}
	}
	return false
}

// CoreRules lists the language-agnostic rules shipped in the platform core.
func CoreRules() []Meta {
	all := []string{"all"}
	return []Meta{
		{ID: "AOG-SYN-001", Title: "Source does not parse", Category: model.CategorySyntax, DefaultSeverity: model.SeverityBlocker, Engine: "ast", Gate: "F", Scope: "all", Languages: all},
		{ID: "AOG-SEC-008", Title: "Hard-coded secret", Category: model.CategorySecret, DefaultSeverity: model.SeverityBlocker, Engine: "secrets", Gate: "F", Scope: "all", Languages: all},
		{ID: "AOG-DB-001", Title: "Applied migration modified", Category: model.CategoryMigration, DefaultSeverity: model.SeverityBlocker, Engine: "db", Gate: "F", Scope: "all", Languages: all},
		{ID: "AOG-DB-002", Title: "Migration renamed or deleted", Category: model.CategoryMigration, DefaultSeverity: model.SeverityBlocker, Engine: "db", Gate: "F", Scope: "all", Languages: all},
		{ID: "AOG-DB-003", Title: "Duplicate migration version", Category: model.CategoryMigration, DefaultSeverity: model.SeverityCritical, Engine: "db", Gate: "F", Scope: "all", Languages: all},
		{ID: "AOG-CFG-001", Title: "Secret in configuration", Category: model.CategorySecret, DefaultSeverity: model.SeverityBlocker, Engine: "config", Gate: "F", Scope: "config", Languages: all},
		{ID: "AOG-CFG-002", Title: "Configuration key never defined", Category: model.CategoryConfig, DefaultSeverity: model.SeverityMajor, Engine: "config", Gate: "E", Scope: "main", Languages: []string{"java", "csharp", "go", "python", "typescript"}},
		{ID: "AOG-CFG-003", Title: "Hard-coded host", Category: model.CategoryConfig, DefaultSeverity: model.SeverityMajor, Engine: "config", Gate: "F", Scope: "main", Languages: all},
		{ID: "AOG-DEP-001", Title: "Dependency added", Category: model.CategoryDependency, DefaultSeverity: model.SeverityInfo, Engine: "diff", Gate: "F", Scope: "build", Languages: all},
		{ID: "AOG-DEP-002", Title: "Known dependency vulnerability (OSV)", Category: model.CategoryDependency, DefaultSeverity: model.SeverityCritical, Engine: "osv", Gate: "E", Scope: "build", Languages: all},
		{ID: "AOG-DEP-003", Title: "Dependency cannot be resolved", Category: model.CategoryDependency, DefaultSeverity: model.SeverityBlocker, Engine: "build", Gate: "E", Scope: "build", Languages: all},
		{ID: "AOG-DEP-004", Title: "Unpinned or snapshot dependency version", Category: model.CategoryDependency, DefaultSeverity: model.SeverityMajor, Engine: "diff", Gate: "F", Scope: "build", Languages: all},
		{ID: "AOG-DEP-005", Title: "Dependency downgraded", Category: model.CategoryDependency, DefaultSeverity: model.SeverityMajor, Engine: "diff", Gate: "F", Scope: "build", Languages: all},
		{ID: "AOG-SUP-001", Title: "Suppression without reason", Category: model.CategorySuppression, DefaultSeverity: model.SeverityMajor, Engine: "ast", Gate: "F", Scope: "all", Languages: all},
		{ID: "AOG-SUP-002", Title: "Agent-added suppression disallowed", Category: model.CategorySuppression, DefaultSeverity: model.SeverityBlocker, Engine: "diff", Gate: "F", Scope: "all", Languages: all},
		{ID: "AOG-SUP-003", Title: "AgentOmniGuard configuration or hooks changed", Category: model.CategorySuppression, DefaultSeverity: model.SeverityBlocker, Engine: "gate", Gate: "F", Scope: "config", Languages: all},
	}
}
