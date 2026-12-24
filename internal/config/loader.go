package config

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"

	"github.com/dev-codeforge-labs/agentomniguard/internal/model"
	"gopkg.in/yaml.v3"
)

// Loaded holds the resolved Config along with any non-fatal warnings (such as
// unknown keys in user/project YAML files).
type Loaded struct {
	Config   Config
	Warnings []string
}

// Sources describes the input files and environment used to load configuration.
type Sources struct {
	UserFile    string
	ProjectFile string
	Explicit    string // from --config, overrides ProjectFile when non-empty
	Env         map[string]string
}

// DefaultSources builds standard config paths for projectRoot and userHome.
func DefaultSources(projectRoot, userHome string, env map[string]string) Sources {
	var userFile string
	if userHome != "" {
		userFile = filepath.Join(userHome, UserConfigDir, UserFileName)
	}
	var projectFile string
	if projectRoot != "" {
		projectFile = filepath.Join(projectRoot, ProjectFileName)
	}
	return Sources{
		UserFile:    userFile,
		ProjectFile: projectFile,
		Env:         env,
	}
}

// Default returns the built-in default configuration.
func Default() Config {
	loaded, err := Load(Sources{})
	if err != nil {
		panic("built-in defaults.yml is invalid: " + err.Error())
	}
	return loaded.Config
}

// Load merges built-in defaults, user config, project/explicit config, and
// AGENTOMNIGUARD_* environment variables, then validates the result.
func Load(src Sources) (Loaded, error) {
	baseTree, err := parseYAMLMap(DefaultsYAML, "defaults.yml")
	if err != nil {
		return Loaded{}, err
	}
	schemaTree := cloneMap(baseTree)
	var warnings []string

	applyFile := func(path string, required bool) error {
		if path == "" {
			return nil
		}
		data, err := os.ReadFile(path)
		if err != nil {
			if errors.Is(err, os.ErrNotExist) && !required {
				return nil
			}
			return fmt.Errorf("read config %s: %w", path, err)
		}
		if strings.TrimSpace(string(data)) == "" {
			return nil
		}
		overlay, err := parseYAMLMap(data, path)
		if err != nil {
			return err
		}
		warnings = append(warnings, findUnknownKeys(overlay, schemaTree, "", path)...)
		mergeMaps(baseTree, overlay)
		return nil
	}

	if err := applyFile(src.UserFile, false); err != nil {
		return Loaded{}, err
	}
	if src.Explicit != "" {
		if err := applyFile(src.Explicit, true); err != nil {
			return Loaded{}, err
		}
	} else if err := applyFile(src.ProjectFile, false); err != nil {
		return Loaded{}, err
	}

	envWarnings := applyEnvOverrides(baseTree, schemaTree, src.Env)
	warnings = append(warnings, envWarnings...)

	raw, err := yaml.Marshal(baseTree)
	if err != nil {
		return Loaded{}, fmt.Errorf("marshal merged config: %w", err)
	}
	var cfg Config
	if err := yaml.Unmarshal(raw, &cfg); err != nil {
		return Loaded{}, fmt.Errorf("decode config: %w", err)
	}
	if cfg.Rules == nil {
		cfg.Rules = map[string]RuleOverride{}
	}
	if cfg.Consult.Commands == nil {
		cfg.Consult.Commands = map[string]string{}
	}
	if err := Validate(cfg); err != nil {
		return Loaded{}, err
	}
	return Loaded{Config: cfg, Warnings: warnings}, nil
}

// Validate checks every config field and returns all problems joined together.
func Validate(cfg Config) error {
	var errs []string
	checkPositive := func(key string, v int) {
		if v <= 0 {
			errs = append(errs, fmt.Sprintf("%s must be > 0 (got %d)", key, v))
		}
	}
	checkEnum := func(key, val string, allowed ...string) {
		low := strings.ToLower(strings.TrimSpace(val))
		for _, a := range allowed {
			if low == a {
				return
			}
		}
		errs = append(errs, fmt.Sprintf("%s must be one of [%s] (got %q)", key, strings.Join(allowed, ", "), val))
	}

	checkPositive("fastGate.budgetMillis", cfg.FastGate.BudgetMillis)
	checkEnum("fastGate.compileErrors", cfg.FastGate.CompileErrors, "advise", "block")
	checkPositive("fullGate.budgetSeconds", cfg.FullGate.BudgetSeconds)
	checkPositive("fullGate.maxConsecutiveBlocks", cfg.FullGate.MaxConsecutiveBlocks)
	checkEnum("tests.scope", cfg.Tests.Scope, "affected", "module", "all", "none")
	checkPositive("tests.maxClasses", cfg.Tests.MaxClasses)
	checkEnum("tests.unrelatedFailures", cfg.Tests.UnrelatedFailures, "advise", "block")
	checkPositive("deps.osv.timeoutSeconds", cfg.Deps.OSV.TimeoutSeconds)
	checkPositive("report.maxFindings", cfg.Report.MaxFindings)
	checkPositive("report.maxChars", cfg.Report.MaxChars)
	checkPositive("loop.repeatThreshold", cfg.Loop.RepeatThreshold)
	checkPositive("loop.oscillationWindow", cfg.Loop.OscillationWindow)
	checkPositive("loop.noProgressWindow", cfg.Loop.NoProgressWindow)
	checkPositive("loop.maxBlockedRuns", cfg.Loop.MaxBlockedRuns)
	checkPositive("loop.maxSnapshots", cfg.Loop.MaxSnapshots)
	checkPositive("handoff.maxFileLines", cfg.Handoff.MaxFileLines)
	checkPositive("handoff.maxDiffLines", cfg.Handoff.MaxDiffLines)
	checkPositive("handoff.transcriptMessages", cfg.Handoff.TranscriptMessages)
	checkPositive("consult.timeoutSeconds", cfg.Consult.TimeoutSeconds)
	checkPositive("state.retentionDays", cfg.State.RetentionDays)

	if cfg.Notify.Ntfy.Enabled && strings.TrimSpace(cfg.Notify.Ntfy.URL) == "" {
		errs = append(errs, "notify.ntfy.url must be non-empty when notify.ntfy.enabled is true")
	}

	ruleIDs := make([]string, 0, len(cfg.Rules))
	for id := range cfg.Rules {
		ruleIDs = append(ruleIDs, id)
	}
	sort.Strings(ruleIDs)
	for _, id := range ruleIDs {
		ov := cfg.Rules[id]
		if ov.Severity != "" {
			if _, ok := model.ParseSeverity(ov.Severity); !ok {
				errs = append(errs, fmt.Sprintf("rules.%s.severity must be one of [BLOCKER, CRITICAL, MAJOR, INFO] (got %q)", id, ov.Severity))
			}
		}
	}

	if len(errs) > 0 {
		return errors.New("invalid configuration:\n- " + strings.Join(errs, "\n- "))
	}
	return nil
}

func parseYAMLMap(data []byte, source string) (map[string]any, error) {
	var raw any
	if err := yaml.Unmarshal(data, &raw); err != nil {
		return nil, fmt.Errorf("parse YAML %s: %w", source, err)
	}
	if raw == nil {
		return map[string]any{}, nil
	}
	m, ok := raw.(map[string]any)
	if !ok {
		return nil, fmt.Errorf("config %s must be a YAML mapping at top level", source)
	}
	return m, nil
}

func isFreeFormPath(path string) bool {
	return path == "rules" || path == "consult.commands"
}

func findUnknownKeys(overlay, schema map[string]any, prefix, source string) []string {
	var warnings []string
	keys := make([]string, 0, len(overlay))
	for k := range overlay {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, k := range keys {
		full := k
		if prefix != "" {
			full = prefix + "." + k
		}
		schemaVal, exists := schema[k]
		if !exists {
			warnings = append(warnings, fmt.Sprintf("%s: unknown config key %q", source, full))
			continue
		}
		if isFreeFormPath(full) {
			continue
		}
		ovMap, ovIsMap := overlay[k].(map[string]any)
		scMap, scIsMap := schemaVal.(map[string]any)
		if ovIsMap && scIsMap {
			warnings = append(warnings, findUnknownKeys(ovMap, scMap, full, source)...)
		}
	}
	return warnings
}

// mergeMaps merges overlay into dst key by key: nested maps merge recursively,
// scalars/lists replace, and nil values preserve the lower layer's value.
func mergeMaps(dst, overlay map[string]any) {
	for k, v := range overlay {
		if v == nil {
			continue
		}
		ovMap, ovIsMap := v.(map[string]any)
		dstMap, dstIsMap := dst[k].(map[string]any)
		if ovIsMap && dstIsMap {
			mergeMaps(dstMap, ovMap)
			continue
		}
		dst[k] = v
	}
}

func cloneMap(src map[string]any) map[string]any {
	out := make(map[string]any, len(src))
	for k, v := range src {
		if m, ok := v.(map[string]any); ok {
			out[k] = cloneMap(m)
		} else {
			out[k] = v
		}
	}
	return out
}

func applyEnvOverrides(dst, schema map[string]any, env map[string]string) []string {
	if len(env) == 0 {
		return nil
	}
	var warnings []string
	envKeys := make([]string, 0, len(env))
	for k := range env {
		envKeys = append(envKeys, k)
	}
	sort.Strings(envKeys)

	for _, envKey := range envKeys {
		if !strings.HasPrefix(envKey, EnvPrefix) || envKey == "AGENTOMNIGUARD_DISABLED" {
			continue
		}
		tokens := strings.Split(strings.TrimPrefix(envKey, EnvPrefix), "_")
		path, ok := resolvePathTokens(schema, tokens)
		if !ok {
			warnings = append(warnings, fmt.Sprintf("env %s: unknown config key", envKey))
			continue
		}
		if isFreeFormPath(strings.Join(path, ".")) {
			warnings = append(warnings, fmt.Sprintf("env %s: free-form map cannot be set from environment", envKey))
			continue
		}
		var parsed any
		if err := yaml.Unmarshal([]byte(env[envKey]), &parsed); err != nil {
			warnings = append(warnings, fmt.Sprintf("env %s: invalid YAML value %q", envKey, env[envKey]))
			continue
		}
		setNested(dst, path, parsed)
	}
	return warnings
}

func resolvePathTokens(schema map[string]any, tokens []string) ([]string, bool) {
	if len(tokens) == 0 {
		return nil, false
	}
	target := strings.ToLower(tokens[0])
	for k, v := range schema {
		if strings.ToLower(k) != target {
			continue
		}
		if len(tokens) == 1 {
			if _, isMap := v.(map[string]any); isMap && !isFreeFormPath(k) {
				return nil, false
			}
			return []string{k}, true
		}
		sub, ok := v.(map[string]any)
		if !ok {
			return nil, false
		}
		rest, ok := resolvePathTokens(sub, tokens[1:])
		if !ok {
			return nil, false
		}
		return append([]string{k}, rest...), true
	}
	return nil, false
}

func setNested(dst map[string]any, path []string, val any) {
	cur := dst
	for i := 0; i < len(path)-1; i++ {
		next, ok := cur[path[i]].(map[string]any)
		if !ok {
			next = map[string]any{}
			cur[path[i]] = next
		}
		cur = next
	}
	cur[path[len(path)-1]] = val
}
