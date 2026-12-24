package change

import (
	"sort"

	"github.com/dev-codeforge-labs/agentomniguard/internal/config"
	"github.com/dev-codeforge-labs/agentomniguard/internal/model"
)

// FilterNewFindings returns the multiset difference C - B of current findings
// over baseline fingerprints. When a fingerprint occurs more often in current
// than in baseline, surplus occurrences inside changed line ranges are selected
// first, then ascending line, preserving the original order of current.
func FilterNewFindings(current []model.Finding, baseline []model.Fingerprint, changed LineRanges) []model.Finding {
	baseCount := make(map[model.Fingerprint]int, len(baseline))
	for _, fp := range baseline {
		baseCount[fp]++
	}

	byFP := make(map[model.Fingerprint][]int, len(current))
	order := make([]model.Fingerprint, 0, len(current))
	for i, f := range current {
		if _, exists := byFP[f.Fingerprint]; !exists {
			order = append(order, f.Fingerprint)
		}
		byFP[f.Fingerprint] = append(byFP[f.Fingerprint], i)
	}

	reported := make(map[int]bool)
	for _, fp := range order {
		indices := byFP[fp]
		surplus := len(indices) - baseCount[fp]
		if surplus <= 0 {
			continue
		}
		candidates := make([]int, len(indices))
		copy(candidates, indices)
		sort.Slice(candidates, func(a, b int) bool {
			ia, ib := candidates[a], candidates[b]
			inA := changed.Contains(current[ia].Line)
			inB := changed.Contains(current[ib].Line)
			if inA != inB {
				return inA
			}
			if current[ia].Line != current[ib].Line {
				return current[ia].Line < current[ib].Line
			}
			return ia < ib
		})
		for _, idx := range candidates[:surplus] {
			reported[idx] = true
		}
	}

	out := make([]model.Finding, 0, len(reported))
	for i, f := range current {
		if reported[i] {
			out = append(out, f)
		}
	}
	return out
}

// ApplyConfigPolicy filters findings by global excludes and per-rule config
// overrides (enabled, exclude globs, severity).
func ApplyConfigPolicy(findings []model.Finding, cfg *config.Config) []model.Finding {
	if cfg == nil {
		return findings
	}
	out := make([]model.Finding, 0, len(findings))
	for _, f := range findings {
		if f.File != "" && MatchesAnyGlob(cfg.Exclude, f.File) {
			continue
		}
		if ov, ok := cfg.Rules[f.RuleID]; ok {
			if ov.Enabled != nil && !*ov.Enabled {
				continue
			}
			if f.File != "" && MatchesAnyGlob(ov.Exclude, f.File) {
				continue
			}
			if ov.Severity != "" {
				if sev, valid := model.ParseSeverity(ov.Severity); valid {
					f.Severity = sev
				}
			}
		}
		out = append(out, f)
	}
	return out
}
