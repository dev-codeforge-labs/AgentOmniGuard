package report

import (
	"fmt"
	"maps"
	"path/filepath"
	"slices"
	"sort"
	"strconv"
	"strings"

	"github.com/dev-codeforge-labs/agentomniguard/internal/model"
)

const (
	DetailAlsoReportedBy = "alsoReportedBy"
	DetailSymbol         = "symbol"
	DetailCascadeCount   = "cascadeCount"
	DetailSummary        = "summary"

	perFileCompileThreshold = 10
	perFileCompileKeep      = 5
)

// SortByRank sorts findings in place by severity, category priority, file, line, ruleId.
func SortByRank(findings []model.Finding) {
	sort.SliceStable(findings, func(i, j int) bool {
		a, b := findings[i], findings[j]
		if a.Severity != b.Severity {
			return a.Severity < b.Severity
		}
		if pa, pb := a.Category.Priority(), b.Category.Priority(); pa != pb {
			return pa < pb
		}
		fa, fb := slashPath(a.File), slashPath(b.File)
		if fa != fb {
			return fa < fb
		}
		if a.Line != b.Line {
			return a.Line < b.Line
		}
		if a.RuleID != b.RuleID {
			return a.RuleID < b.RuleID
		}
		return a.Message < b.Message
	})
}

// MergeDuplicates merges duplicate findings across engines.
// Two findings match if they share a non-empty Fingerprint, OR come from different engines and share
// File + Category within ±1 line when at least one is an AOG-* rule. Findings of the same engine with
// different fingerprints are different problems, so they are never merged, not even through a third
// one. AOG-* findings win; other engines are recorded in Detail["alsoReportedBy"].
func MergeDuplicates(findings []model.Finding) []model.Finding {
	n := len(findings)
	if n <= 1 {
		out := make([]model.Finding, n)
		copy(out, findings)
		return out
	}
	parent := make([]int, n)
	for i := range parent {
		parent[i] = i
	}
	var find func(int) int
	find = func(x int) int {
		for parent[x] != x {
			parent[x] = parent[parent[x]]
			x = parent[x]
		}
		return x
	}
	// distinct[root] maps each engine of a group to the fingerprint it contributed.
	distinct := make([]map[string]model.Fingerprint, n)
	for i, f := range findings {
		distinct[i] = map[string]model.Fingerprint{f.Engine: f.Fingerprint}
	}
	union := func(a, b int, sameProblem bool) {
		ra, rb := find(a), find(b)
		if ra == rb {
			return
		}
		if ra > rb {
			ra, rb = rb, ra
		}
		if !sameProblem {
			for engine, fp := range distinct[rb] {
				if other, seen := distinct[ra][engine]; seen && (fp == "" || other != fp) {
					return
				}
			}
		}
		maps.Copy(distinct[ra], distinct[rb])
		parent[rb] = ra
	}

	for i := 0; i < n; i++ {
		for j := i + 1; j < n; j++ {
			if fp := findings[i].Fingerprint; fp != "" && fp == findings[j].Fingerprint {
				union(i, j, true)
			}
		}
	}
	for distance := 0; distance <= 1; distance++ { // the closest pair wins
		for i := 0; i < n; i++ {
			for j := i + 1; j < n; j++ {
				if sameSpot(findings[i], findings[j], distance) {
					union(i, j, false)
				}
			}
		}
	}

	order := make([]int, 0, n)
	groups := make(map[int][]int, n)
	for i := 0; i < n; i++ {
		root := find(i)
		if _, exists := groups[root]; !exists {
			order = append(order, root)
		}
		groups[root] = append(groups[root], i)
	}

	out := make([]model.Finding, 0, len(order))
	for _, root := range order {
		idx := groups[root]
		if len(idx) == 1 {
			out = append(out, findings[idx[0]])
			continue
		}
		out = append(out, mergeGroup(findings, idx))
	}
	return out
}

func mergeGroup(findings []model.Finding, indices []int) model.Finding {
	keepIdx := indices[0]
	for _, i := range indices {
		if isAOGRule(findings[i]) {
			keepIdx = i
			break
		}
	}
	keep := findings[keepIdx]
	keep.Message += alsoAtLines(findings, indices, keep)
	engineSet := make(map[string]bool)
	for _, i := range indices {
		if i != keepIdx && findings[i].Engine != "" && findings[i].Engine != keep.Engine {
			engineSet[findings[i].Engine] = true
		}
	}
	if len(engineSet) == 0 {
		return keep
	}
	engines := make([]string, 0, len(engineSet))
	for e := range engineSet {
		engines = append(engines, e)
	}
	sort.Strings(engines)

	detail := cloneDetail(keep.Detail)
	detail[DetailAlsoReportedBy] = strings.Join(engines, ", ")
	keep.Detail = detail
	return keep
}

// alsoAtLines names the other lines where the same engine reports the very same problem, so that all
// of them get fixed in one go.
func alsoAtLines(findings []model.Finding, indices []int, keep model.Finding) string {
	const maxLines = 10
	var lines []int
	for _, i := range indices {
		f := findings[i]
		if f.Engine == keep.Engine && f.Line > 0 && f.Line != keep.Line &&
			slashPath(f.File) == slashPath(keep.File) && !slices.Contains(lines, f.Line) {
			lines = append(lines, f.Line)
		}
	}
	if len(lines) == 0 {
		return ""
	}
	slices.Sort(lines)
	more := ""
	if len(lines) > maxLines {
		more = fmt.Sprintf(" and %d more", len(lines)-maxLines)
		lines = lines[:maxLines]
	}
	text := make([]string, len(lines))
	for i, l := range lines {
		text[i] = strconv.Itoa(l)
	}
	return " (also at line " + strings.Join(text, ", ") + more + ")"
}

func isAOGRule(f model.Finding) bool {
	return strings.HasPrefix(f.RuleID, "AOG-")
}

// sameSpot reports whether two engines probably describe one problem, distance lines apart. A finding
// without a line has no spot.
func sameSpot(a, b model.Finding, distance int) bool {
	if a.Engine == b.Engine || a.Line <= 0 || b.Line <= 0 {
		return false
	}
	if a.File == "" || slashPath(a.File) != slashPath(b.File) {
		return false
	}
	if a.Category != b.Category {
		return false
	}
	diff := a.Line - b.Line
	if diff < 0 {
		diff = -diff
	}
	return diff == distance && (isAOGRule(a) || isAOGRule(b))
}

// CollapseCompileErrors compacts repetitive compiler diagnostics:
// 0) drops line <= 1 echoes when a UTF-8 BOM error is present in the same file;
// 1) folds repeated missing-symbol cascades in the same file into the first occurrence;
// 2) caps files with > 10 compile errors to the first 5 + one synthetic summary line.
func CollapseCompileErrors(findings []model.Finding) []model.Finding {
	step0 := dropBOMEchoes(findings)
	step1 := collapseSymbolCascades(step0)
	return capCompileErrorsPerFile(step1)
}

func isCompileFinding(f model.Finding) bool {
	return f.Category == model.CategoryCompilation
}

func isBOMError(f model.Finding) bool {
	if !isCompileFinding(f) {
		return false
	}
	low := strings.ToLower(f.Message)
	return strings.Contains(low, `\ufeff`) || strings.ContainsRune(f.Message, '\uFEFF') || strings.Contains(low, "byte order mark")
}

func dropBOMEchoes(findings []model.Finding) []model.Finding {
	withBOM := make(map[string]bool)
	for _, f := range findings {
		if isBOMError(f) && f.File != "" {
			withBOM[slashPath(f.File)] = true
		}
	}
	if len(withBOM) == 0 {
		return findings
	}
	out := make([]model.Finding, 0, len(findings))
	for _, f := range findings {
		if isCompileFinding(f) && f.File != "" && withBOM[slashPath(f.File)] && f.Line <= 1 && !isBOMError(f) {
			continue
		}
		out = append(out, f)
	}
	return out
}

func collapseSymbolCascades(findings []model.Finding) []model.Finding {
	indexByKey := make(map[string]int)
	out := make([]model.Finding, 0, len(findings))
	extras := make([]int, 0, len(findings))

	for _, f := range findings {
		sym := ""
		if f.Detail != nil {
			sym = strings.TrimSpace(f.Detail[DetailSymbol])
		}
		if !isCompileFinding(f) || f.File == "" || sym == "" {
			out = append(out, f)
			extras = append(extras, 0)
			continue
		}
		key := slashPath(f.File) + "\x00" + sym
		if idx, exists := indexByKey[key]; exists {
			extras[idx]++
		} else {
			indexByKey[key] = len(out)
			out = append(out, f)
			extras = append(extras, 0)
		}
	}

	for i := range out {
		if extras[i] > 0 {
			d := cloneDetail(out[i].Detail)
			d[DetailCascadeCount] = strconv.Itoa(extras[i])
			out[i].Detail = d
		}
	}
	return out
}

func capCompileErrorsPerFile(findings []model.Finding) []model.Finding {
	counts := make(map[string]int)
	for _, f := range findings {
		if isCompileFinding(f) && f.File != "" {
			counts[slashPath(f.File)]++
		}
	}
	out := make([]model.Finding, 0, len(findings))
	kept := make(map[string]int)
	for _, f := range findings {
		file := slashPath(f.File)
		if !isCompileFinding(f) || file == "" || counts[file] <= perFileCompileThreshold {
			out = append(out, f)
			continue
		}
		kept[file]++
		if kept[file] <= perFileCompileKeep {
			out = append(out, f)
		} else if kept[file] == perFileCompileKeep+1 {
			dropped := counts[file] - perFileCompileKeep
			out = append(out, model.Finding{
				RuleID:   f.RuleID,
				Title:    "Compile errors",
				Category: model.CategoryCompilation,
				Severity: f.Severity,
				Engine:   f.Engine,
				Language: f.Language,
				File:     f.File,
				Message:  strconv.Itoa(dropped) + " more compile error(s) in this file (showing the first " + strconv.Itoa(perFileCompileKeep) + ").",
				Detail:   map[string]string{DetailSummary: "true"},
			})
		}
	}
	return out
}

func cloneDetail(src map[string]string) map[string]string {
	dst := make(map[string]string, len(src)+1)
	maps.Copy(dst, src)
	return dst
}

func slashPath(p string) string {
	if p == "" {
		return ""
	}
	return strings.ReplaceAll(filepath.ToSlash(p), `\`, "/")
}
