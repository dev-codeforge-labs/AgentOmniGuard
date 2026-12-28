package gate

import (
	"context"
	"os"
	"path"
	"slices"
	"strings"

	"github.com/dev-codeforge-labs/agentomniguard/internal/change"
	"github.com/dev-codeforge-labs/agentomniguard/internal/db"
)

const (
	minRenameSimilarity = 0.5 // same threshold as git
	maxRenamePairs      = 2500
)

// findRenames maps new path -> old path for changed files that are really an existing file under
// another name, whether it was moved with "git mv" or not. Without this, all the old problems of a
// moved file would count as new. Bases of old paths are added to resolved. Applied migrations are
// left out: for them a rename is as bad as a deletion, and is reported as one.
func (g *EndOfTurnGate) findRenames(
	ctx context.Context,
	sessionID string,
	candidates, hashes map[string]string,
	changedRel []string,
	resolved map[string]change.Baseline,
) map[string]string {
	var added []string
	for _, rel := range changedRel {
		if hashes[rel] != "missing" && resolved[rel].Source == change.BaselineEmpty {
			added = append(added, rel)
		}
	}
	var deleted []string
	for rel, hash := range hashes {
		if hash == "missing" {
			deleted = append(deleted, rel)
		}
	}
	if len(added) == 0 || len(deleted) == 0 || len(added)*len(deleted) > maxRenamePairs {
		return nil
	}
	slices.Sort(deleted)

	newLines := make(map[string]map[string]int, len(added))
	for _, rel := range added {
		if data, err := os.ReadFile(candidates[rel]); err == nil {
			newLines[rel] = lineCounts(string(data))
		}
	}
	type pair struct {
		from, to string
		score    float64
	}
	var pairs []pair
	for _, old := range deleted {
		base, ok := resolved[old]
		if !ok {
			base = g.resolveBaseline(ctx, sessionID, old)
			resolved[old] = base
		}
		if base.Source == change.BaselineEmpty || len(db.CheckMigration(db.MigrationContext{
			RelPath: old, BaselineText: base.Text, Deleted: true, Applied: true,
		})) > 0 {
			continue
		}
		oldLines := lineCounts(base.Text)
		for _, rel := range added {
			if path.Ext(rel) != path.Ext(old) {
				continue
			}
			score := similarity(oldLines, newLines[rel])
			if score < minRenameSimilarity {
				continue
			}
			if path.Base(rel) == path.Base(old) {
				score++
			}
			pairs = append(pairs, pair{from: old, to: rel, score: score})
		}
	}
	slices.SortStableFunc(pairs, func(a, b pair) int {
		switch {
		case a.score > b.score:
			return -1
		case a.score < b.score:
			return 1
		}
		return 0
	})
	renames := make(map[string]string)
	used := make(map[string]bool)
	for _, p := range pairs {
		if _, taken := renames[p.to]; !taken && !used[p.from] {
			renames[p.to] = p.from
			used[p.from] = true
		}
	}
	return renames
}

// lineCounts counts the lines of text that say something: blank lines and lone brackets match anything.
func lineCounts(text string) map[string]int {
	counts := make(map[string]int)
	for line := range strings.SplitSeq(text, "\n") {
		if line = strings.TrimSpace(line); len(line) > 2 {
			counts[line]++
		}
	}
	return counts
}

// similarity is the share of lines that both sides have in common, from 0 to 1.
func similarity(a, b map[string]int) float64 {
	common, total := 0, 0
	for line, n := range a {
		common += min(n, b[line])
		total += n
	}
	for _, n := range b {
		total += n
	}
	if total == 0 {
		return 0
	}
	return 2 * float64(common) / float64(total)
}
