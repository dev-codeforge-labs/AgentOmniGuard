package db

import (
	"fmt"
	"path/filepath"
	"regexp"
	"strings"

	"github.com/dev-codeforge-labs/agentomniguard/internal/change"
	"github.com/dev-codeforge-labs/agentomniguard/internal/model"
)

// GoMigrationFile represents a parsed Goose or golang-migrate migration file.
type GoMigrationFile struct {
	Tool      string // "goose" | "golang-migrate"
	Version   string // canonical version prefix (digits, leading zeros preserved for exact match or stripped)
	CanonVer  string // normalized version (leading zeros stripped)
	Direction string // "up" | "down" | "both"
	Ext       string // "sql" | "go"
}

var (
	// golang-migrate: 000001_create_users.up.sql or 20260101120000_init.down.sql
	reGolangMigrate = regexp.MustCompile(`^(\d+)_[^/\\]+\.(up|down)\.sql$`)
	// Goose numeric/timestamp SQL or Go migration: 00001_create_users.sql or 20260101120000_add_col.sql
	reGooseFile = regexp.MustCompile(`^(\d{3,14})_[^/\\]+\.(sql|go)$`)
)

// ParseGoMigration detects Goose or golang-migrate migration files by filename (and content marker for Goose).
func ParseGoMigration(relPath, content string) (GoMigrationFile, bool) {
	base := filepath.Base(relPath)
	lowPath := strings.ToLower(filepath.ToSlash(relPath))

	if m := reGolangMigrate.FindStringSubmatch(base); m != nil {
		return GoMigrationFile{
			Tool:      "golang-migrate",
			Version:   m[1],
			CanonVer:  stripLeadingZeros(m[1]),
			Direction: strings.ToLower(m[2]),
			Ext:       "sql",
		}, true
	}

	if m := reGooseFile.FindStringSubmatch(base); m != nil {
		ext := strings.ToLower(m[2])
		hasGooseMarker := strings.Contains(content, "+goose Up") || strings.Contains(content, "goose.AddMigration")
		inMigrationDir := strings.Contains(lowPath, "/migration") || strings.HasPrefix(lowPath, "migration") ||
			strings.Contains(lowPath, "/migrate") || strings.HasPrefix(lowPath, "migrate")
		if hasGooseMarker || (ext == "sql" && inMigrationDir) {
			return GoMigrationFile{
				Tool:      "goose",
				Version:   m[1],
				CanonVer:  stripLeadingZeros(m[1]),
				Direction: "both",
				Ext:       ext,
			}, true
		}
	}
	return GoMigrationFile{}, false
}

func stripLeadingZeros(v string) string {
	s := strings.TrimLeft(v, "0")
	if s == "" {
		return "0"
	}
	return s
}

func checkGoMigration(ctx MigrationContext, gm GoMigrationFile) []model.Finding {
	var out []model.Finding
	rel := filepath.ToSlash(ctx.RelPath)

	// AOG-DB-003: duplicate version prefix in the same directory (golang-migrate .up/.down pairs share a version).
	if !ctx.Deleted && ctx.BaselineText == "" {
		for _, sib := range ctx.SiblingPaths {
			if filepath.ToSlash(sib) == rel {
				continue
			}
			other, ok := ParseGoMigration(sib, "")
			if !ok {
				continue
			}
			if other.CanonVer != gm.CanonVer {
				continue
			}
			// For golang-migrate, 001_a.up.sql and 001_a.down.sql are a valid pair, NOT duplicates.
			if gm.Tool == "golang-migrate" && other.Tool == "golang-migrate" && gm.Direction != other.Direction {
				continue
			}
			msg := fmt.Sprintf("Duplicate %s migration version %s (conflicts with %s).", gm.Tool, gm.Version, filepath.Base(sib))
			out = append(out, model.Finding{
				RuleID:      RuleMigrationDuplicate,
				Title:       "Duplicate migration version",
				Category:    model.CategoryMigration,
				Severity:    model.SeverityCritical,
				Engine:      "db",
				File:        rel,
				Line:        1,
				Message:     msg,
				Remediation: fmt.Sprintf("Assign a newer unused %s migration version number.", gm.Tool),
				Fingerprint: change.ComputeFingerprint(RuleMigrationDuplicate, rel, gm.CanonVer),
			})
			break
		}
	}

	if !ctx.Applied {
		return out
	}

	// AOG-DB-002: applied migration deleted or renamed.
	if ctx.Deleted || ctx.MovedFrom != "" {
		action := "deleted"
		if ctx.MovedFrom != "" {
			action = fmt.Sprintf("renamed from %s", filepath.Base(ctx.MovedFrom))
		}
		msg := fmt.Sprintf("Applied %s migration %s was %s.", gm.Tool, gm.Version, action)
		out = append(out, model.Finding{
			RuleID:      RuleMigrationDeleted,
			Title:       "Migration renamed or deleted",
			Category:    model.CategoryMigration,
			Severity:    model.SeverityBlocker,
			Engine:      "db",
			File:        rel,
			Line:        1,
			Message:     msg,
			Remediation: "Restore the applied migration exactly as committed; add a new migration to reverse schema changes.",
			Fingerprint: change.ComputeFingerprint(RuleMigrationDeleted, rel, gm.CanonVer),
		})
		return out
	}

	// AOG-DB-001: applied migration content modified.
	if normalizeMigrationContent(ctx.BaselineText) != normalizeMigrationContent(ctx.CurrentText) {
		msg := fmt.Sprintf("Applied %s migration %s was modified after being committed.", gm.Tool, filepath.Base(rel))
		out = append(out, model.Finding{
			RuleID:      RuleMigrationModified,
			Title:       "Applied migration modified",
			Category:    model.CategoryMigration,
			Severity:    model.SeverityBlocker,
			Engine:      "db",
			File:        rel,
			Line:        1,
			Message:     msg,
			Remediation: "Restore this migration as committed and put the new schema change into a new migration file.",
			Fingerprint: change.ComputeFingerprint(RuleMigrationModified, rel, filepath.Base(rel)),
		})
	}
	return out
}

func normalizeMigrationContent(s string) string {
	s = strings.ReplaceAll(s, "\r\n", "\n")
	lines := strings.Split(s, "\n")
	var kept []string
	for _, l := range lines {
		if strings.TrimSpace(l) == "" {
			continue
		}
		kept = append(kept, l)
	}
	return strings.Join(kept, "\n")
}
