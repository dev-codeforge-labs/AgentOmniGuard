package db

import (
	"fmt"
	"path/filepath"
	"strings"

	"github.com/dev-codeforge-labs/agentomniguard/internal/change"
	"github.com/dev-codeforge-labs/agentomniguard/internal/model"
)

const (
	RuleMigrationModified  = "AOG-DB-001"
	RuleMigrationDeleted   = "AOG-DB-002"
	RuleMigrationDuplicate = "AOG-DB-003"
)

// MigrationContext supplies baseline, current content, and sibling filenames for AOG-DB checks.
type MigrationContext struct {
	RelPath      string
	MovedFrom    string   // non-empty when renamed/moved
	BaselineText string   // empty when newly created
	CurrentText  string   // empty when deleted
	Deleted      bool
	Applied      bool     // true when file existed before session (and committed in git)
	SiblingPaths []string // other files in the same migration directory (for AOG-DB-003)
}

// CheckMigration evaluates AOG-DB-001, AOG-DB-002, and AOG-DB-003 for Flyway and Liquibase migrations.
func CheckMigration(ctx MigrationContext) []model.Finding {
	var findings []model.Finding

	// 1. Flyway checks
	checkPath := ctx.RelPath
	if ctx.MovedFrom != "" {
		checkPath = ctx.MovedFrom
	}
	if fw, ok := ParseFlywayFilename(checkPath); ok {
		findings = append(findings, checkFlyway(ctx, fw)...)
		return findings
	}

	// 2. Liquibase checks
	if baseSets, ok := ParseLiquibase(checkPath, ctx.BaselineText); ok && ctx.Applied {
		findings = append(findings, checkLiquibase(ctx, baseSets)...)
		return findings
	}

	// 3. Goose / golang-migrate checks
	probeText := ctx.CurrentText
	if probeText == "" {
		probeText = ctx.BaselineText
	}
	if gm, ok := ParseGoMigration(checkPath, probeText); ok {
		findings = append(findings, checkGoMigration(ctx, gm)...)
		return findings
	}

	// 4. EF Core Migrations checks
	if ef, ok := ParseEFCoreMigration(checkPath, probeText); ok {
		findings = append(findings, checkEFCoreMigration(ctx, ef)...)
		return findings
	}

	// 5. Alembic / Django Migrations checks
	if pm, ok := ParsePythonMigration(checkPath, probeText); ok {
		findings = append(findings, checkPythonMigration(ctx, pm)...)
	}
	return findings
}

func checkFlyway(ctx MigrationContext, fw FlywayFile) []model.Finding {
	var out []model.Finding
	rel := filepath.ToSlash(ctx.RelPath)

	// AOG-DB-003: duplicate versioned migration in the same directory (applies even to newly created migrations).
	if !ctx.Deleted && fw.Kind == "V" && ctx.BaselineText == "" {
		for _, sib := range ctx.SiblingPaths {
			if filepath.ToSlash(sib) == rel {
				continue
			}
			if other, ok := ParseFlywayFilename(sib); ok && other.Kind == "V" && other.CanonicalVersion == fw.CanonicalVersion {
				msg := fmt.Sprintf("Duplicate Flyway migration version %s (conflicts with %s).", fw.RawVersion, filepath.Base(sib))
				out = append(out, model.Finding{
					RuleID:      RuleMigrationDuplicate,
					Title:       "Duplicate migration version",
					Category:    model.CategoryMigration,
					Severity:    model.SeverityCritical,
					Engine:      "db",
					File:        rel,
					Line:        1,
					Message:     msg,
					Remediation: "Assign the next unused Flyway migration version number.",
					Fingerprint: change.ComputeFingerprint(RuleMigrationDuplicate, rel, fw.CanonicalVersion),
				})
				break
			}
		}
	}

	if !ctx.Applied {
		return out
	}

	// AOG-DB-002: applied versioned migration deleted or renamed.
	if fw.Kind == "V" && (ctx.Deleted || ctx.MovedFrom != "") {
		action := "deleted"
		if ctx.MovedFrom != "" {
			action = fmt.Sprintf("renamed from %s", filepath.Base(ctx.MovedFrom))
		}
		msg := fmt.Sprintf("Applied Flyway versioned migration V%s was %s.", fw.RawVersion, action)
		out = append(out, model.Finding{
			RuleID:      RuleMigrationDeleted,
			Title:       "Migration renamed or deleted",
			Category:    model.CategoryMigration,
			Severity:    model.SeverityBlocker,
			Engine:      "db",
			File:        rel,
			Line:        1,
			Message:     msg,
			Remediation: "Restore the applied migration file exactly as committed; add a new migration to reverse changes.",
			Fingerprint: change.ComputeFingerprint(RuleMigrationDeleted, rel, fw.CanonicalVersion),
		})
		return out
	}

	// AOG-DB-001: applied versioned SQL migration checksum changed (repeatable R__ migrations may be edited).
	if fw.Kind == "V" && fw.Extension == "sql" && !ctx.Deleted {
		if FlywayChecksum(ctx.BaselineText) != FlywayChecksum(ctx.CurrentText) {
			msg := fmt.Sprintf("Applied Flyway migration %s was modified (checksum changed); Flyway validation will fail at startup.", filepath.Base(rel))
			out = append(out, model.Finding{
				RuleID:      RuleMigrationModified,
				Title:       "Applied migration modified",
				Category:    model.CategoryMigration,
				Severity:    model.SeverityBlocker,
				Engine:      "db",
				File:        rel,
				Line:        1,
				Message:     msg,
				Remediation: "Restore this migration exactly as committed and put the schema change into a new versioned migration.",
				Fingerprint: change.ComputeFingerprint(RuleMigrationModified, rel, filepath.Base(rel)),
			})
		}
	}
	return out
}

func checkLiquibase(ctx MigrationContext, baseSets []ChangeSet) []model.Finding {
	rel := filepath.ToSlash(ctx.RelPath)
	if ctx.Deleted {
		msg := fmt.Sprintf("Applied Liquibase changelog %s was deleted.", filepath.Base(rel))
		return []model.Finding{{
			RuleID:      RuleMigrationDeleted,
			Title:       "Migration renamed or deleted",
			Category:    model.CategoryMigration,
			Severity:    model.SeverityMajor,
			Engine:      "db",
			File:        rel,
			Line:        1,
			Message:     msg,
			Remediation: "Restore the applied Liquibase changelog; add a new changeSet to reverse schema changes.",
			Fingerprint: change.ComputeFingerprint(RuleMigrationDeleted, rel, filepath.Base(rel)),
		}}
	}

	curSets, ok := ParseLiquibase(ctx.RelPath, ctx.CurrentText)
	if !ok {
		return nil
	}
	curByKey := make(map[string]ChangeSet, len(curSets))
	curByContent := make(map[string]ChangeSet, len(curSets))
	for _, cs := range curSets {
		curByKey[cs.Key] = cs
		if cs.Content != "" {
			curByContent[cs.Content] = cs
		}
	}

	var out []model.Finding
	for _, base := range baseSets {
		cur, exists := curByKey[base.Key]
		if !exists {
			// If identical content exists under a different key, id/author was renamed (BLOCKER); else removed (MAJOR).
			sev := model.SeverityMajor
			msg := fmt.Sprintf("Applied Liquibase changeSet '%s' (author '%s') was removed.", base.ID, base.Author)
			if renamed, found := curByContent[base.Content]; found && base.Content != "" {
				sev = model.SeverityBlocker
				msg = fmt.Sprintf("Applied Liquibase changeSet '%s:%s' was renamed to '%s:%s' (it will re-run).", base.Author, base.ID, renamed.Author, renamed.ID)
			}
			out = append(out, model.Finding{
				RuleID:      RuleMigrationDeleted,
				Title:       "Migration renamed or deleted",
				Category:    model.CategoryMigration,
				Severity:    sev,
				Engine:      "db",
				File:        rel,
				Line:        base.Line,
				Message:     msg,
				Remediation: "Keep the existing changeSet id and author intact; add a new changeSet for follow-up changes.",
				Fingerprint: change.ComputeFingerprint(RuleMigrationDeleted, rel, base.Key),
			})
			continue
		}
		if base.RunOnChange || cur.RunOnChange || cur.AnyCheckSum {
			continue
		}
		if base.Content != cur.Content {
			msg := fmt.Sprintf("Applied Liquibase changeSet '%s' (author '%s') was modified; Liquibase checksum validation will fail at startup.", base.ID, base.Author)
			out = append(out, model.Finding{
				RuleID:      RuleMigrationModified,
				Title:       "Applied migration modified",
				Category:    model.CategoryMigration,
				Severity:    model.SeverityBlocker,
				Engine:      "db",
				File:        rel,
				Line:        cur.Line,
				Message:     msg,
				Remediation: "Restore the applied changeSet and put the new change into a separate changeSet.",
				Fingerprint: change.ComputeFingerprint(RuleMigrationModified, rel, base.Key),
			})
		}
	}
	return out
}

// IsMigrationPath quickly tests if a path looks like a Flyway, Liquibase, Goose, golang-migrate, EF Core, Alembic, or Django migration file.
func IsMigrationPath(relPath string) bool {
	if _, ok := ParseFlywayFilename(relPath); ok {
		return true
	}
	if _, ok := ParseGoMigration(relPath, ""); ok {
		return true
	}
	if _, ok := ParseEFCoreMigration(relPath, ""); ok {
		return true
	}
	if _, ok := ParsePythonMigration(relPath, ""); ok {
		return true
	}
	low := strings.ToLower(filepath.ToSlash(relPath))
	return strings.Contains(low, "changelog") || strings.Contains(low, "liquibase") || strings.Contains(low, "migration")
}
