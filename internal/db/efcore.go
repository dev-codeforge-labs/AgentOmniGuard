package db

import (
	"fmt"
	"path/filepath"
	"regexp"
	"strings"

	"github.com/dev-codeforge-labs/agentomniguard/internal/change"
	"github.com/dev-codeforge-labs/agentomniguard/internal/model"
)

// EFCoreMigrationFile describes an Entity Framework Core timestamped migration file.
type EFCoreMigrationFile struct {
	Timestamp  string // 14-digit YYYYMMDDHHMMSS prefix
	Name       string
	IsDesigner bool
}

var (
	reEFCoreMigration = regexp.MustCompile(`^(\d{14})_([A-Za-z0-9_]+)(\.Designer)?\.cs$`)
)

// ParseEFCoreMigration detects EF Core migrations (YYYYMMDDHHMMSS_Name.cs) in Migrations/
// or C# files subclassing Migration. ModelSnapshot files are intentionally excluded.
func ParseEFCoreMigration(relPath, content string) (EFCoreMigrationFile, bool) {
	base := filepath.Base(relPath)
	if strings.HasSuffix(strings.ToLower(base), "modelsnapshot.cs") {
		return EFCoreMigrationFile{}, false
	}
	m := reEFCoreMigration.FindStringSubmatch(base)
	if m == nil {
		return EFCoreMigrationFile{}, false
	}
	lowPath := strings.ToLower(filepath.ToSlash(relPath))
	inMigDir := strings.Contains(lowPath, "/migrations/") || strings.HasPrefix(lowPath, "migrations/")
	isMigClass := strings.Contains(content, ": Migration") || strings.Contains(content, "[Migration(")
	if !inMigDir && !isMigClass && content != "" {
		return EFCoreMigrationFile{}, false
	}
	return EFCoreMigrationFile{
		Timestamp:  m[1],
		Name:       m[2],
		IsDesigner: m[3] != "",
	}, true
}

func checkEFCoreMigration(ctx MigrationContext, ef EFCoreMigrationFile) []model.Finding {
	var out []model.Finding
	rel := filepath.ToSlash(ctx.RelPath)

	// AOG-DB-003: duplicate EF Core timestamp among non-Designer migration files.
	if !ctx.Deleted && !ef.IsDesigner && ctx.BaselineText == "" {
		for _, sib := range ctx.SiblingPaths {
			if filepath.ToSlash(sib) == rel {
				continue
			}
			other, ok := ParseEFCoreMigration(sib, "")
			if !ok || other.IsDesigner {
				continue
			}
			if other.Timestamp == ef.Timestamp {
				msg := fmt.Sprintf("Duplicate EF Core migration timestamp %s (conflicts with %s).", ef.Timestamp, filepath.Base(sib))
				out = append(out, model.Finding{
					RuleID:      RuleMigrationDuplicate,
					Title:       "Duplicate migration version",
					Category:    model.CategoryMigration,
					Severity:    model.SeverityCritical,
					Engine:      "db",
					File:        rel,
					Line:        1,
					Message:     msg,
					Remediation: "Generate a fresh EF Core migration with 'dotnet ef migrations add' so timestamps are unique.",
					Fingerprint: change.ComputeFingerprint(RuleMigrationDuplicate, rel, ef.Timestamp),
				})
				break
			}
		}
	}

	if !ctx.Applied {
		return out
	}

	// AOG-DB-002: applied EF Core migration deleted or renamed.
	if ctx.Deleted || ctx.MovedFrom != "" {
		action := "deleted"
		if ctx.MovedFrom != "" {
			action = fmt.Sprintf("renamed from %s", filepath.Base(ctx.MovedFrom))
		}
		msg := fmt.Sprintf("Applied EF Core migration %s_%s was %s.", ef.Timestamp, ef.Name, action)
		out = append(out, model.Finding{
			RuleID:      RuleMigrationDeleted,
			Title:       "Migration renamed or deleted",
			Category:    model.CategoryMigration,
			Severity:    model.SeverityBlocker,
			Engine:      "db",
			File:        rel,
			Line:        1,
			Message:     msg,
			Remediation: "Restore the applied EF Core migration; create a new migration to revert schema changes.",
			Fingerprint: change.ComputeFingerprint(RuleMigrationDeleted, rel, ef.Timestamp),
		})
		return out
	}

	// AOG-DB-001: applied EF Core migration modified.
	if normalizeMigrationContent(ctx.BaselineText) != normalizeMigrationContent(ctx.CurrentText) {
		msg := fmt.Sprintf("Applied EF Core migration %s was modified after being committed.", filepath.Base(rel))
		out = append(out, model.Finding{
			RuleID:      RuleMigrationModified,
			Title:       "Applied migration modified",
			Category:    model.CategoryMigration,
			Severity:    model.SeverityBlocker,
			Engine:      "db",
			File:        rel,
			Line:        1,
			Message:     msg,
			Remediation: "Restore this migration exactly as committed and add a new EF Core migration for schema changes.",
			Fingerprint: change.ComputeFingerprint(RuleMigrationModified, rel, filepath.Base(rel)),
		})
	}
	return out
}
