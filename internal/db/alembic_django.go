package db

import (
	"fmt"
	"path/filepath"
	"regexp"
	"strings"

	"github.com/dev-codeforge-labs/agentomniguard/internal/change"
	"github.com/dev-codeforge-labs/agentomniguard/internal/model"
)

// PythonMigrationFile describes an Alembic or Django migration file.
type PythonMigrationFile struct {
	Tool    string // "Alembic" or "Django"
	Version string // revision ID (Alembic) or canonical numeric prefix (Django)
	RawVer  string
}

var (
	reDjangoMigration = regexp.MustCompile(`^(\d{4,})_([A-Za-z0-9_]+)\.py$`)
	reAlembicFilename = regexp.MustCompile(`^([A-Za-z0-9]+)_([A-Za-z0-9_-]+)\.py$`)
	reAlembicRevision = regexp.MustCompile(`(?m)^revision(?:\s*:\s*[^=]+)?\s*=\s*['"]([^'"]+)['"]`)
)

// ParsePythonMigration detects Alembic (versions/*.py) and Django (migrations/NNNN_*.py) migrations.
func ParsePythonMigration(relPath, content string) (PythonMigrationFile, bool) {
	base := filepath.Base(relPath)
	lowBase := strings.ToLower(base)
	if !strings.HasSuffix(lowBase, ".py") || lowBase == "__init__.py" {
		return PythonMigrationFile{}, false
	}
	slash := strings.ToLower(filepath.ToSlash(relPath))

	// 1. Django migrations: .../migrations/0001_initial.py (or class Migration)
	inMigDir := strings.Contains(slash, "/migrations/") || strings.HasPrefix(slash, "migrations/")
	inVersionsDir := strings.Contains(slash, "/versions/") || strings.HasPrefix(slash, "versions/")

	if m := reDjangoMigration.FindStringSubmatch(base); m != nil && (inMigDir || strings.Contains(content, "class Migration")) && !inVersionsDir {
		if content != "" && !strings.Contains(content, "class Migration") && !strings.Contains(content, "migrations.") {
			return PythonMigrationFile{}, false
		}
		canon := strings.TrimLeft(m[1], "0")
		if canon == "" {
			canon = "0"
		}
		return PythonMigrationFile{
			Tool:    "Django",
			Version: canon,
			RawVer:  m[1],
		}, true
	}

	// 2. Alembic migrations: .../versions/<rev>_<slug>.py or content declaring revision + upgrade()
	isAlembicContent := strings.Contains(content, "def upgrade(") && reAlembicRevision.MatchString(content)
	if inVersionsDir || isAlembicContent {
		if content != "" && !isAlembicContent && !strings.Contains(content, "from alembic") && !strings.Contains(content, "import alembic") {
			return PythonMigrationFile{}, false
		}
		ver := ""
		if rm := reAlembicRevision.FindStringSubmatch(content); rm != nil {
			ver = rm[1]
		} else if fm := reAlembicFilename.FindStringSubmatch(base); fm != nil {
			ver = fm[1]
		} else {
			ver = strings.TrimSuffix(base, filepath.Ext(base))
		}
		return PythonMigrationFile{
			Tool:    "Alembic",
			Version: strings.ToLower(ver),
			RawVer:  ver,
		}, true
	}

	return PythonMigrationFile{}, false
}

func checkPythonMigration(ctx MigrationContext, pm PythonMigrationFile) []model.Finding {
	var out []model.Finding
	rel := filepath.ToSlash(ctx.RelPath)

	// AOG-DB-003: duplicate Django migration number or Alembic revision prefix in the same directory.
	if !ctx.Deleted && ctx.BaselineText == "" {
		for _, sib := range ctx.SiblingPaths {
			if filepath.ToSlash(sib) == rel {
				continue
			}
			other, ok := ParsePythonMigration(sib, "")
			if !ok || other.Tool != pm.Tool {
				continue
			}
			if other.Version == pm.Version {
				msg := fmt.Sprintf("Duplicate %s migration version %s (conflicts with %s).", pm.Tool, pm.RawVer, filepath.Base(sib))
				fix := "Assign the next unique migration version or regenerate with the migration CLI."
				if pm.Tool == "Django" {
					fix = "Run 'python manage.py makemigrations --merge' or assign the next unused migration number."
				} else if pm.Tool == "Alembic" {
					fix = "Generate a fresh revision with 'alembic revision' so revision IDs stay unique."
				}
				out = append(out, model.Finding{
					RuleID:      RuleMigrationDuplicate,
					Title:       "Duplicate migration version",
					Category:    model.CategoryMigration,
					Severity:    model.SeverityCritical,
					Engine:      "db",
					File:        rel,
					Line:        1,
					Message:     msg,
					Remediation: fix,
					Fingerprint: change.ComputeFingerprint(RuleMigrationDuplicate, rel, pm.Version),
				})
				break
			}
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
		msg := fmt.Sprintf("Applied %s migration %s was %s.", pm.Tool, filepath.Base(rel), action)
		out = append(out, model.Finding{
			RuleID:      RuleMigrationDeleted,
			Title:       "Migration renamed or deleted",
			Category:    model.CategoryMigration,
			Severity:    model.SeverityBlocker,
			Engine:      "db",
			File:        rel,
			Line:        1,
			Message:     msg,
			Remediation: fmt.Sprintf("Restore the applied %s migration; create a new migration to reverse schema changes.", pm.Tool),
			Fingerprint: change.ComputeFingerprint(RuleMigrationDeleted, rel, pm.Version),
		})
		return out
	}

	// AOG-DB-001: applied migration modified.
	if normalizeMigrationContent(ctx.BaselineText) != normalizeMigrationContent(ctx.CurrentText) {
		msg := fmt.Sprintf("Applied %s migration %s was modified after being committed.", pm.Tool, filepath.Base(rel))
		out = append(out, model.Finding{
			RuleID:      RuleMigrationModified,
			Title:       "Applied migration modified",
			Category:    model.CategoryMigration,
			Severity:    model.SeverityBlocker,
			Engine:      "db",
			File:        rel,
			Line:        1,
			Message:     msg,
			Remediation: fmt.Sprintf("Restore this %s migration exactly as committed and add a new migration for schema changes.", pm.Tool),
			Fingerprint: change.ComputeFingerprint(RuleMigrationModified, rel, filepath.Base(rel)),
		})
	}
	return out
}
