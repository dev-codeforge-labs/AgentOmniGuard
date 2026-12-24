package db

import (
	"testing"

	"github.com/dev-codeforge-labs/agentomniguard/internal/model"
)

func TestFlywayChecksumAndRules(t *testing.T) {
	baseSQL := "CREATE TABLE users (id INT PRIMARY KEY);\n"
	// Line endings and blank lines must NOT change Flyway checksum (matches Flyway 10.10)
	sameSQL := "\uFEFFCREATE TABLE users (id INT PRIMARY KEY);\r\n\r\n"
	if FlywayChecksum(baseSQL) != FlywayChecksum(sameSQL) {
		t.Fatal("FlywayChecksum changed on BOM / CRLF / blank line")
	}

	// Unmodified checksum -> no finding
	if got := CheckMigration(MigrationContext{
		RelPath:      "db/migration/V1__init.sql",
		BaselineText: baseSQL,
		CurrentText:  sameSQL,
		Applied:      true,
	}); len(got) != 0 {
		t.Errorf("expected no findings on checksum-identical edit, got %+v", got)
	}

	// Real edit to applied Flyway migration -> BLOCKER AOG-DB-001
	mod := CheckMigration(MigrationContext{
		RelPath:      "db/migration/V1__init.sql",
		BaselineText: baseSQL,
		CurrentText:  "CREATE TABLE users (id BIGINT PRIMARY KEY);\n",
		Applied:      true,
	})
	if len(mod) != 1 || mod[0].RuleID != RuleMigrationModified || mod[0].Severity != model.SeverityBlocker {
		t.Fatalf("expected BLOCKER AOG-DB-001, got %+v", mod)
	}

	// Duplicate version: V1_0__other.sql conflicts with V1__init.sql -> CRITICAL AOG-DB-003
	dup := CheckMigration(MigrationContext{
		RelPath:      "db/migration/V1_0__other.sql",
		CurrentText:  "SELECT 1;\n",
		SiblingPaths: []string{"db/migration/V1__init.sql", "db/migration/V1_0__other.sql"},
	})
	if len(dup) != 1 || dup[0].RuleID != RuleMigrationDuplicate || dup[0].Severity != model.SeverityCritical {
		t.Fatalf("expected CRITICAL AOG-DB-003, got %+v", dup)
	}

	// Repeatable R__ migration may be edited freely
	if got := CheckMigration(MigrationContext{
		RelPath:      "db/migration/R__views.sql",
		BaselineText: "CREATE VIEW v AS SELECT 1;",
		CurrentText:  "CREATE VIEW v AS SELECT 2;",
		Applied:      true,
	}); len(got) != 0 {
		t.Errorf("repeatable R__ migration should be allowed, got %+v", got)
	}
}

func TestLiquibaseXMLYAMLAndFormattedSQL(t *testing.T) {
	baseXML := `<databaseChangeLog>
  <changeSet id="1" author="alice">
    <comment>initial</comment>
    <createTable tableName="orders"><column name="id" type="bigint"/></createTable>
  </changeSet>
  <changeSet id="2" author="alice" runOnChange="true">
    <sql>CREATE OR REPLACE VIEW v AS SELECT 1</sql>
  </changeSet>
</databaseChangeLog>`

	// Changing only <comment> or whitespace or runOnChange="true" changeSet -> no finding
	safeXML := `<databaseChangeLog>
  <changeSet id="1" author="alice">
    <comment>updated comment</comment>
    <createTable tableName="orders">  <column name="id" type="bigint"/> </createTable>
  </changeSet>
  <changeSet id="2" author="alice" runOnChange="true">
    <sql>CREATE OR REPLACE VIEW v AS SELECT 2</sql>
  </changeSet>
</databaseChangeLog>`
	if got := CheckMigration(MigrationContext{
		RelPath: "db/changelog/001.xml", BaselineText: baseXML, CurrentText: safeXML, Applied: true,
	}); len(got) != 0 {
		t.Errorf("expected 0 findings for comment/runOnChange edits, got %+v", got)
	}

	// Modifying applied changeSet id="1" -> BLOCKER AOG-DB-001
	badXML := `<databaseChangeLog>
  <changeSet id="1" author="alice">
    <createTable tableName="orders"><column name="id" type="varchar(36)"/></createTable>
  </changeSet>
  <changeSet id="2" author="alice" runOnChange="true">
    <sql>CREATE OR REPLACE VIEW v AS SELECT 1</sql>
  </changeSet>
</databaseChangeLog>`
	got := CheckMigration(MigrationContext{
		RelPath: "db/changelog/001.xml", BaselineText: baseXML, CurrentText: badXML, Applied: true,
	})
	if len(got) != 1 || got[0].RuleID != RuleMigrationModified || got[0].Severity != model.SeverityBlocker {
		t.Fatalf("expected BLOCKER AOG-DB-001, got %+v", got)
	}

	// Formatted SQL renaming id -> BLOCKER AOG-DB-002
	baseSQL := "--liquibase formatted sql\n--changeset bob:1\nCREATE TABLE t(id INT);\n"
	renamedSQL := "--liquibase formatted sql\n--changeset bob:1b\nCREATE TABLE t(id INT);\n"
	ren := CheckMigration(MigrationContext{
		RelPath: "db/changelog/001.sql", BaselineText: baseSQL, CurrentText: renamedSQL, Applied: true,
	})
	if len(ren) != 1 || ren[0].RuleID != RuleMigrationDeleted || ren[0].Severity != model.SeverityBlocker {
		t.Fatalf("expected BLOCKER AOG-DB-002 on renamed changeset, got %+v", ren)
	}
}

func TestGooseAndGolangMigrate(t *testing.T) {
	// Applied Goose SQL migration modified -> BLOCKER AOG-DB-001
	baseGoose := "-- +goose Up\nCREATE TABLE items (id INT);\n-- +goose Down\nDROP TABLE items;\n"
	curGoose := "-- +goose Up\nCREATE TABLE items (id BIGINT);\n-- +goose Down\nDROP TABLE items;\n"
	mod := CheckMigration(MigrationContext{
		RelPath:      "db/migrations/00001_create_items.sql",
		BaselineText: baseGoose,
		CurrentText:  curGoose,
		Applied:      true,
	})
	if len(mod) != 1 || mod[0].RuleID != RuleMigrationModified || mod[0].Severity != model.SeverityBlocker {
		t.Fatalf("expected BLOCKER AOG-DB-001 on modified Goose migration, got %+v", mod)
	}

	// golang-migrate .up.sql and .down.sql pair with same version must NOT trigger AOG-DB-003
	pair := CheckMigration(MigrationContext{
		RelPath:      "migrations/000002_orders.down.sql",
		CurrentText:  "DROP TABLE orders;\n",
		SiblingPaths: []string{"migrations/000002_orders.up.sql", "migrations/000002_orders.down.sql"},
	})
	if len(pair) != 0 {
		t.Errorf("expected 0 findings for valid golang-migrate up/down pair, got %+v", pair)
	}

	// Duplicate golang-migrate .up.sql version -> CRITICAL AOG-DB-003
	dup := CheckMigration(MigrationContext{
		RelPath:      "migrations/000002_other.up.sql",
		CurrentText:  "CREATE TABLE other(id INT);\n",
		SiblingPaths: []string{"migrations/000002_orders.up.sql", "migrations/000002_other.up.sql"},
	})
	if len(dup) != 1 || dup[0].RuleID != RuleMigrationDuplicate || dup[0].Severity != model.SeverityCritical {
		t.Fatalf("expected CRITICAL AOG-DB-003 for duplicate golang-migrate version, got %+v", dup)
	}

	// Deleted applied golang-migrate migration -> BLOCKER AOG-DB-002
	del := CheckMigration(MigrationContext{
		RelPath:      "migrations/000001_init.up.sql",
		BaselineText: "CREATE TABLE init(id INT);\n",
		Deleted:      true,
		Applied:      true,
	})
	if len(del) != 1 || del[0].RuleID != RuleMigrationDeleted || del[0].Severity != model.SeverityBlocker {
		t.Fatalf("expected BLOCKER AOG-DB-002 for deleted golang-migrate file, got %+v", del)
	}
}

func TestEFCoreMigrations(t *testing.T) {
	baseCS := "public partial class Init : Migration { protected override void Up(MigrationBuilder m) { m.CreateTable(\"Users\"); } }\n"
	curCS := "public partial class Init : Migration { protected override void Up(MigrationBuilder m) { m.CreateTable(\"Accounts\"); } }\n"

	// Modified applied EF Core migration -> BLOCKER AOG-DB-001
	mod := CheckMigration(MigrationContext{
		RelPath:      "Data/Migrations/20260115103000_Init.cs",
		BaselineText: baseCS,
		CurrentText:  curCS,
		Applied:      true,
	})
	if len(mod) != 1 || mod[0].RuleID != RuleMigrationModified || mod[0].Severity != model.SeverityBlocker {
		t.Fatalf("expected BLOCKER AOG-DB-001 on modified EF Core migration, got %+v", mod)
	}

	// Designer pair with same timestamp must NOT trigger AOG-DB-003
	pair := CheckMigration(MigrationContext{
		RelPath:      "Data/Migrations/20260115103000_Init.cs",
		CurrentText:  baseCS,
		SiblingPaths: []string{"Data/Migrations/20260115103000_Init.cs", "Data/Migrations/20260115103000_Init.Designer.cs"},
	})
	if len(pair) != 0 {
		t.Errorf("expected 0 findings for .cs + .Designer.cs pair, got %+v", pair)
	}

	// Duplicate timestamp across two non-Designer migrations -> CRITICAL AOG-DB-003
	dup := CheckMigration(MigrationContext{
		RelPath:      "Data/Migrations/20260115103000_Other.cs",
		CurrentText:  baseCS,
		SiblingPaths: []string{"Data/Migrations/20260115103000_Init.cs", "Data/Migrations/20260115103000_Other.cs"},
	})
	if len(dup) != 1 || dup[0].RuleID != RuleMigrationDuplicate || dup[0].Severity != model.SeverityCritical {
		t.Fatalf("expected CRITICAL AOG-DB-003 on duplicate EF Core timestamp, got %+v", dup)
	}

	// ModelSnapshot.cs is NOT treated as an immutable migration
	snap := CheckMigration(MigrationContext{
		RelPath:      "Data/Migrations/AppDbContextModelSnapshot.cs",
		BaselineText: "class AppDbContextModelSnapshot {}",
		CurrentText:  "class AppDbContextModelSnapshot { int x; }",
		Applied:      true,
	})
	if len(snap) != 0 {
		t.Errorf("ModelSnapshot.cs should be editable, got %+v", snap)
	}
}

func TestAlembicAndDjangoMigrations(t *testing.T) {
	// Applied Alembic migration modified -> BLOCKER AOG-DB-001
	baseAlembic := "from alembic import op\nrevision = 'a1b2c3d4'\ndown_revision = None\ndef upgrade():\n    op.create_table('users')\n"
	curAlembic := "from alembic import op\nrevision = 'a1b2c3d4'\ndown_revision = None\ndef upgrade():\n    op.create_table('accounts')\n"
	modA := CheckMigration(MigrationContext{
		RelPath:      "alembic/versions/a1b2c3d4_init.py",
		BaselineText: baseAlembic,
		CurrentText:  curAlembic,
		Applied:      true,
	})
	if len(modA) != 1 || modA[0].RuleID != RuleMigrationModified || modA[0].Severity != model.SeverityBlocker {
		t.Fatalf("expected BLOCKER AOG-DB-001 on modified Alembic migration, got %+v", modA)
	}

	// Deleted applied Django migration -> BLOCKER AOG-DB-002
	baseDjango := "from django.db import migrations\nclass Migration(migrations.Migration):\n    operations = []\n"
	delD := CheckMigration(MigrationContext{
		RelPath:      "orders/migrations/0001_initial.py",
		BaselineText: baseDjango,
		Deleted:      true,
		Applied:      true,
	})
	if len(delD) != 1 || delD[0].RuleID != RuleMigrationDeleted || delD[0].Severity != model.SeverityBlocker {
		t.Fatalf("expected BLOCKER AOG-DB-002 on deleted Django migration, got %+v", delD)
	}

	// Duplicate Django migration number -> CRITICAL AOG-DB-003
	dupD := CheckMigration(MigrationContext{
		RelPath:      "orders/migrations/0002_add_notes.py",
		CurrentText:  baseDjango,
		SiblingPaths: []string{"orders/migrations/0002_add_index.py", "orders/migrations/0002_add_notes.py"},
	})
	if len(dupD) != 1 || dupD[0].RuleID != RuleMigrationDuplicate || dupD[0].Severity != model.SeverityCritical {
		t.Fatalf("expected CRITICAL AOG-DB-003 on duplicate Django migration, got %+v", dupD)
	}

	// __init__.py inside migrations/ must NOT be flagged
	initPy := CheckMigration(MigrationContext{
		RelPath:      "orders/migrations/__init__.py",
		BaselineText: "",
		CurrentText:  "# package\n",
		Applied:      true,
	})
	if len(initPy) != 0 {
		t.Errorf("__init__.py should not be flagged as a migration, got %+v", initPy)
	}
}
