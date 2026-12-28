package cli

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// goDebt is old code with a BLOCKER: a query built by concatenation.
const goDebt = `package old

import (
	"database/sql"
	"fmt"
)

func Find(db *sql.DB, name string) (*sql.Rows, error) {
	fmt.Println("searching")
	return db.Query("SELECT id FROM users WHERE name = '" + name + "'")
}
`

const newDebt = `
func Drop(db *sql.DB, name string) error {
	_, err := db.Exec("DELETE FROM users WHERE name = '" + name + "'")
	return err
}
`

func TestDebtOfAMovedFileIsNotNew(t *testing.T) {
	t.Parallel()
	for name, move := range map[string]func(s *session){
		"git mv": func(s *session) { runGit(s.t, s.root, "mv", "old", "fresh") },
		"mv": func(s *session) {
			if err := os.Rename(filepath.Join(s.root, "old"), filepath.Join(s.root, "fresh")); err != nil {
				s.t.Fatal(err)
			}
		},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			s := newSession(t, t.TempDir())
			goModule(s, map[string]string{
				"old/find.go":      goDebt,
				"old/find_test.go": "package old\n\nimport \"testing\"\n\nfunc TestNothing(t *testing.T) {\n\tif 1 > 2 {\n\t\tt.Error(\"broken\")\n\t}\n}\n",
				"main.go":          "package x\n",
			})
			s.commitAll(s.root)
			s.prompt()
			move(s)
			s.mustAllow(s.stop())

			// What the agent adds to the moved file is still its own.
			s.prompt()
			s.write("fresh/find.go", goDebt+newDebt)
			code, out := s.stop()
			s.mustBlock(code, out, "1 blocking", "fresh/find.go:14")
		})
	}
}

func TestMovingAPackageThatIsStillImportedBlocks(t *testing.T) {
	t.Parallel()
	s := newSession(t, t.TempDir())
	goModule(s, map[string]string{
		"old/a.go": "package old\n\nfunc A() int { return 1 }\n",
		"use/u.go": "package use\n\nimport \"example.com/x/old\"\n\nfunc U() int { return old.A() }\n",
	})
	s.commitAll(s.root)
	s.prompt()
	runGit(t, s.root, "mv", "old", "fresh")
	code, out := s.stop()
	s.mustBlock(code, out, "use/u.go:3", "example.com/x/old")
}

func TestMovingAnAppliedMigrationBlocks(t *testing.T) {
	t.Parallel()
	for _, staged := range []bool{true, false} {
		s := newSession(t, t.TempDir())
		goModule(s, map[string]string{"db/migration/V1__init.sql": "CREATE TABLE users (id INT PRIMARY KEY);\n"})
		s.commitAll(s.root)
		s.prompt()
		runGit(t, s.root, "mv", "db/migration/V1__init.sql", "db/migration/V2__init.sql")
		if !staged {
			runGit(t, s.root, "reset", "-q")
		}
		code, out := s.stop()
		s.mustBlock(code, out, "AOG-DB-002", "V1__init.sql")
	}
}

func TestDebtInFilesOutsideGitIsNotBlamedOnTheAgent(t *testing.T) {
	t.Parallel()
	s := newSession(t, t.TempDir())
	goModule(s, map[string]string{"a.go": "package x\n", "sub/mod.go": "package old\n"})
	s.commitAll(s.root)
	s.write("draft/find.go", goDebt) // never added to git
	s.write("shell/find.go", goDebt) // same, but the agent will edit it with sed
	s.write("sub/mod.go", goDebt)    // tracked, with uncommitted work of the user
	s.write("db/migration/V9__draft.sql", "CREATE TABLE a (id INT);\n")

	s.prompt()
	for _, dir := range []string{"draft/find.go", "sub/mod.go"} {
		s.write(dir, strings.Replace(goDebt, "searching", "looking", 1))
		s.mustAllow(s.wrote(dir))
	}
	s.write("shell/find.go", strings.Replace(goDebt, "searching", "looking", 1))
	s.write("db/migration/V9__draft.sql", "CREATE TABLE b (id INT);\n") // never committed, so never applied
	s.mustAllow(s.wrote("db/migration/V9__draft.sql"))
	s.mustAllow(s.stop())

	s.write("draft/find.go", goDebt+newDebt)
	code, out := s.wrote("draft/find.go")
	s.mustBlock(code, out, "1 blocking", "draft/find.go:14")
}

func TestProblemsAddedByShellStayNewInLaterTurns(t *testing.T) {
	t.Parallel()
	s := newSession(t, t.TempDir())
	goModule(s, map[string]string{"a.go": "package x\n"})
	s.commitAll(s.root)
	s.prompt()
	s.write("shell.go", strings.Replace(goDebt, "package old", "package x", 1))
	code, out := s.stop()
	s.mustBlock(code, out, "shell.go:10")
	s.prompt() // the user insists; the broken file must not become the new normal
	code, out = s.stop()
	s.mustBlock(code, out, "shell.go:10")
}
