package cli

import (
	"bytes"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"regexp"
	"strings"
	"testing"

	"github.com/dev-codeforge-labs/agentomniguard/internal/config"
	"github.com/dev-codeforge-labs/agentomniguard/internal/rule"
)

func readDoc(t *testing.T, name string) string {
	t.Helper()
	data, err := os.ReadFile(filepath.Join("..", "..", filepath.FromSlash(name)))
	if err != nil {
		t.Fatal(err)
	}
	return strings.ReplaceAll(string(data), "\r\n", "\n")
}

func runDocumented(t *testing.T, args ...string) (int, string) {
	t.Helper()
	var out bytes.Buffer
	code := Run(args, IO{Stdin: strings.NewReader(""), Stdout: &out, Stderr: &out, Env: map[string]string{}, Cwd: t.TempDir()})
	return code, out.String()
}

func TestManualOnlyDescribesExistingOptions(t *testing.T) {
	flagName := regexp.MustCompile(`--[a-z][a-z-]*`)
	rows := regexp.MustCompile("(?m)^\\| `([a-z ]+[a-z])[^`]*`.*$").FindAllStringSubmatch(readDoc(t, "docs/USAGE.md"), -1)
	if len(rows) < 10 {
		t.Fatalf("command table not found: %v", rows)
	}
	for _, row := range rows {
		command := strings.Fields(row[1])
		if command[0] == "hook" { // never fails, whatever it receives
			continue
		}
		for _, name := range flagName.FindAllString(row[0], -1) {
			// With --help last the flags are parsed and nothing is executed.
			if code, out := runDocumented(t, append(command, name+"=true", "--help")...); code != ExitOK {
				t.Errorf("%s %s is documented but rejected: %s", row[1], name, out)
			}
		}
	}

	formats := regexp.MustCompile("`check [^`]*--format ([a-z|\\\\]+)").FindStringSubmatch(readDoc(t, "docs/USAGE.md"))
	if formats == nil {
		t.Fatal("the formats of check are not documented")
	}
	for _, format := range strings.Split(strings.ReplaceAll(formats[1], `\`, ""), "|") {
		if code, out := runDocumented(t, "check", "--format", format); code == ExitUsage {
			t.Errorf("check --format %s is documented but rejected: %s", format, out)
		}
	}
}

func TestManualConfigurationExampleIsValid(t *testing.T) {
	block := regexp.MustCompile("(?s)```yaml\n(.*?)```").FindStringSubmatch(readDoc(t, "docs/USAGE.md"))
	if block == nil {
		t.Fatal("no YAML example found")
	}
	file := filepath.Join(t.TempDir(), "agentomniguard.yml")
	mustWriteFile(t, file, block[1])
	loaded, err := config.Load(config.Sources{ProjectFile: file})
	if err != nil {
		t.Fatal(err)
	}
	if len(loaded.Warnings) > 0 {
		t.Errorf("documented keys that are ignored: %v", loaded.Warnings)
	}
	// Apart from the sections that are examples, the manual shows the default values.
	got, want := loaded.Config, config.Default()
	if len(got.Rules) == 0 || len(got.Arch.Rules) == 0 || len(got.Arch.Rules[0].MustNotDependOn) == 0 {
		t.Errorf("example rules were not read: %+v %+v", got.Rules, got.Arch)
	}
	got.Exclude, got.Rules, got.Arch = want.Exclude, want.Rules, want.Arch
	if !reflect.DeepEqual(got, want) {
		t.Errorf("documented defaults differ from the real ones:\n got %+v\nwant %+v", got, want)
	}
}

func TestRuleReferenceMatchesTheRegistry(t *testing.T) {
	ensureLanguagesRegistered()
	// Results of the build and the tests: they are not rules that can be listed or configured.
	external := map[string]bool{"AOG-COMP-001": true, "AOG-TEST-001": true}
	titles := make(map[string]string)
	for _, r := range rule.Default().List(nil, rule.Filter{}) {
		titles[r.ID] = r.Title
	}
	text := readDoc(t, "docs/RULES.md")

	documented := make(map[string]bool)
	for _, id := range regexp.MustCompile(`AOG-[A-Z]+-\d{3}`).FindAllString(text, -1) {
		documented[id] = true
		if titles[id] == "" && !external[id] {
			t.Errorf("%s is documented but does not exist", id)
		}
	}
	for _, m := range regexp.MustCompile("`(AOG-[A-Z]+-)(\\d{3})` – `AOG-[A-Z]+-(\\d{3})`").FindAllStringSubmatch(text, -1) {
		for id := range titles {
			if n, ok := strings.CutPrefix(id, m[1]); ok && n >= m[2] && n <= m[3] {
				documented[id] = true
			}
		}
	}
	for id := range titles {
		if !documented[id] {
			t.Errorf("%s (%s) is not documented", id, titles[id])
		}
	}

	// Each description must be about the same thing as the rule: they share at least one word.
	word := regexp.MustCompile(`[a-z]{4,}`)
	bullets := regexp.MustCompile("(?m)^- `(AOG-[A-Z]+-\\d{3})`: (.*)$").FindAllStringSubmatch(text, -1)
	if len(bullets) < 40 {
		t.Fatalf("rule descriptions not found: %d", len(bullets))
	}
	for _, b := range bullets {
		shared := false
		for _, w := range word.FindAllString(strings.ToLower(titles[b[1]]), -1) {
			shared = shared || strings.Contains(strings.ToLower(b[2]), w)
		}
		if !shared {
			t.Errorf("%s is documented as %q but it is %q", b[1], b[2], titles[b[1]])
		}
	}
	if want := fmt.Sprintf("all %d rules", len(titles)); !strings.Contains(readDoc(t, "README.md"), want) {
		t.Errorf("README.md does not say %q", want)
	}
}

func TestReadmeAsksForTheGoVersionOfTheModule(t *testing.T) {
	version := regexp.MustCompile(`(?m)^go (\S+)$`).FindStringSubmatch(readDoc(t, "go.mod"))
	if version == nil || !strings.Contains(readDoc(t, "README.md"), "Requires Go "+version[1]+" ") {
		t.Errorf("README.md does not ask for the Go version in go.mod: %v", version)
	}
}
