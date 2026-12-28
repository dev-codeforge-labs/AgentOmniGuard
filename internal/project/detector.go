package project

import (
	"encoding/json"
	"encoding/xml"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
)

var ignoredDirs = map[string]bool{
	".git":            true,
	".agentomniguard": true,
	".javaguard":      true,
	"node_modules":    true,
	"target":          true,
	"build":           true,
	"bin":             true,
	"obj":             true,
	".venv":           true,
	"venv":            true,
	"__pycache__":     true,
	"dist":            true,
	".next":           true,
	".angular":        true,
	".gradle":         true,
	".idea":           true,
	".vscode":         true,
	"vendor":          true,
}

// Detect walks projectRoot to discover all language stacks, modules, and frameworks.
func Detect(projectRoot string) (Repository, error) {
	absRoot, err := filepath.Abs(projectRoot)
	if err != nil {
		return Repository{}, err
	}
	repo := Repository{Root: absRoot}

	mavenSubmodules := make(map[string]bool)
	gradleSubprojects := make(map[string]bool)
	cargoMembers := make(map[string]bool)

	var dirs []string
	err = filepath.WalkDir(absRoot, func(path string, d fs.DirEntry, walkErr error) error {
		if walkErr != nil {
			return nil
		}
		if d.IsDir() {
			if path != absRoot && ignoredDirs[d.Name()] {
				return filepath.SkipDir
			}
			dirs = append(dirs, path)
		}
		return nil
	})
	if err != nil {
		return Repository{}, err
	}
	sort.Strings(dirs) // parent directories before children

	for _, dir := range dirs {
		rel := relDir(absRoot, dir)

		// Java: Maven
		if fileExists(filepath.Join(dir, "pom.xml")) && !mavenSubmodules[dir] {
			st, subs := detectMaven(absRoot, dir, rel)
			for _, sub := range subs {
				mavenSubmodules[sub] = true
			}
			repo.Stacks = append(repo.Stacks, st)
		}

		// Java: Gradle
		if !gradleSubprojects[dir] && (fileExists(filepath.Join(dir, "settings.gradle")) ||
			fileExists(filepath.Join(dir, "settings.gradle.kts")) ||
			fileExists(filepath.Join(dir, "build.gradle")) ||
			fileExists(filepath.Join(dir, "build.gradle.kts"))) {
			st, subs := detectGradle(absRoot, dir, rel)
			for _, sub := range subs {
				gradleSubprojects[sub] = true
			}
			repo.Stacks = append(repo.Stacks, st)
		}

		// Go
		if fileExists(filepath.Join(dir, "go.mod")) {
			repo.Stacks = append(repo.Stacks, detectGo(dir, rel))
		}

		// C# / .NET
		if csprojs := globExt(dir, ".csproj"); len(csprojs) > 0 {
			repo.Stacks = append(repo.Stacks, detectCSharp(absRoot, dir, rel, csprojs))
		}

		// Python
		if fileExists(filepath.Join(dir, "pyproject.toml")) ||
			fileExists(filepath.Join(dir, "requirements.txt")) ||
			fileExists(filepath.Join(dir, "setup.py")) {
			repo.Stacks = append(repo.Stacks, detectPython(dir, rel))
		}

		// Rust
		if fileExists(filepath.Join(dir, "Cargo.toml")) && !cargoMembers[dir] {
			st, subs := detectRust(absRoot, dir, rel)
			for _, sub := range subs {
				cargoMembers[sub] = true
			}
			repo.Stacks = append(repo.Stacks, st)
		}

		// TypeScript / React / Angular
		if fileExists(filepath.Join(dir, "package.json")) {
			repo.Stacks = append(repo.Stacks, detectNodeStacks(dir, rel)...)
		}
	}

	expandReferences(repo.Stacks)
	return repo, nil
}

// expandReferences adds to every .NET project what its references need in turn.
func expandReferences(stacks []Stack) {
	direct := make(map[string][]string)
	for _, st := range stacks {
		if st.Kind == StackCSharp {
			direct[st.RelRoot] = st.References
		}
	}
	for i := range stacks {
		seen := map[string]bool{stacks[i].RelRoot: true}
		var all []string
		for pending := stacks[i].References; len(pending) > 0; pending = pending[1:] {
			if ref := pending[0]; !seen[ref] {
				seen[ref] = true
				all = append(all, ref)
				pending = append(pending[:len(pending):len(pending)], direct[ref]...)
			}
		}
		sort.Strings(all)
		stacks[i].References = all
	}
}

// --- Java Maven ---

type pomXML struct {
	ArtifactID string `xml:"artifactId"`
	Parent     pomDep `xml:"parent"`
	Modules    struct {
		Module []string `xml:"module"`
	} `xml:"modules"`
	Properties struct {
		Entries []pomProp `xml:",any"`
	} `xml:"properties"`
	Dependencies struct {
		Dependency []pomDep `xml:"dependency"`
	} `xml:"dependencies"`
	Managed []pomDep `xml:"dependencyManagement>dependencies>dependency"`
	Build   struct {
		SourceDirectory     string `xml:"sourceDirectory"`
		TestSourceDirectory string `xml:"testSourceDirectory"`
	} `xml:"build"`
}

type pomProp struct {
	XMLName xml.Name
	Value   string `xml:",chardata"`
}

type pomDep struct {
	GroupID    string `xml:"groupId"`
	ArtifactID string `xml:"artifactId"`
	Version    string `xml:"version"`
}

func detectMaven(repoRoot, dir, rel string) (Stack, []string) {
	pom := parsePom(filepath.Join(dir, "pom.xml"))
	frameworks := map[string]bool{}
	props := map[string]string{} // modules inherit the properties of the poms above them
	release := extractJavaReleaseFromPom(pom)
	addPomFrameworks(pom, props, frameworks)

	var modules []Module
	var subDirs []string
	var walkMods func(parentDir string, parentPom pomXML)
	walkMods = func(parentDir string, parentPom pomXML) {
		for _, m := range parentPom.Modules.Module {
			m = strings.TrimSpace(m)
			if m == "" {
				continue
			}
			modDir := filepath.Clean(filepath.Join(parentDir, m))
			if !fileExists(filepath.Join(modDir, "pom.xml")) {
				continue
			}
			subDirs = append(subDirs, modDir)
			subPom := parsePom(filepath.Join(modDir, "pom.xml"))
			addPomFrameworks(subPom, props, frameworks)
			if r := extractJavaReleaseFromPom(subPom); r > 0 && release == 0 {
				release = r
			}
			modules = append(modules, mavenModule(repoRoot, modDir, subPom))
			walkMods(modDir, subPom)
		}
	}
	walkMods(dir, pom)

	if len(modules) == 0 {
		modules = append(modules, mavenModule(repoRoot, dir, pom))
	}
	if release == 0 {
		release = 21
	}

	return Stack{
		Kind:        StackJava,
		RelRoot:     rel,
		AbsRoot:     dir,
		BuildTool:   ToolMaven,
		Modules:     modules,
		Frameworks:  sortedKeys(frameworks),
		JavaRelease: release,
	}, subDirs
}

func mavenModule(repoRoot, dir string, pom pomXML) Module {
	src := strings.TrimSpace(pom.Build.SourceDirectory)
	if src == "" {
		src = "src/main/java"
	}
	testSrc := strings.TrimSpace(pom.Build.TestSourceDirectory)
	if testSrc == "" {
		testSrc = "src/test/java"
	}
	name := strings.TrimSpace(pom.ArtifactID)
	if name == "" {
		name = filepath.Base(dir)
	}
	return Module{
		Name:        name,
		RelPath:     relDir(repoRoot, dir),
		AbsPath:     dir,
		SourceRoots: []string{filepath.ToSlash(src)},
		TestRoots:   []string{filepath.ToSlash(testSrc)},
	}
}

func parsePom(path string) pomXML {
	data, err := os.ReadFile(path)
	if err != nil {
		return pomXML{}
	}
	var p pomXML
	_ = xml.Unmarshal(data, &p)
	return p
}

func extractJavaReleaseFromPom(p pomXML) int {
	for _, key := range []string{"maven.compiler.release", "java.version", "maven.compiler.target", "maven.compiler.source"} {
		for _, prop := range p.Properties.Entries {
			if prop.XMLName.Local == key {
				if v := parseJavaVersion(prop.Value); v > 0 {
					return v
				}
			}
		}
	}
	return 0
}

func parseJavaVersion(raw string) int {
	s := strings.TrimSpace(raw)
	s = strings.TrimPrefix(s, "1.")
	n, err := strconv.Atoi(s)
	if err != nil || n < 8 {
		return 0
	}
	return n
}

func addPomFrameworks(p pomXML, props map[string]string, out map[string]bool) {
	for _, e := range p.Properties.Entries {
		props[e.XMLName.Local] = strings.TrimSpace(e.Value)
	}
	version := func(d pomDep) string {
		v := strings.TrimSpace(d.Version)
		if key, ok := strings.CutPrefix(v, "${"); ok {
			return props[strings.TrimSuffix(key, "}")]
		}
		return v
	}
	const bootGroup = "org.springframework.boot"
	if strings.TrimSpace(p.Parent.GroupID) == bootGroup {
		detectJavaDependencyFrameworks(bootGroup, "", version(p.Parent), out)
	}
	for _, d := range p.Managed { // imported BOMs only set the version of what the modules use
		if strings.TrimSpace(d.GroupID) == bootGroup {
			markBootGeneration(version(d), out)
		}
	}
	for _, d := range p.Dependencies.Dependency {
		g := strings.ToLower(strings.TrimSpace(d.GroupID))
		a := strings.ToLower(strings.TrimSpace(d.ArtifactID))
		detectJavaDependencyFrameworks(g, a, version(d), out)
	}
}

// markBootGeneration tells Spring Boot 3+ (jakarta.*) from Boot 1 and 2 (javax.*).
func markBootGeneration(version string, out map[string]bool) {
	major, _, _ := strings.Cut(strings.TrimSpace(version), ".")
	if n, err := strconv.Atoi(major); err != nil {
		return
	} else if n >= 3 {
		out["jakarta"] = true
	} else {
		out["spring-boot-2"] = true
	}
}

func detectJavaDependencyFrameworks(g, a, version string, out map[string]bool) {
	if strings.Contains(g, "org.springframework.boot") || strings.Contains(a, "spring-boot") {
		out["spring-boot"] = true
		out["spring-framework"] = true
		if strings.Contains(g, "org.springframework.boot") {
			markBootGeneration(version, out)
		}
	}
	if strings.Contains(g, "org.springframework") {
		out["spring-framework"] = true
	}
	if strings.Contains(a, "spring-data-jpa") || strings.Contains(a, "starter-data-jpa") {
		out["spring-data-jpa"] = true
		out["hibernate"] = true
	}
	if strings.Contains(g, "org.hibernate") {
		out["hibernate"] = true
	}
	if strings.HasPrefix(g, "jakarta.") {
		out["jakarta"] = true
	}
	if strings.HasPrefix(g, "javax.") {
		out["javax"] = true
	}
	if strings.Contains(g, "projectlombok") || a == "lombok" {
		out["lombok"] = true
	}
	if strings.Contains(g, "mapstruct") || strings.Contains(a, "mapstruct") {
		out["mapstruct"] = true
	}
	if strings.Contains(g, "org.junit.jupiter") || strings.Contains(a, "junit-jupiter") {
		out["junit5"] = true
	} else if g == "junit" {
		out["junit4"] = true
	}
	if strings.Contains(g, "mockito") {
		out["mockito"] = true
	}
	if strings.Contains(g, "testcontainers") {
		out["testcontainers"] = true
	}
}

// --- Java Gradle ---

var (
	gradleCommentRe = regexp.MustCompile(`(?s:/\*.*?\*/)|(?m:(?:^|\s)//.*$)`)
	gradleIncludeRe = regexp.MustCompile(`\binclude\b\s*\(?\s*(['"][^'"]+['"](?:\s*,\s*['"][^'"]+['"])*)`)
	gradleQuotedRe  = regexp.MustCompile(`['"]([^'"]+)['"]`)
	gradleBootRe    = regexp.MustCompile(`org\.springframework\.boot(?:['"]\s*\)?\s*version\s*\(?\s*['"]|:[\w.-]+:)(\d+\.)`)
	gradleJavaVerRe = regexp.MustCompile(`(?:languageVersion\.set\s*\(\s*JavaLanguageVersion\.of\s*\(\s*|sourceCompatibility\s*=\s*(?:JavaVersion\.VERSION_)?['"]?(?:1\.)?)(\d+)`)
)

func detectGradle(repoRoot, dir, rel string) (Stack, []string) {
	frameworks := map[string]bool{}
	release := 21
	var subDirs []string
	var modules []Module

	for _, name := range []string{"build.gradle.kts", "build.gradle"} {
		if data, err := os.ReadFile(filepath.Join(dir, name)); err == nil {
			txt := string(data)
			if m := gradleJavaVerRe.FindStringSubmatch(txt); m != nil {
				if v := parseJavaVersion(m[1]); v > 0 {
					release = v
				}
			}
			scanTextFrameworks(txt, frameworks)
			for _, m := range gradleBootRe.FindAllStringSubmatch(txt, -1) {
				frameworks["spring-boot"] = true
				markBootGeneration(m[1], frameworks)
			}
		}
	}

	for _, name := range []string{"settings.gradle.kts", "settings.gradle"} {
		if data, err := os.ReadFile(filepath.Join(dir, name)); err == nil {
			var included [][]string
			for _, m := range gradleIncludeRe.FindAllStringSubmatch(gradleCommentRe.ReplaceAllString(string(data), ""), -1) {
				included = append(included, gradleQuotedRe.FindAllStringSubmatch(m[1], -1)...)
			}
			for _, m := range included {
				sub := strings.TrimPrefix(m[1], ":")
				sub = strings.ReplaceAll(sub, ":", string(filepath.Separator))
				subPath := filepath.Join(dir, sub)
				if info, err := os.Stat(subPath); err == nil && info.IsDir() {
					subDirs = append(subDirs, subPath)
					modules = append(modules, Module{
						Name:        filepath.Base(subPath),
						RelPath:     relDir(repoRoot, subPath),
						AbsPath:     subPath,
						SourceRoots: []string{"src/main/java"},
						TestRoots:   []string{"src/test/java"},
					})
				}
			}
		}
	}
	if len(modules) == 0 {
		modules = append(modules, Module{
			Name:        filepath.Base(dir),
			RelPath:     rel,
			AbsPath:     dir,
			SourceRoots: []string{"src/main/java"},
			TestRoots:   []string{"src/test/java"},
		})
	}
	return Stack{
		Kind:        StackJava,
		RelRoot:     rel,
		AbsRoot:     dir,
		BuildTool:   ToolGradle,
		Modules:     modules,
		Frameworks:  sortedKeys(frameworks),
		JavaRelease: release,
	}, subDirs
}

func scanTextFrameworks(txt string, out map[string]bool) {
	low := strings.ToLower(txt)
	checks := map[string]string{
		"spring-boot":    "spring-boot",
		"springframework": "spring-framework",
		"data-jpa":       "spring-data-jpa",
		"hibernate":      "hibernate",
		"jakarta.":       "jakarta",
		"lombok":         "lombok",
		"junit-jupiter":  "junit5",
		"mockito":        "mockito",
		"testcontainers": "testcontainers",
	}
	for needle, fw := range checks {
		if strings.Contains(low, needle) {
			out[fw] = true
		}
	}
}

// --- Go ---

func detectGo(dir, rel string) Stack {
	frameworks := map[string]bool{}
	if data, err := os.ReadFile(filepath.Join(dir, "go.mod")); err == nil {
		low := strings.ToLower(string(data))
		for needle, fw := range map[string]string{
			"github.com/gin-gonic/gin": "gin",
			"github.com/labstack/echo": "echo",
			"github.com/gofiber/fiber": "fiber",
			"gorm.io/gorm":             "gorm",
			"github.com/jmoiron/sqlx":  "sqlx",
		} {
			if strings.Contains(low, needle) {
				frameworks[fw] = true
			}
		}
	}
	return Stack{
		Kind:       StackGo,
		RelRoot:    rel,
		AbsRoot:    dir,
		BuildTool:  ToolGo,
		Frameworks: sortedKeys(frameworks),
	}
}

// --- C# / .NET ---

var projectReferenceRe = regexp.MustCompile(`<ProjectReference\s[^>]*?Include\s*=\s*["']([^"']+)["']`)

func detectCSharp(repoRoot, dir, rel string, csprojs []string) Stack {
	frameworks := map[string]bool{}
	references := map[string]bool{}
	for _, p := range csprojs {
		if data, err := os.ReadFile(p); err == nil {
			for _, m := range projectReferenceRe.FindAllStringSubmatch(string(data), -1) {
				target := filepath.Join(dir, filepath.FromSlash(strings.ReplaceAll(m[1], `\`, "/")))
				if fileExists(target) {
					references[relDir(repoRoot, filepath.Dir(target))] = true
				}
			}
			low := strings.ToLower(string(data))
			for needle, fw := range map[string]string{
				"microsoft.net.sdk.web":          "aspnet-core",
				"microsoft.aspnetcore":           "aspnet-core",
				"microsoft.entityframeworkcore":  "ef-core",
				"xunit":                          "xunit",
				"nunit":                          "nunit",
				"mstest":                         "mstest",
			} {
				if strings.Contains(low, needle) {
					frameworks[fw] = true
				}
			}
		}
	}
	return Stack{
		Kind:       StackCSharp,
		RelRoot:    rel,
		AbsRoot:    dir,
		BuildTool:  ToolDotnet,
		Frameworks: sortedKeys(frameworks),
		References: sortedKeys(references),
	}
}

// --- Python ---

func detectPython(dir, rel string) Stack {
	frameworks := map[string]bool{}
	for _, name := range []string{"pyproject.toml", "requirements.txt", "requirements-dev.txt", "setup.py"} {
		if data, err := os.ReadFile(filepath.Join(dir, name)); err == nil {
			low := strings.ToLower(string(data))
			for needle, fw := range map[string]string{
				"django":     "django",
				"fastapi":    "fastapi",
				"flask":      "flask",
				"sqlalchemy": "sqlalchemy",
				"alembic":    "alembic",
				"pytest":     "pytest",
			} {
				if strings.Contains(low, needle) {
					frameworks[fw] = true
				}
			}
		}
	}
	return Stack{
		Kind:       StackPython,
		RelRoot:    rel,
		AbsRoot:    dir,
		BuildTool:  ToolPytest,
		Frameworks: sortedKeys(frameworks),
	}
}

// --- Rust ---

var cargoMembersRe = regexp.MustCompile(`members\s*=\s*\[([^\]]*)\]`)
var quotedStrRe = regexp.MustCompile(`"([^"]+)"`)

func detectRust(repoRoot, dir, rel string) (Stack, []string) {
	frameworks := map[string]bool{}
	var subDirs []string
	var modules []Module

	if data, err := os.ReadFile(filepath.Join(dir, "Cargo.toml")); err == nil {
		txt := string(data)
		low := strings.ToLower(txt)
		for needle, fw := range map[string]string{
			"tokio":      "tokio",
			"actix-web":  "actix",
			"axum":       "axum",
			"sqlx":       "sqlx",
			"diesel":     "diesel",
		} {
			if strings.Contains(low, needle) {
				frameworks[fw] = true
			}
		}
		if m := cargoMembersRe.FindStringSubmatch(txt); m != nil {
			for _, q := range quotedStrRe.FindAllStringSubmatch(m[1], -1) {
				memberDir := filepath.Clean(filepath.Join(dir, q[1]))
				if fileExists(filepath.Join(memberDir, "Cargo.toml")) {
					subDirs = append(subDirs, memberDir)
					modules = append(modules, Module{
						Name:    filepath.Base(memberDir),
						RelPath: relDir(repoRoot, memberDir),
						AbsPath: memberDir,
					})
				}
			}
		}
	}
	return Stack{
		Kind:       StackRust,
		RelRoot:    rel,
		AbsRoot:    dir,
		BuildTool:  ToolCargo,
		Modules:    modules,
		Frameworks: sortedKeys(frameworks),
	}, subDirs
}

// --- TypeScript / React / Angular ---

type packageJSON struct {
	Dependencies    map[string]string `json:"dependencies"`
	DevDependencies map[string]string `json:"devDependencies"`
}

func detectNodeStacks(dir, rel string) []Stack {
	tool := detectNodeBuildTool(dir)
	frameworks := map[string]bool{}
	hasReact := false
	hasAngular := fileExists(filepath.Join(dir, "angular.json"))

	if data, err := os.ReadFile(filepath.Join(dir, "package.json")); err == nil {
		var pkg packageJSON
		if json.Unmarshal(data, &pkg) == nil {
			checkDep := func(name string) bool {
				_, a := pkg.Dependencies[name]
				_, b := pkg.DevDependencies[name]
				return a || b
			}
			if checkDep("react") || checkDep("react-dom") {
				hasReact = true
				frameworks["react"] = true
			}
			if checkDep("next") {
				hasReact = true
				frameworks["nextjs"] = true
			}
			if checkDep("@angular/core") {
				hasAngular = true
				frameworks["angular"] = true
			}
			if checkDep("vitest") {
				frameworks["vitest"] = true
			}
			if checkDep("jest") {
				frameworks["jest"] = true
			}
			if checkDep("jasmine-core") || checkDep("karma") {
				frameworks["jasmine"] = true
			}
			if checkDep("typescript") || fileExists(filepath.Join(dir, "tsconfig.json")) {
				frameworks["typescript"] = true
			}
		}
	}

	fwList := sortedKeys(frameworks)
	stacks := []Stack{{
		Kind:       StackTypeScript,
		RelRoot:    rel,
		AbsRoot:    dir,
		BuildTool:  tool,
		Frameworks: fwList,
	}}
	if hasReact {
		stacks = append(stacks, Stack{
			Kind:       StackReact,
			RelRoot:    rel,
			AbsRoot:    dir,
			BuildTool:  tool,
			Frameworks: fwList,
		})
	}
	if hasAngular {
		stacks = append(stacks, Stack{
			Kind:       StackAngular,
			RelRoot:    rel,
			AbsRoot:    dir,
			BuildTool:  tool,
			Frameworks: fwList,
		})
	}
	return stacks
}

func detectNodeBuildTool(dir string) BuildTool {
	switch {
	case fileExists(filepath.Join(dir, "pnpm-lock.yaml")):
		return ToolPNPM
	case fileExists(filepath.Join(dir, "yarn.lock")):
		return ToolYarn
	case fileExists(filepath.Join(dir, "bun.lockb")) || fileExists(filepath.Join(dir, "bun.lock")):
		return ToolBun
	default:
		return ToolNPM
	}
}

func relDir(repoRoot, dir string) string {
	rel, err := filepath.Rel(repoRoot, dir)
	if err != nil || rel == "." {
		return ""
	}
	return filepath.ToSlash(rel)
}

func fileExists(path string) bool {
	info, err := os.Stat(path)
	return err == nil && !info.IsDir()
}

func globExt(dir, ext string) []string {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return nil
	}
	var out []string
	for _, e := range entries {
		if !e.IsDir() && strings.EqualFold(filepath.Ext(e.Name()), ext) {
			out = append(out, filepath.Join(dir, e.Name()))
		}
	}
	return out
}

func sortedKeys(m map[string]bool) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}
