package java

import (
	"bufio"
	"context"
	"encoding/xml"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"time"

	"github.com/dev-codeforge-labs/agentomniguard/internal/deps"
	"github.com/dev-codeforge-labs/agentomniguard/internal/lang"
	"github.com/dev-codeforge-labs/agentomniguard/internal/model"
)

// DependencyDeepAnalyzer inspects modified pom.xml and build.gradle(.kts) manifests
// during END_OF_TURN for added, downgraded, unpinned, or OSV-vulnerable Maven dependencies.
type DependencyDeepAnalyzer struct {
	Client deps.OSVClient
}

// NewDependencyDeepAnalyzer constructs the Java dependency deep analyzer.
func NewDependencyDeepAnalyzer() *DependencyDeepAnalyzer {
	return &DependencyDeepAnalyzer{}
}

func (*DependencyDeepAnalyzer) Name() string { return "java-dependencies" }

func (a *DependencyDeepAnalyzer) Analyze(ctx context.Context, req lang.DeepRequest) ([]model.Finding, []string, error) {
	var findings []model.Finding
	var notes []string

	osvEnabled := req.Config == nil || req.Config.Deps.OSV.Enabled
	timeout := 5 * time.Second
	if req.Config != nil && req.Config.Deps.OSV.TimeoutSeconds > 0 {
		timeout = time.Duration(req.Config.Deps.OSV.TimeoutSeconds) * time.Second
	}
	client := a.Client
	if client == nil && osvEnabled {
		client = deps.NewOSVClient(timeout)
	}

	for _, rel := range req.ChangedFiles {
		base := strings.ToLower(filepath.Base(rel))
		isPom := base == "pom.xml"
		isGradle := base == "build.gradle" || base == "build.gradle.kts"
		if !isPom && !isGradle {
			continue
		}
		abs := filepath.Join(req.ProjectRoot, filepath.FromSlash(rel))
		curBytes, err := os.ReadFile(abs)
		if err != nil {
			continue
		}
		baseText := req.Baselines[rel]

		var baseDeps, curDeps []deps.Dependency
		if isPom {
			baseDeps = ParsePomDependencies([]byte(baseText))
			curDeps = ParsePomDependencies(curBytes)
		} else {
			baseDeps = ParseGradleDependencies([]byte(baseText))
			curDeps = ParseGradleDependencies(curBytes)
		}

		diffFindings, changed := deps.CheckDiff(rel, baseDeps, curDeps)
		findings = append(findings, diffFindings...)

		if osvEnabled && len(changed) > 0 && client != nil {
			osvFindings, note := deps.CheckOSV(ctx, client, rel, changed)
			findings = append(findings, osvFindings...)
			if note != "" {
				notes = append(notes, note)
			}
		}
	}
	return findings, notes, nil
}

// --- pom.xml parser (resolves ${property} references) ---

type pomProject struct {
	Properties pomProps       `xml:"properties"`
	Deps       []pomDep       `xml:"dependencies>dependency"`
	Managed    []pomDep       `xml:"dependencyManagement>dependencies>dependency"`
}

type pomProps struct {
	Entries []pomProp `xml:",any"`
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

var rePomProp = regexp.MustCompile(`\$\{([^}]+)\}`)

// ParsePomDependencies parses Maven coordinates from pom.xml, resolving ${properties}
// and attaching approximate 1-based line numbers.
func ParsePomDependencies(data []byte) []deps.Dependency {
	if len(strings.TrimSpace(string(data))) == 0 {
		return nil
	}
	var proj pomProject
	if err := xml.Unmarshal(data, &proj); err != nil {
		return nil
	}
	props := make(map[string]string, len(proj.Properties.Entries))
	for _, p := range proj.Properties.Entries {
		props[p.XMLName.Local] = strings.TrimSpace(p.Value)
	}
	resolve := func(v string) string {
		v = strings.TrimSpace(v)
		return rePomProp.ReplaceAllStringFunc(v, func(m string) string {
			key := m[2 : len(m)-1]
			if val, ok := props[key]; ok {
				return val
			}
			return m
		})
	}

	lines := strings.Split(strings.ReplaceAll(string(data), "\r\n", "\n"), "\n")
	findLine := func(artifactID string) int {
		needle := "<artifactId>" + artifactID + "</artifactId>"
		for i, l := range lines {
			if strings.Contains(l, needle) {
				return i + 1
			}
		}
		return 1
	}

	all := append([]pomDep{}, proj.Deps...)
	all = append(all, proj.Managed...)

	seen := make(map[string]bool)
	var out []deps.Dependency
	for _, d := range all {
		g := resolve(d.GroupID)
		a := resolve(d.ArtifactID)
		v := resolve(d.Version)
		if g == "" || a == "" {
			continue
		}
		coord := g + ":" + a
		if seen[coord] {
			continue
		}
		seen[coord] = true
		out = append(out, deps.Dependency{
			Ecosystem: deps.EcosystemMaven,
			Name:      coord,
			Version:   v,
			Line:      findLine(a),
		})
	}
	return out
}

// --- build.gradle / build.gradle.kts parser ---

var (
	// implementation 'group:artifact:version' or implementation("group:artifact:version")
	reGradleCoord = regexp.MustCompile(`(?i)\b(?:implementation|api|compileOnly|runtimeOnly|testImplementation|testRuntimeOnly|annotationProcessor|kapt)\s*\(?\s*['"]([a-zA-Z0-9_.-]+:[a-zA-Z0-9_.-]+)(?::([^'"]+))?['"]`)
)

// ParseGradleDependencies extracts Maven coordinates declared in build.gradle or build.gradle.kts.
func ParseGradleDependencies(data []byte) []deps.Dependency {
	if len(data) == 0 {
		return nil
	}
	seen := make(map[string]bool)
	var out []deps.Dependency
	scanner := bufio.NewScanner(strings.NewReader(string(data)))
	lineNo := 0
	for scanner.Scan() {
		lineNo++
		line := strings.TrimSpace(scanner.Text())
		if strings.HasPrefix(line, "//") {
			continue
		}
		if m := reGradleCoord.FindStringSubmatch(line); m != nil {
			coord := m[1]
			ver := strings.TrimSpace(m[2])
			if seen[coord] {
				continue
			}
			seen[coord] = true
			out = append(out, deps.Dependency{
				Ecosystem: deps.EcosystemMaven,
				Name:      coord,
				Version:   ver,
				Line:      lineNo,
			})
		}
	}
	return out
}
