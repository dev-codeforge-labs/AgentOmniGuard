package java

import (
	"bufio"
	"context"
	"encoding/xml"
	"path/filepath"
	"regexp"
	"strings"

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
	findings, unverified := deps.ManifestCheck{
		ProjectRoot:  req.ProjectRoot,
		ChangedFiles: req.ChangedFiles,
		Baselines:    req.Baselines,
		Config:       req.Config,
		Client:       a.Client,
		Parse:        parseManifest,
	}.Run(ctx)
	return findings, unverified, nil
}

func parseManifest(rel string, data []byte) ([]deps.Dependency, bool) {
	switch strings.ToLower(filepath.Base(rel)) {
	case "pom.xml":
		return ParsePomDependencies(data), true
	case "build.gradle", "build.gradle.kts":
		return ParseGradleDependencies(data), true
	}
	return nil, false
}

// --- pom.xml parser (resolves ${property} references) ---

type pomProject struct {
	Properties pomProps `xml:"properties"`
	Deps       []pomDep `xml:"dependencies>dependency"`
	Managed    []pomDep `xml:"dependencyManagement>dependencies>dependency"`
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
