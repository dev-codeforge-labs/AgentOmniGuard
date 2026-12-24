package csharp

import (
	"context"
	"encoding/xml"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/dev-codeforge-labs/agentomniguard/internal/deps"
	"github.com/dev-codeforge-labs/agentomniguard/internal/lang"
	"github.com/dev-codeforge-labs/agentomniguard/internal/model"
)

// DeepAnalyzer inspects modified *.csproj and Directory.Packages.props manifests
// during END_OF_TURN for NuGet dependency changes and OSV advisories.
type DeepAnalyzer struct {
	Client deps.OSVClient
}

// NewDeepAnalyzer constructs the C#/.NET DeepAnalyzer.
func NewDeepAnalyzer() *DeepAnalyzer { return &DeepAnalyzer{} }

func (*DeepAnalyzer) Name() string { return "csharp-nuget-osv" }

func (a *DeepAnalyzer) Analyze(ctx context.Context, req lang.DeepRequest) ([]model.Finding, []string, error) {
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
		ext := strings.ToLower(filepath.Ext(rel))
		base := strings.ToLower(filepath.Base(rel))
		if ext != ".csproj" && base != "directory.packages.props" {
			continue
		}
		abs := filepath.Join(req.ProjectRoot, filepath.FromSlash(rel))
		curBytes, err := os.ReadFile(abs)
		if err != nil {
			continue
		}
		baseDeps := ParseCsprojDependencies([]byte(req.Baselines[rel]))
		curDeps := ParseCsprojDependencies(curBytes)
		diffF, changed := deps.CheckDiff(rel, baseDeps, curDeps)
		findings = append(findings, diffF...)
		if osvEnabled && len(changed) > 0 && client != nil {
			osvF, note := deps.CheckOSV(ctx, client, rel, changed)
			findings = append(findings, osvF...)
			if note != "" {
				notes = append(notes, note)
			}
		}
	}
	return findings, notes, nil
}

type csprojXML struct {
	ItemGroups []struct {
		PackageRefs     []csprojPkgRef `xml:"PackageReference"`
		PackageVersions []csprojPkgRef `xml:"PackageVersion"`
	} `xml:"ItemGroup"`
}

type csprojPkgRef struct {
	Include        string `xml:"Include,attr"`
	Version        string `xml:"Version,attr"`
	VersionElement string `xml:"Version"`
}

// ParseCsprojDependencies extracts NuGet PackageReference and Central Package Management
// PackageVersion entries from *.csproj or Directory.Packages.props.
func ParseCsprojDependencies(data []byte) []deps.Dependency {
	if len(strings.TrimSpace(string(data))) == 0 {
		return nil
	}
	var proj csprojXML
	if err := xml.Unmarshal(data, &proj); err != nil {
		return nil
	}
	lines := strings.Split(strings.ReplaceAll(string(data), "\r\n", "\n"), "\n")
	findLine := func(pkg string) int {
		needle := `"` + pkg + `"`
		for i, l := range lines {
			if strings.Contains(l, needle) {
				return i + 1
			}
		}
		return 1
	}

	seen := make(map[string]bool)
	var out []deps.Dependency
	add := func(pr csprojPkgRef) {
		name := strings.TrimSpace(pr.Include)
		ver := strings.TrimSpace(pr.Version)
		if ver == "" {
			ver = strings.TrimSpace(pr.VersionElement)
		}
		if name == "" || seen[name] {
			return
		}
		seen[name] = true
		out = append(out, deps.Dependency{
			Ecosystem: deps.EcosystemNuGet,
			Name:      name,
			Version:   ver,
			Line:      findLine(name),
		})
	}
	for _, ig := range proj.ItemGroups {
		for _, pr := range ig.PackageRefs {
			add(pr)
		}
		for _, pv := range ig.PackageVersions {
			add(pv)
		}
	}
	return out
}
