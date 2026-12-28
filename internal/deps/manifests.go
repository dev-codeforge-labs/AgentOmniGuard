package deps

import (
	"context"
	"os"
	"path/filepath"
	"time"

	"github.com/dev-codeforge-labs/agentomniguard/internal/config"
	"github.com/dev-codeforge-labs/agentomniguard/internal/model"
)

// ManifestCheck compares the dependency manifests changed by the session with their baselines.
type ManifestCheck struct {
	ProjectRoot  string
	ChangedFiles []string
	Baselines    map[string]string
	Config       *config.Config
	Client       OSVClient // nil uses the public OSV service

	// Parse returns the dependencies of a manifest; ok is false for any other file.
	Parse func(rel string, data []byte) (list []Dependency, ok bool)
}

// Run returns the problems of the added and changed dependencies, and what could not be checked.
func (c ManifestCheck) Run(ctx context.Context) (findings []model.Finding, unverified []string) {
	client := c.Client
	timeout := 5 * time.Second
	if c.Config != nil {
		if !c.Config.Deps.OSV.Enabled {
			client = nil
		}
		if s := c.Config.Deps.OSV.TimeoutSeconds; s > 0 {
			timeout = time.Duration(s) * time.Second
		}
	}
	if client == nil && (c.Config == nil || c.Config.Deps.OSV.Enabled) {
		client = NewOSVClient(timeout)
	}
	for _, rel := range c.ChangedFiles {
		before, ok := c.Parse(rel, []byte(c.Baselines[rel]))
		if !ok {
			continue
		}
		data, err := os.ReadFile(filepath.Join(c.ProjectRoot, filepath.FromSlash(rel)))
		if err != nil {
			continue // deleted
		}
		after, _ := c.Parse(rel, data)
		diff, changed := CheckDiff(rel, before, MarkLocked(c.ProjectRoot, rel, after))
		findings = append(findings, diff...)
		vulnerable, problem := CheckOSV(ctx, client, rel, changed)
		findings = append(findings, vulnerable...)
		if problem != "" {
			unverified = append(unverified, problem)
		}
	}
	return findings, unverified
}
