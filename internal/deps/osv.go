package deps

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/dev-codeforge-labs/agentomniguard/internal/change"
	"github.com/dev-codeforge-labs/agentomniguard/internal/model"
	"github.com/dev-codeforge-labs/agentomniguard/internal/safe"
)

const (
	RuleDepAdded      = "AOG-DEP-001"
	RuleDepVuln       = "AOG-DEP-002"
	RuleDepUnresolved = "AOG-DEP-003"
	RuleDepUnpinned   = "AOG-DEP-004"
	RuleDepDowngraded = "AOG-DEP-005"

	DefaultOSVURL = "https://api.osv.dev/v1/querybatch"
)

// Ecosystem names matching OSV's schema.
const (
	EcosystemMaven  = "Maven"
	EcosystemGo     = "Go"
	EcosystemNuGet  = "NuGet"
	EcosystemPyPI   = "PyPI"
	EcosystemCrates = "crates.io"
	EcosystemNPM    = "npm"
)

// Dependency represents one declared dependency in a manifest file.
type Dependency struct {
	Ecosystem string // Maven | Go | NuGet | PyPI | crates.io | npm
	Name      string // e.g. "org.apache.logging.log4j:log4j-core" or "github.com/gin-gonic/gin"
	Version   string
	Range     string // the version as written ("^1.2.3") when it is a range and Version only its lower end
	Locked    bool   // a lockfile fixes the version (see MarkLocked)
	Line      int
}

// Vulnerability is a single OSV advisory matched to a dependency.
type Vulnerability struct {
	ID       string
	Summary  string
	CVSS     float64
	HasCVSS  bool
	Severity model.Severity
}

// OSVClient queries OSV for known vulnerabilities (mockable at HTTP boundary).
type OSVClient interface {
	QueryBatch(ctx context.Context, deps []Dependency) (map[string][]Vulnerability, error)
}

// HTTPOsvClient queries https://api.osv.dev/v1/querybatch and /v1/query (coordinates only, never source code).
type HTTPOsvClient struct {
	Endpoint   string
	HTTPClient *http.Client
}

// NewOSVClient constructs an HTTPOsvClient with the given timeout.
func NewOSVClient(timeout time.Duration) *HTTPOsvClient {
	if timeout <= 0 {
		timeout = 5 * time.Second
	}
	return &HTTPOsvClient{
		Endpoint:   DefaultOSVURL,
		HTTPClient: &http.Client{Timeout: timeout},
	}
}

type osvBatchReq struct {
	Queries []osvQuery `json:"queries"`
}

type osvQuery struct {
	Package osvPackage `json:"package"`
	Version string     `json:"version"`
}

type osvPackage struct {
	Name      string `json:"name"`
	Ecosystem string `json:"ecosystem"`
}

// osvBatchResp only says which queries have advisories: querybatch returns their id and
// modification date, never the severity or the summary.
type osvBatchResp struct {
	Results []struct {
		Vulns []struct {
			ID string `json:"id"`
		} `json:"vulns"`
	} `json:"results"`
}

type osvQueryResp struct {
	Vulns []osvAdvisory `json:"vulns"`
}

type osvAdvisory struct {
	ID       string   `json:"id"`
	Aliases  []string `json:"aliases"`
	Summary  string   `json:"summary"`
	Details  string   `json:"details"`
	Severity []struct {
		Type  string `json:"type"`
		Score string `json:"score"`
	} `json:"severity"`
	DatabaseSpecific struct {
		Severity string `json:"severity"` // GitHub advisories: LOW | MODERATE | HIGH | CRITICAL
	} `json:"database_specific"`
}

const (
	maxOSVResponseBytes  = 32 << 20
	maxParallelOSVLookup = 6
)

// QueryBatch asks once which deps have advisories, and then reads the full advisories of each one
// that does. If that second step fails, the advisories are still reported, as MAJOR.
func (c *HTTPOsvClient) QueryBatch(ctx context.Context, deps []Dependency) (map[string][]Vulnerability, error) {
	if len(deps) == 0 {
		return nil, nil
	}
	reqBody := osvBatchReq{Queries: make([]osvQuery, 0, len(deps))}
	for _, d := range deps {
		reqBody.Queries = append(reqBody.Queries, newOSVQuery(d))
	}
	endpoint := c.Endpoint
	if endpoint == "" {
		endpoint = DefaultOSVURL
	}
	var parsed osvBatchResp
	if err := c.post(ctx, endpoint, reqBody, &parsed); err != nil {
		return nil, err
	}

	found := make([][]Vulnerability, len(deps))
	slots := make(chan struct{}, maxParallelOSVLookup)
	var wg sync.WaitGroup
	for i, res := range parsed.Results {
		if i >= len(deps) {
			break
		}
		if len(res.Vulns) == 0 {
			continue
		}
		wg.Add(1)
		go func() {
			defer wg.Done()
			slots <- struct{}{}
			defer func() { <-slots }()
			var full osvQueryResp
			err := safe.Do(func() error {
				return c.post(ctx, strings.TrimSuffix(endpoint, "batch"), newOSVQuery(deps[i]), &full)
			})
			if err != nil || len(full.Vulns) == 0 {
				for _, v := range res.Vulns {
					found[i] = append(found[i], Vulnerability{
						ID: v.ID, Severity: model.SeverityMajor,
						Summary: "OSV did not return its details; see https://osv.dev/" + v.ID,
					})
				}
				return
			}
			found[i] = mergeAliases(full.Vulns)
		}()
	}
	wg.Wait()

	out := make(map[string][]Vulnerability)
	for i, vulns := range found {
		if len(vulns) > 0 {
			out[deps[i].Name+"@"+deps[i].Version] = vulns
		}
	}
	return out, nil
}

func newOSVQuery(d Dependency) osvQuery {
	return osvQuery{Package: osvPackage{Name: d.Name, Ecosystem: d.Ecosystem}, Version: d.Version}
}

func (c *HTTPOsvClient) post(ctx context.Context, url string, body, into any) error {
	payload, err := json.Marshal(body)
	if err != nil {
		return err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, url, bytes.NewReader(payload))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")

	client := c.HTTPClient
	if client == nil {
		client = &http.Client{Timeout: 5 * time.Second}
	}
	resp, err := client.Do(req)
	if err != nil {
		return err
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return fmt.Errorf("OSV API returned HTTP %d", resp.StatusCode)
	}
	return json.NewDecoder(io.LimitReader(resp.Body, maxOSVResponseBytes)).Decode(into)
}

// mergeAliases converts advisories, keeping one per vulnerability. The same one is often published
// by several databases (GO-2023-1988 and GHSA-2wrh-6pvc-2jm9), and only some give its severity.
func mergeAliases(advisories []osvAdvisory) []Vulnerability {
	rated := func(a osvAdvisory) bool { _, _, ok := a.severity(); return ok }
	ordered := slices.Clone(advisories)
	slices.SortStableFunc(ordered, func(a, b osvAdvisory) int {
		if rated(a) == rated(b) {
			return 0
		}
		if rated(a) {
			return -1
		}
		return 1
	})
	seen := make(map[string]bool)
	var out []Vulnerability
	for _, a := range ordered {
		ids := append([]string{a.ID}, a.Aliases...)
		known := slices.ContainsFunc(ids, func(id string) bool { return seen[id] })
		for _, id := range ids {
			seen[id] = true
		}
		if known {
			continue
		}
		v := Vulnerability{ID: a.ID, Summary: a.Summary, Severity: model.SeverityMajor}
		if v.Summary == "" {
			v.Summary, _, _ = strings.Cut(strings.TrimSpace(a.Details), "\n")
		}
		if sev, score, ok := a.severity(); ok {
			v.Severity, v.CVSS, v.HasCVSS = sev, score, score >= 0
		}
		if !v.HasCVSS {
			v.CVSS = 0
		}
		out = append(out, v)
	}
	return out
}

// severity rates the advisory by its CVSS v3 vector or, without one, by the level its database gives
// (score is then -1). ok is false when it has neither.
func (a osvAdvisory) severity() (sev model.Severity, score float64, ok bool) {
	score = -1
	for _, s := range a.Severity {
		if base, valid := CVSSv3BaseScore(s.Score); valid && base > score {
			score = base
		}
	}
	if score >= 0 {
		return SeverityFromCVSS(score), score, true
	}
	switch strings.ToUpper(a.DatabaseSpecific.Severity) {
	case "CRITICAL":
		return model.SeverityCritical, score, true
	case "HIGH":
		return model.SeverityMajor, score, true
	case "MODERATE", "MEDIUM", "LOW":
		return model.SeverityInfo, score, true
	}
	return model.SeverityMajor, score, false
}

// CheckDiff compares baseline vs current dependencies in a build manifest and emits
// AOG-DEP-001 (added), AOG-DEP-004 (unpinned/snapshot), and AOG-DEP-005 (downgraded),
// plus returns the added/changed dependencies to query against OSV.
func CheckDiff(relPath string, baseline, current []Dependency) (findings []model.Finding, changed []Dependency) {
	rel := filepath.ToSlash(relPath)
	baseByName := make(map[string]Dependency, len(baseline))
	for _, d := range baseline {
		baseByName[d.Name] = d
	}

	for _, cur := range current {
		prev, existed := baseByName[cur.Name]
		if !existed {
			changed = append(changed, cur)
			msg := fmt.Sprintf("Dependency %s (%s) added.", cur.Name, cur.Version)
			findings = append(findings, model.Finding{
				RuleID:      RuleDepAdded,
				Title:       "Dependency added",
				Category:    model.CategoryDependency,
				Severity:    model.SeverityInfo,
				Engine:      "diff",
				File:        rel,
				Line:        cur.Line,
				Message:     msg,
				Remediation: "Prefer the standard library or an existing dependency; verify coordinates if a new library is truly required.",
				Fingerprint: change.ComputeFingerprint(RuleDepAdded, rel, cur.Name),
			})
		} else if prev.Version != cur.Version {
			changed = append(changed, cur)
			if prev.Version != "" && cur.Version != "" && !IsUnpinned(prev.Version) && !IsUnpinned(cur.Version) && CompareVersions(cur.Version, prev.Version) < 0 {
				msg := fmt.Sprintf("Dependency %s downgraded from %s to %s.", cur.Name, prev.Version, cur.Version)
				findings = append(findings, model.Finding{
					RuleID:      RuleDepDowngraded,
					Title:       "Dependency downgraded",
					Category:    model.CategoryDependency,
					Severity:    model.SeverityMajor,
					Engine:      "diff",
					File:        rel,
					Line:        cur.Line,
					Message:     msg,
					Remediation: "Keep the newer version unless the downgrade is deliberate and justified.",
					Fingerprint: change.ComputeFingerprint(RuleDepDowngraded, rel, cur.Name),
				})
			}
		}

		written := cur.Version
		if cur.Range != "" {
			written = cur.Range
		}
		unpinned := isFloating(written) && !IsRange(written) || IsRange(written) && !cur.Locked
		if (!existed || prev.Version != cur.Version || prev.Range != cur.Range) && unpinned {
			msg := fmt.Sprintf("Dependency %s uses unpinned or snapshot version %q.", cur.Name, written)
			fix := "Pin an exact released version so builds stay reproducible."
			if IsRange(written) {
				msg = fmt.Sprintf("Dependency %s accepts any version in %q and no lockfile fixes which one.", cur.Name, written)
				fix = "Pin an exact released version, or commit the lockfile of the package manager, so builds stay reproducible."
			}
			findings = append(findings, model.Finding{
				RuleID:      RuleDepUnpinned,
				Title:       "Unpinned or snapshot version",
				Category:    model.CategoryDependency,
				Severity:    model.SeverityMajor,
				Engine:      "diff",
				File:        rel,
				Line:        cur.Line,
				Message:     msg,
				Remediation: fix,
				Fingerprint: change.ComputeFingerprint(RuleDepUnpinned, rel, cur.Name+"@"+written),
			})
		}
	}
	return findings, changed
}

// CheckOSV queries client for known vulnerabilities on changed dependencies and emits AOG-DEP-002.
// Network failures return a non-blocking infrastructure note rather than failing the gate.
func CheckOSV(ctx context.Context, client OSVClient, relPath string, changed []Dependency) ([]model.Finding, string) {
	if client == nil || len(changed) == 0 {
		return nil, ""
	}
	var queryable []Dependency
	for _, d := range changed {
		if strings.TrimSpace(d.Version) != "" && !IsUnpinned(d.Version) {
			queryable = append(queryable, d)
		}
	}
	if len(queryable) == 0 {
		return nil, ""
	}
	vulnsByKey, err := client.QueryBatch(ctx, queryable)
	if err != nil {
		return nil, fmt.Sprintf("OSV vulnerability check skipped (%v).", err)
	}
	rel := filepath.ToSlash(relPath)
	var out []model.Finding
	for _, d := range queryable {
		key := d.Name + "@" + d.Version
		for _, v := range vulnsByKey[key] {
			cvssText := ""
			if v.HasCVSS {
				cvssText = fmt.Sprintf(" (CVSS %.1f)", v.CVSS)
			}
			msg := fmt.Sprintf("%s %s has known vulnerability %s%s: %s", d.Name, d.Version, v.ID, cvssText, v.Summary)
			out = append(out, model.Finding{
				RuleID:      RuleDepVuln,
				Title:       "Known dependency vulnerability",
				Category:    model.CategoryDependency,
				Severity:    v.Severity,
				Engine:      "osv",
				File:        rel,
				Line:        d.Line,
				Message:     msg,
				Remediation: fmt.Sprintf("Upgrade %s to a version that fixes %s.", d.Name, v.ID),
				Detail:      map[string]string{"advisory": v.ID},
				Fingerprint: change.ComputeFingerprint(RuleDepVuln, rel, d.Name+"|"+v.ID),
			})
		}
	}
	return out, ""
}
