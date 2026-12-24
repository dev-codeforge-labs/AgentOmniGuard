package deps

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"path/filepath"
	"strings"
	"time"

	"github.com/dev-codeforge-labs/agentomniguard/internal/change"
	"github.com/dev-codeforge-labs/agentomniguard/internal/model"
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

// HTTPOsvClient queries https://api.osv.dev/v1/querybatch (coordinates only, never source code).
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

type osvBatchResp struct {
	Results []struct {
		Vulns []struct {
			ID       string `json:"id"`
			Summary  string `json:"summary"`
			Severity []struct {
				Type  string `json:"type"`
				Score string `json:"score"`
			} `json:"severity"`
		} `json:"vulns"`
	} `json:"results"`
}

func (c *HTTPOsvClient) QueryBatch(ctx context.Context, deps []Dependency) (map[string][]Vulnerability, error) {
	if len(deps) == 0 {
		return nil, nil
	}
	reqBody := osvBatchReq{Queries: make([]osvQuery, 0, len(deps))}
	for _, d := range deps {
		reqBody.Queries = append(reqBody.Queries, osvQuery{
			Package: osvPackage{Name: d.Name, Ecosystem: d.Ecosystem},
			Version: d.Version,
		})
	}
	payload, err := json.Marshal(reqBody)
	if err != nil {
		return nil, err
	}
	endpoint := c.Endpoint
	if endpoint == "" {
		endpoint = DefaultOSVURL
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, bytes.NewReader(payload))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", "application/json")

	client := c.HTTPClient
	if client == nil {
		client = &http.Client{Timeout: 5 * time.Second}
	}
	resp, err := client.Do(req)
	if err != nil {
		return nil, err
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return nil, fmt.Errorf("OSV API returned HTTP %d", resp.StatusCode)
	}

	var parsed osvBatchResp
	if err := json.NewDecoder(resp.Body).Decode(&parsed); err != nil {
		return nil, err
	}

	out := make(map[string][]Vulnerability)
	for idx, res := range parsed.Results {
		if idx >= len(deps) {
			break
		}
		key := deps[idx].Name + "@" + deps[idx].Version
		for _, v := range res.Vulns {
			vuln := Vulnerability{
				ID:       v.ID,
				Summary:  v.Summary,
				Severity: model.SeverityMajor,
			}
			for _, s := range v.Severity {
				if score, ok := CVSSv3BaseScore(s.Score); ok {
					if !vuln.HasCVSS || score > vuln.CVSS {
						vuln.CVSS = score
						vuln.HasCVSS = true
						vuln.Severity = SeverityFromCVSS(score)
					}
				}
			}
			out[key] = append(out[key], vuln)
		}
	}
	return out, nil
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

		if (!existed || prev.Version != cur.Version) && IsUnpinned(cur.Version) {
			msg := fmt.Sprintf("Dependency %s uses unpinned or snapshot version %q.", cur.Name, cur.Version)
			findings = append(findings, model.Finding{
				RuleID:      RuleDepUnpinned,
				Title:       "Unpinned or snapshot version",
				Category:    model.CategoryDependency,
				Severity:    model.SeverityMajor,
				Engine:      "diff",
				File:        rel,
				Line:        cur.Line,
				Message:     msg,
				Remediation: "Pin an exact released version so builds stay reproducible.",
				Fingerprint: change.ComputeFingerprint(RuleDepUnpinned, rel, cur.Name+"@"+cur.Version),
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
