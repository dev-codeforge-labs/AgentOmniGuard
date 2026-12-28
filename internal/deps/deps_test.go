package deps

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/dev-codeforge-labs/agentomniguard/internal/config"
	"github.com/dev-codeforge-labs/agentomniguard/internal/model"
)

func TestCVSSv3BaseScoreAndVersionComparison(t *testing.T) {
	// Log4Shell vector -> 10.0 CRITICAL
	score, ok := CVSSv3BaseScore("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H")
	if !ok || score != 10.0 || SeverityFromCVSS(score) != model.SeverityCritical {
		t.Fatalf("CVSS Log4Shell = (%.1f, %v), want 10.0 CRITICAL", score, ok)
	}
	// Medium vector -> 5.3 INFO
	med, ok := CVSSv3BaseScore("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N")
	if !ok || med != 5.3 || SeverityFromCVSS(med) != model.SeverityInfo {
		t.Fatalf("CVSS medium = (%.1f, %v), want 5.3 INFO", med, ok)
	}

	if CompareVersions("1.10.0", "1.2.9") <= 0 {
		t.Error("expected 1.10.0 > 1.2.9")
	}
	if !IsUnpinned("2.0.0-SNAPSHOT") || !IsUnpinned("LATEST") || IsUnpinned("2.0.0") {
		t.Error("IsUnpinned mismatch")
	}
}

type fakeOSVClient struct {
	vulns map[string][]Vulnerability
	err   error
}

func (f fakeOSVClient) QueryBatch(_ context.Context, _ []Dependency) (map[string][]Vulnerability, error) {
	return f.vulns, f.err
}

func TestCheckDiffAndCheckOSV(t *testing.T) {
	base := []Dependency{
		{Ecosystem: EcosystemMaven, Name: "org.example:lib", Version: "2.1.0", Line: 10},
	}
	cur := []Dependency{
		{Ecosystem: EcosystemMaven, Name: "org.example:lib", Version: "1.9.0", Line: 10},
		{Ecosystem: EcosystemMaven, Name: "org.bad:vuln", Version: "1.0.0", Line: 15},
		{Ecosystem: EcosystemMaven, Name: "org.snap:x", Version: "3.0.0-SNAPSHOT", Line: 20},
	}

	findings, changed := CheckDiff("pom.xml", base, cur)
	if len(changed) != 3 {
		t.Fatalf("expected 3 changed deps, got %d", len(changed))
	}
	ruleSet := make(map[string]bool)
	for _, f := range findings {
		ruleSet[f.RuleID] = true
	}
	for _, want := range []string{RuleDepAdded, RuleDepDowngraded, RuleDepUnpinned} {
		if !ruleSet[want] {
			t.Errorf("expected rule %s in diff findings, got %+v", want, findings)
		}
	}

	// OSV hit -> AOG-DEP-002
	osvFindings, note := CheckOSV(context.Background(), fakeOSVClient{
		vulns: map[string][]Vulnerability{
			"org.bad:vuln@1.0.0": {{ID: "GHSA-1234", Summary: "RCE", CVSS: 9.8, HasCVSS: true, Severity: model.SeverityCritical}},
		},
	}, "pom.xml", changed)
	if note != "" || len(osvFindings) != 1 || osvFindings[0].RuleID != RuleDepVuln || osvFindings[0].Severity != model.SeverityCritical {
		t.Fatalf("OSV findings = %+v note=%q", osvFindings, note)
	}

	// OSV network failure -> non-blocking infrastructure note, 0 findings
	osvFail, noteFail := CheckOSV(context.Background(), fakeOSVClient{err: errors.New("offline")}, "pom.xml", changed)
	if len(osvFail) != 0 || noteFail == "" {
		t.Fatalf("expected offline note and 0 findings, got findings=%+v note=%q", osvFail, noteFail)
	}
}

// osvServer answers like api.osv.dev: querybatch gives only ids, and query gives the advisories.
func osvServer(t *testing.T, advisories map[string]string, failDetails bool) *HTTPOsvClient {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/v1/querybatch":
			var req osvBatchReq
			_ = json.NewDecoder(r.Body).Decode(&req)
			results := make([]string, len(req.Queries))
			for i, q := range req.Queries {
				results[i] = `{}`
				if advisories[q.Package.Name] != "" {
					results[i] = `{"vulns":[{"id":"ID-1","modified":"2026-09-10T03:50:42Z"}]}`
				}
			}
			_, _ = io.WriteString(w, `{"results":[`+strings.Join(results, ",")+`]}`)
		case "/v1/query":
			if failDetails {
				w.WriteHeader(http.StatusServiceUnavailable)
				return
			}
			var q osvQuery
			_ = json.NewDecoder(r.Body).Decode(&q)
			_, _ = io.WriteString(w, `{"vulns":[`+advisories[q.Package.Name]+`]}`)
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	t.Cleanup(srv.Close)
	c := NewOSVClient(5 * time.Second)
	c.Endpoint = srv.URL + "/v1/querybatch"
	return c
}

func TestOSVSeverityComesFromTheFullAdvisory(t *testing.T) {
	advisories := map[string]string{
		"log4j": `{"id":"GHSA-jfh8","summary":"Remote code injection","severity":[{"type":"CVSS_V3","score":"CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H/E:H"}]},
			{"id":"GHSA-v4","summary":"Only CVSS 4","severity":[{"type":"CVSS_V4","score":"CVSS:4.0/AV:N"}],"database_specific":{"severity":"HIGH"}}`,
		"xnet": `{"id":"GO-2023-1988","aliases":["CVE-2023-3978","GHSA-2wrh"],"summary":"Improper rendering"},
			{"id":"GHSA-2wrh","aliases":["CVE-2023-3978","GO-2023-1988"],"summary":"Improper rendering","database_specific":{"severity":"MODERATE"}},
			{"id":"GO-2025-1","aliases":["CVE-2025-58190"],"details":"Infinite loop.\nMore text"}`,
	}
	list := []Dependency{{Name: "safe", Version: "1"}, {Name: "log4j", Version: "2.14.1"}, {Name: "xnet", Version: "0.7.0"}}
	got, err := osvServer(t, advisories, false).QueryBatch(context.Background(), list)
	if err != nil {
		t.Fatal(err)
	}
	want := map[string]map[string]model.Severity{
		"log4j@2.14.1": {"GHSA-jfh8": model.SeverityCritical, "GHSA-v4": model.SeverityMajor},
		"xnet@0.7.0":   {"GHSA-2wrh": model.SeverityInfo, "GO-2025-1": model.SeverityMajor},
	}
	if len(got) != len(want) {
		t.Errorf("vulnerable dependencies = %v", got)
	}
	for key, severities := range want {
		if len(got[key]) != len(severities) {
			t.Errorf("%s: got %+v, want %v", key, got[key], severities)
		}
		for _, v := range got[key] {
			if v.Severity != severities[v.ID] || v.Summary == "" {
				t.Errorf("%s %s: severity %v, summary %q; want severity %v", key, v.ID, v.Severity, v.Summary, severities[v.ID])
			}
		}
	}

	// Without details the vulnerability must still be reported.
	got, err = osvServer(t, advisories, true).QueryBatch(context.Background(), list[1:2])
	if v := got["log4j@2.14.1"]; err != nil || len(v) != 1 || v[0].ID != "ID-1" || v[0].Severity != model.SeverityMajor {
		t.Errorf("details unavailable: got %+v (%v)", got, err)
	}
}

func TestManifestCheckLooksOnlyAtWhatChanged(t *testing.T) {
	root := t.TempDir()
	if err := os.WriteFile(filepath.Join(root, "deps.txt"), []byte("old 1.0.0\nnew 2.0.0\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	parse := func(rel string, data []byte) (list []Dependency, ok bool) {
		for _, line := range strings.Split(strings.TrimSpace(string(data)), "\n") {
			if name, version, found := strings.Cut(line, " "); found {
				list = append(list, Dependency{Name: name, Version: version, Ecosystem: "PyPI"})
			}
		}
		return list, rel == "deps.txt"
	}
	cfg := config.Default()
	check := ManifestCheck{ProjectRoot: root, ChangedFiles: []string{"README.md", "deps.txt"}, Baselines: map[string]string{"deps.txt": "old 1.0.0\n"},
		Config: &cfg, Client: fakeOSVClient{err: errors.New("offline")}, Parse: parse}
	if _, unverified := check.Run(context.Background()); len(unverified) != 1 {
		t.Errorf("a failed query must be told, got %q", unverified)
	}
	check.Baselines["deps.txt"] = "old 1.0.0\nnew 2.0.0\n"
	if findings, unverified := check.Run(context.Background()); len(findings)+len(unverified) != 0 {
		t.Errorf("nothing changed, got %+v, %q", findings, unverified)
	}
	check.Baselines["deps.txt"] = ""
	cfg.Deps.OSV.Enabled = false
	if _, unverified := check.Run(context.Background()); len(unverified) != 0 {
		t.Errorf("OSV is off by choice, got %q", unverified)
	}
	check.ChangedFiles = []string{"deps.txt"}
	check.ProjectRoot = t.TempDir()
	if findings, unverified := check.Run(context.Background()); len(findings)+len(unverified) != 0 {
		t.Errorf("a deleted manifest adds nothing, got %+v, %q", findings, unverified)
	}
}
