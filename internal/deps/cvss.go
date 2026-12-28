package deps

import (
	"math"
	"strings"

	"github.com/dev-codeforge-labs/agentomniguard/internal/model"
)

// CVSSv3BaseScore computes the CVSS v3.0/v3.1 base score from a vector string
// (e.g. "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H").
func CVSSv3BaseScore(vector string) (float64, bool) {
	if !strings.HasPrefix(vector, "CVSS:3.") {
		return 0, false
	}
	metrics := make(map[string]string)
	for _, part := range strings.Split(vector, "/") {
		if k, v, ok := strings.Cut(part, ":"); ok {
			metrics[k] = v
		}
	}

	var scopeChanged bool
	switch metrics["S"] {
	case "U":
		scopeChanged = false
	case "C":
		scopeChanged = true
	default:
		return 0, false
	}

	av, ok1 := map[string]float64{"N": 0.85, "A": 0.62, "L": 0.55, "P": 0.2}[metrics["AV"]]
	ac, ok2 := map[string]float64{"L": 0.77, "H": 0.44}[metrics["AC"]]
	prTable := map[string]float64{"N": 0.85, "L": 0.62, "H": 0.27}
	if scopeChanged {
		prTable = map[string]float64{"N": 0.85, "L": 0.68, "H": 0.5}
	}
	pr, ok3 := prTable[metrics["PR"]]
	ui, ok4 := map[string]float64{"N": 0.85, "R": 0.62}[metrics["UI"]]
	impactTable := map[string]float64{"H": 0.56, "L": 0.22, "N": 0.0}
	c, ok5 := impactTable[metrics["C"]]
	i, ok6 := impactTable[metrics["I"]]
	a, ok7 := impactTable[metrics["A"]]
	if !(ok1 && ok2 && ok3 && ok4 && ok5 && ok6 && ok7) {
		return 0, false
	}

	iss := 1 - (1-c)*(1-i)*(1-a)
	var impact float64
	if scopeChanged {
		impact = 7.52*(iss-0.029) - 3.25*math.Pow(iss-0.02, 15)
	} else {
		impact = 6.42 * iss
	}
	if impact <= 0 {
		return 0.0, true
	}
	exploitability := 8.22 * av * ac * pr * ui
	raw := impact + exploitability
	if scopeChanged {
		raw *= 1.08
	}
	if raw > 10.0 {
		raw = 10.0
	}
	return roundUpCVSS(raw), true
}

func roundUpCVSS(input float64) float64 {
	integer := math.Round(input * 100000)
	if int64(integer)%10000 == 0 {
		return integer / 100000.0
	}
	return (math.Floor(integer/10000.0) + 1) / 10.0
}

// SeverityFromCVSS maps a CVSS v3 score to AgentOmniGuard severity (§11.4).
func SeverityFromCVSS(score float64) model.Severity {
	switch {
	case score >= 9.0:
		return model.SeverityCritical
	case score >= 7.0:
		return model.SeverityMajor
	default:
		return model.SeverityInfo
	}
}
