package model

import (
	"encoding/json"
	"strings"
	"testing"
)

func TestSeverityIsWrittenByName(t *testing.T) {
	for _, sev := range []Severity{SeverityBlocker, SeverityCritical, SeverityMajor, SeverityInfo} {
		data, err := json.Marshal(Finding{Severity: sev})
		if err != nil || !strings.Contains(string(data), `"severity":"`+sev.String()+`"`) {
			t.Errorf("%s: %s, %v", sev, data, err)
		}
		var back Finding
		if err := json.Unmarshal(data, &back); err != nil || back.Severity != sev {
			t.Errorf("%s read back as %s, %v", sev, back.Severity, err)
		}
	}
	var old Finding
	if err := json.Unmarshal([]byte(`{"severity":2}`), &old); err != nil || old.Severity != SeverityMajor {
		t.Errorf("number of an earlier version: %s, %v", old.Severity, err)
	}
	if json.Unmarshal([]byte(`{"severity":"HUGE"}`), &old) == nil {
		t.Error("an unknown name must be an error")
	}
}
