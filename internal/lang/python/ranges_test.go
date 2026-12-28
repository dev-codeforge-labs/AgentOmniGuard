package python

import "testing"

func TestDeclaredRangesAreKept(t *testing.T) {
	poetry := "[tool.poetry.dependencies]\npython = \"^3.12\"\nflask = \"^3.0.1\"\ndjango = { version = \"~5.1\" }\nrich = \"13.7.0\"\n"
	want := map[string][2]string{"flask": {"3.0.1", "^3.0.1"}, "django": {"5.1", "~5.1"}, "rich": {"13.7.0", ""}}
	got := ParsePyprojectToml([]byte(poetry))
	if len(got) != len(want) {
		t.Fatalf("unexpected dependencies: %+v", got)
	}
	for _, d := range got {
		if w := want[d.Name]; d.Version != w[0] || d.Range != w[1] {
			t.Errorf("%s: version %q, range %q, want %v", d.Name, d.Version, d.Range, w)
		}
	}
	for spec, version := range map[string]string{"a==1.2": "1.2", "a>=1.2": ">=1.2", "a==1.*": "==1.*"} {
		if d := ParseRequirementsTxt([]byte(spec + "\n")); len(d) != 1 || d[0].Version != version {
			t.Errorf("%s: %+v", spec, d)
		}
	}
}
