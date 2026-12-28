package typescript

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
)

type tsconfigFile struct {
	Files      *[]string `json:"files"`
	Include    *[]string `json:"include"`
	References []struct {
		Path string `json:"path"`
	} `json:"references"`
}

// referencedProjects returns the tsconfig files reachable through the "references" of the root
// tsconfig.json, relative to absRoot, that `tsc -p` can check on their own. A project that in turn
// depends on others needs the output of `tsc -b`, so it is reported in a note instead of being
// checked against missing or stale declarations.
func referencedProjects(absRoot string) (configs, notes []string) {
	seen := map[string]bool{}
	var visit func(cfgPath string, isRoot bool)
	visit = func(cfgPath string, isRoot bool) {
		if seen[cfgPath] {
			return
		}
		seen[cfgPath] = true
		data, err := os.ReadFile(cfgPath)
		if err != nil {
			return
		}
		rel, err := filepath.Rel(absRoot, cfgPath)
		if err != nil {
			return
		}
		rel = filepath.ToSlash(rel)
		var cfg tsconfigFile
		if err := json.Unmarshal(stripJSONC(data), &cfg); err != nil {
			notes = append(notes, fmt.Sprintf("Could not read %s; the projects it references were not type-checked.", rel))
			return
		}
		isSolution := cfg.Files != nil && len(*cfg.Files) == 0 && cfg.Include == nil
		switch {
		case isRoot || isSolution:
		case len(cfg.References) > 0:
			notes = append(notes, fmt.Sprintf("%s depends on other projects and was not type-checked; run 'tsc -b'.", rel))
		default:
			configs = append(configs, rel)
		}
		for _, ref := range cfg.References {
			target := filepath.Join(filepath.Dir(cfgPath), filepath.FromSlash(ref.Path))
			if info, err := os.Stat(target); err == nil && info.IsDir() {
				target = filepath.Join(target, "tsconfig.json")
			}
			visit(target, false)
		}
	}
	visit(filepath.Join(absRoot, "tsconfig.json"), true)
	return configs, notes
}

func buildInfoFile(cfg string) string {
	sum := sha256.Sum256([]byte(cfg))
	return "node_modules/.tmp/agentomniguard-" + hex.EncodeToString(sum[:4]) + ".tsbuildinfo"
}

// stripJSONC removes the comments, trailing commas and BOM that tsconfig files may contain.
func stripJSONC(in []byte) []byte {
	s := strings.TrimPrefix(string(in), "\ufeff")
	out := make([]byte, 0, len(s))
	for i := 0; i < len(s); i++ {
		switch {
		case s[i] == '"':
			start := i
			for i++; i < len(s) && s[i] != '"'; i++ {
				if s[i] == '\\' {
					i++
				}
			}
			out = append(out, s[start:min(i+1, len(s))]...)
		case strings.HasPrefix(s[i:], "//"):
			for i+1 < len(s) && s[i+1] != '\n' {
				i++
			}
		case strings.HasPrefix(s[i:], "/*"):
			end := strings.Index(s[i+2:], "*/")
			if end < 0 {
				return out
			}
			i += end + 3
		case s[i] == '}' || s[i] == ']':
			trimmed := strings.TrimRight(string(out), " \t\r\n")
			out = append([]byte(strings.TrimSuffix(trimmed, ",")), s[i])
		default:
			out = append(out, s[i])
		}
	}
	return out
}
