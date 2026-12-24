package db

import (
	"encoding/json"
	"encoding/xml"
	"fmt"
	"io"
	"path/filepath"
	"regexp"
	"sort"
	"strings"

	"gopkg.in/yaml.v3"
)

// ChangeSet represents one Liquibase changeSet reduced to its checksummed canonical body.
type ChangeSet struct {
	Key         string // author::id
	ID          string
	Author      string
	Content     string // canonicalized checksum-relevant content
	RunOnChange bool
	AnyCheckSum bool
	Line        int
}

var (
	liquibaseNotChecksummed = map[string]bool{
		"comment": true, "preconditions": true, "precondition": true,
		"validchecksum": true, "rollback": true,
	}
	reWhitespace      = regexp.MustCompile(`\s+`)
	reSQLHeader       = regexp.MustCompile(`(?i)^\s*--\s*liquibase\s+formatted\s+sql\b`)
	reSQLChangeSet    = regexp.MustCompile(`(?i)^\s*--\s*changeset\s+([^:\s]+):(\S+)(.*)$`)
	reSQLIgnored      = regexp.MustCompile(`(?i)^\s*--\s*(?:rollback|comment|precondition|labels|context|ignoreLines)\b`)
	reSQLValidCheck   = regexp.MustCompile(`(?i)^\s*--\s*validCheckSum\b`)
	reSQLRunOnChange  = regexp.MustCompile(`(?i)\brunOnChange\s*:\s*true\b`)
)

// ParseLiquibase parses a Liquibase changelog (XML, YAML, JSON, or formatted SQL)
// into an ordered slice of ChangeSets. Returns (nil, false) if content is not a Liquibase changelog.
func ParseLiquibase(filePath, content string) ([]ChangeSet, bool) {
	ext := strings.ToLower(filepath.Ext(filePath))
	switch ext {
	case ".sql":
		return parseLiquibaseFormattedSQL(content)
	case ".xml":
		if !strings.Contains(content, "databaseChangeLog") {
			return nil, false
		}
		return parseLiquibaseXML(content)
	case ".yml", ".yaml":
		if !strings.Contains(content, "databaseChangeLog") {
			return nil, false
		}
		var root map[string]any
		if err := yaml.Unmarshal([]byte(content), &root); err != nil {
			return nil, false
		}
		return parseLiquibaseTree(root, content)
	case ".json":
		if !strings.Contains(content, "databaseChangeLog") {
			return nil, false
		}
		var root map[string]any
		if err := json.Unmarshal([]byte(content), &root); err != nil {
			return nil, false
		}
		return parseLiquibaseTree(root, content)
	default:
		return nil, false
	}
}

func parseLiquibaseFormattedSQL(content string) ([]ChangeSet, bool) {
	lines := strings.Split(strings.ReplaceAll(content, "\r\n", "\n"), "\n")
	if len(lines) == 0 || !reSQLHeader.MatchString(strings.TrimPrefix(lines[0], "\uFEFF")) {
		return nil, false
	}
	var out []ChangeSet
	var cur *ChangeSet
	var body strings.Builder

	flush := func() {
		if cur != nil {
			cur.Content = squeezeWS(body.String())
			out = append(out, *cur)
		}
		cur = nil
		body.Reset()
	}

	for i, line := range lines[1:] {
		lineNum := i + 2
		if m := reSQLChangeSet.FindStringSubmatch(line); m != nil {
			flush()
			author, id, attrs := m[1], m[2], m[3]
			cur = &ChangeSet{
				Key:         author + "::" + id,
				ID:          id,
				Author:      author,
				RunOnChange: reSQLRunOnChange.MatchString(attrs),
				Line:        lineNum,
			}
			continue
		}
		if cur == nil {
			continue
		}
		if reSQLValidCheck.MatchString(line) {
			cur.AnyCheckSum = true
			continue
		}
		if reSQLIgnored.MatchString(line) || strings.HasPrefix(strings.TrimSpace(line), "--") {
			continue
		}
		body.WriteString(line)
		body.WriteByte('\n')
	}
	flush()
	return out, true
}

func parseLiquibaseTree(root map[string]any, content string) ([]ChangeSet, bool) {
	rawLog, ok := root["databaseChangeLog"].([]any)
	if !ok {
		return nil, false
	}
	var out []ChangeSet
	for _, entry := range rawLog {
		m, ok := entry.(map[string]any)
		if !ok {
			continue
		}
		csMap, ok := m["changeSet"].(map[string]any)
		if !ok {
			continue
		}
		id := fmt.Sprint(csMap["id"])
		author := fmt.Sprint(csMap["author"])
		runOnChange, _ := csMap["runOnChange"].(bool)
		_, anyCheckSum := csMap["validCheckSum"]
		var canon strings.Builder
		canonicalizeValue(csMap["changes"], &canon)
		out = append(out, ChangeSet{
			Key:         author + "::" + id,
			ID:          id,
			Author:      author,
			Content:     canon.String(),
			RunOnChange: runOnChange,
			AnyCheckSum: anyCheckSum,
			Line:        findIDLine(content, id),
		})
	}
	return out, true
}

func canonicalizeValue(v any, out *strings.Builder) {
	switch val := v.(type) {
	case map[string]any:
		keys := make([]string, 0, len(val))
		for k := range val {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		out.WriteByte('{')
		for _, k := range keys {
			if liquibaseNotChecksummed[strings.ToLower(k)] {
				continue
			}
			out.WriteString(k)
			out.WriteByte(':')
			canonicalizeValue(val[k], out)
			out.WriteByte(',')
		}
		out.WriteByte('}')
	case []any:
		out.WriteByte('[')
		for _, item := range val {
			canonicalizeValue(item, out)
			out.WriteByte(',')
		}
		out.WriteByte(']')
	case nil:
	default:
		out.WriteString(squeezeWS(fmt.Sprint(val)))
	}
}

func parseLiquibaseXML(content string) ([]ChangeSet, bool) {
	dec := xml.NewDecoder(strings.NewReader(content))
	var out []ChangeSet
	inRoot := false
	var cur *ChangeSet
	var body strings.Builder
	skipDepth := 0
	csDepth := 0

	for {
		tok, err := dec.Token()
		if err == io.EOF {
			break
		}
		if err != nil {
			return nil, false
		}
		switch t := tok.(type) {
		case xml.StartElement:
			local := t.Name.Local
			if !inRoot {
				if local != "databaseChangeLog" {
					return nil, false
				}
				inRoot = true
				continue
			}
			if cur == nil && local == "changeSet" {
				var id, author string
				var runOnChange bool
				for _, a := range t.Attr {
					switch a.Name.Local {
					case "id":
						id = a.Value
					case "author":
						author = a.Value
					case "runOnChange":
						runOnChange = strings.EqualFold(a.Value, "true")
					}
				}
				cur = &ChangeSet{
					Key:         author + "::" + id,
					ID:          id,
					Author:      author,
					RunOnChange: runOnChange,
					Line:        findIDLine(content, id),
				}
				csDepth = 1
				body.Reset()
				continue
			}
			if cur != nil {
				csDepth++
				if strings.EqualFold(local, "validCheckSum") {
					cur.AnyCheckSum = true
				}
				if skipDepth > 0 || liquibaseNotChecksummed[strings.ToLower(local)] {
					skipDepth++
					continue
				}
				body.WriteByte('<')
				body.WriteString(local)
				attrs := make([]xml.Attr, 0, len(t.Attr))
				for _, a := range t.Attr {
					if a.Name.Space != "xmlns" && a.Name.Local != "xmlns" {
						attrs = append(attrs, a)
					}
				}
				sort.Slice(attrs, func(i, j int) bool { return attrs[i].Name.Local < attrs[j].Name.Local })
				for _, a := range attrs {
					body.WriteByte(' ')
					body.WriteString(a.Name.Local)
					body.WriteByte('=')
					body.WriteString(squeezeWS(a.Value))
				}
				body.WriteByte('>')
			}
		case xml.CharData:
			if cur != nil && skipDepth == 0 {
				body.WriteString(squeezeWS(string(t)))
			}
		case xml.EndElement:
			if cur != nil {
				if skipDepth > 0 {
					skipDepth--
				} else if csDepth > 1 {
					body.WriteString("</>")
				}
				csDepth--
				if csDepth == 0 {
					cur.Content = body.String()
					out = append(out, *cur)
					cur = nil
				}
			}
		}
	}
	return out, inRoot
}

func squeezeWS(s string) string {
	return strings.TrimSpace(reWhitespace.ReplaceAllString(s, ""))
}

func findIDLine(content, id string) int {
	if id == "" {
		return 1
	}
	lines := strings.Split(strings.ReplaceAll(content, "\r\n", "\n"), "\n")
	for i, l := range lines {
		if strings.Contains(l, id) && (strings.Contains(l, "id") || strings.Contains(l, "changeSet")) {
			return i + 1
		}
	}
	return 1
}
