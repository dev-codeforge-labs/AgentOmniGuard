package db

import (
	"bufio"
	"hash/crc32"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
)

// FlywayFile describes a parsed Flyway migration filename.
type FlywayFile struct {
	Kind             string // "V" (versioned), "R" (repeatable), "U" (undo)
	RawVersion       string
	CanonicalVersion string // "1", "1.0", "1_0" all canonicalize to "1"
	Description      string
	Extension        string
}

var reFlywayName = regexp.MustCompile(`^([VRU])([0-9][0-9._]*)?__(.+)\.(sql|java)$`)

// ParseFlywayFilename parses standard Flyway migration filenames (V1__init.sql,
// V1.2_3__add_col.sql, R__views.sql, V2__Fix.java).
func ParseFlywayFilename(relPath string) (FlywayFile, bool) {
	base := filepath.Base(relPath)
	m := reFlywayName.FindStringSubmatch(base)
	if m == nil {
		return FlywayFile{}, false
	}
	kind := m[1]
	rawVer := m[2]
	if (kind == "V" || kind == "U") && rawVer == "" {
		return FlywayFile{}, false
	}
	return FlywayFile{
		Kind:             kind,
		RawVersion:       rawVer,
		CanonicalVersion: CanonicalFlywayVersion(rawVer),
		Description:      m[3],
		Extension:        strings.ToLower(m[4]),
	}, true
}

// CanonicalFlywayVersion normalizes Flyway versions so "1", "1.0", and "1_0" match.
func CanonicalFlywayVersion(raw string) string {
	if raw == "" {
		return ""
	}
	parts := strings.FieldsFunc(raw, func(r rune) bool { return r == '.' || r == '_' })
	nums := make([]string, 0, len(parts))
	for _, p := range parts {
		if n, err := strconv.ParseUint(p, 10, 64); err == nil {
			nums = append(nums, strconv.FormatUint(n, 10))
		} else {
			nums = append(nums, p)
		}
	}
	for len(nums) > 1 && nums[len(nums)-1] == "0" {
		nums = nums[:len(nums)-1]
	}
	return strings.Join(nums, ".")
}

// FlywayChecksum computes Flyway's exact CRC32 over UTF-8 bytes of every line
// with line terminators excluded and a leading UTF-8 BOM stripped.
// Changing CRLF<->LF or adding/removing blank lines preserves the checksum;
// any other edit (including comments or trailing spaces) changes it.
func FlywayChecksum(content string) int32 {
	h := crc32.NewIEEE()
	scanner := bufio.NewScanner(strings.NewReader(content))
	// Allow lines up to 4 MB.
	scanner.Buffer(make([]byte, 64*1024), 4*1024*1024)
	first := true
	for scanner.Scan() {
		line := scanner.Text()
		if first {
			line = strings.TrimPrefix(line, "\uFEFF")
			first = false
		}
		_, _ = h.Write([]byte(line))
	}
	return int32(h.Sum32())
}
