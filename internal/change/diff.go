package change

import "strings"

// LineRange is an inclusive 1-based line interval [Start, End].
type LineRange struct {
	Start int
	End   int
}

// LineRanges is a set of changed 1-based line intervals in the current file.
type LineRanges struct {
	Ranges []LineRange
}

// Contains reports whether the 1-based line falls inside any changed interval.
func (lr LineRanges) Contains(line int) bool {
	if line <= 0 {
		return false
	}
	for _, r := range lr.Ranges {
		if line >= r.Start && line <= r.End {
			return true
		}
	}
	return false
}

// Empty reports whether no line ranges are recorded.
func (lr LineRanges) Empty() bool {
	return len(lr.Ranges) == 0
}

// ChangedLineRanges computes the changed/added 1-based line intervals in current
// compared to baseline. Pure deletions mark the line immediately before and after
// the deletion gap in current so findings caused by removed code (e.g. a deleted
// close()) still match as inside the changed area.
func ChangedLineRanges(baseline, current string) LineRanges {
	oldLines := splitLines(baseline)
	newLines := splitLines(current)
	if len(newLines) == 0 {
		return LineRanges{}
	}
	if len(oldLines) == 0 {
		return LineRanges{Ranges: []LineRange{{Start: 1, End: len(newLines)}}}
	}

	// Trim identical prefix & suffix to keep DP small even on huge files.
	prefix := 0
	for prefix < len(oldLines) && prefix < len(newLines) && oldLines[prefix] == newLines[prefix] {
		prefix++
	}
	oldEnd := len(oldLines)
	newEnd := len(newLines)
	for oldEnd > prefix && newEnd > prefix && oldLines[oldEnd-1] == newLines[newEnd-1] {
		oldEnd--
		newEnd--
	}
	if prefix == oldEnd && prefix == newEnd {
		return LineRanges{} // identical
	}

	oldMid := oldLines[prefix:oldEnd]
	newMid := newLines[prefix:newEnd]

	// Guard against pathological giant diffs (> 4000×4000): fall back to marking the entire middle hunk.
	if len(oldMid)*len(newMid) > 16_000_000 {
		start := max(1, prefix+1)
		end := max(start, newEnd)
		if newEnd == prefix {
			return markGap(prefix, len(newLines))
		}
		return LineRanges{Ranges: []LineRange{{Start: start, End: end}}}
	}

	// Standard LCS DP over the trimmed middle slice.
	m, n := len(oldMid), len(newMid)
	dp := make([]int, (m+1)*(n+1))
	stride := n + 1
	for i := m - 1; i >= 0; i-- {
		for j := n - 1; j >= 0; j-- {
			if oldMid[i] == newMid[j] {
				dp[i*stride+j] = dp[(i+1)*stride+(j+1)] + 1
			} else {
				a := dp[(i+1)*stride+j]
				b := dp[i*stride+(j+1)]
				if a >= b {
					dp[i*stride+j] = a
				} else {
					dp[i*stride+j] = b
				}
			}
		}
	}

	changed := make([]bool, len(newLines)+1) // 1-based
	i, j := 0, 0
	for i < m || j < n {
		if i < m && j < n && oldMid[i] == newMid[j] {
			i++
			j++
			continue
		}
		if j < n && (i == m || dp[i*stride+(j+1)] >= dp[(i+1)*stride+j]) {
			// Insertion in new at 1-based line prefix + j + 1
			changed[prefix+j+1] = true
			j++
		} else {
			// Deletion from old before new line prefix + j + 1: mark surrounding lines
			if pos := prefix + j; pos >= 1 && pos <= len(newLines) {
				changed[pos] = true
			}
			if pos := prefix + j + 1; pos >= 1 && pos <= len(newLines) {
				changed[pos] = true
			}
			i++
		}
	}

	var ranges []LineRange
	for line := 1; line <= len(newLines); line++ {
		if !changed[line] {
			continue
		}
		start := line
		for line+1 <= len(newLines) && changed[line+1] {
			line++
		}
		ranges = append(ranges, LineRange{Start: start, End: line})
	}
	return LineRanges{Ranges: ranges}
}

func markGap(prefix, totalNew int) LineRanges {
	start := prefix
	if start < 1 {
		start = 1
	}
	end := prefix + 1
	if end > totalNew {
		end = totalNew
	}
	return LineRanges{Ranges: []LineRange{{Start: start, End: end}}}
}

func splitLines(text string) []string {
	if text == "" {
		return nil
	}
	norm := strings.ReplaceAll(text, "\r\n", "\n")
	norm = strings.TrimSuffix(norm, "\n")
	return strings.Split(norm, "\n")
}
