package state

import (
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"time"
)

// Prune deletes the sessions, reports and handoff documents that nobody has written to for
// retentionDays. It never touches keepSession, and looks for old files at most once a day.
func Prune(paths Paths, keepSession string, retentionDays int, now time.Time) {
	if retentionDays <= 0 {
		return
	}
	marker := filepath.Join(paths.CacheDir(), "last-prune")
	if info, err := os.Stat(marker); err == nil && now.Sub(info.ModTime()) < 24*time.Hour {
		return
	}
	if os.WriteFile(marker, nil, 0o644) != nil {
		return
	}
	limit := now.AddDate(0, 0, -retentionDays)

	sessions, _ := os.ReadDir(paths.SessionsDir())
	for _, e := range sessions {
		dir := filepath.Join(paths.SessionsDir(), e.Name())
		if e.IsDir() && e.Name() != SanitizeSessionID(keepSession) && lastWrite(dir).Before(limit) {
			_ = os.RemoveAll(dir)
		}
	}
	for _, dir := range []string{paths.ReportsDir(), paths.HandoffDir()} {
		files, _ := os.ReadDir(dir)
		for _, e := range files {
			info, err := e.Info()
			if err == nil && info.Mode().IsRegular() && !strings.HasPrefix(e.Name(), "last-report.") && info.ModTime().Before(limit) {
				_ = os.Remove(filepath.Join(dir, e.Name()))
			}
		}
	}
}

// lastWrite returns when anything under dir changed for the last time.
func lastWrite(dir string) time.Time {
	var last time.Time
	_ = filepath.WalkDir(dir, func(_ string, d fs.DirEntry, err error) error {
		if err != nil {
			return nil
		}
		if info, err := d.Info(); err == nil && info.ModTime().After(last) {
			last = info.ModTime()
		}
		return nil
	})
	return last
}
