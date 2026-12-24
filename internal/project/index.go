package project

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"
)

const indexSchemaVersion = 1

// FileIndexEntry captures lightweight per-file metadata cached by `warmup`.
type FileIndexEntry struct {
	RelPath     string   `json:"relPath"`
	Hash        string   `json:"hash"`
	ConfigKeys  []string `json:"configKeys,omitempty"`
	EntityNames []string `json:"entityNames,omitempty"`
}

// RepoIndex is the lightweight persistent cache written to .agentomniguard/cache/index.json
// by `agentomniguard warmup` and refreshed incrementally on edited files.
type RepoIndex struct {
	Version    int                       `json:"version"`
	BuiltAt    time.Time                 `json:"builtAt"`
	Repository Repository                `json:"repository"`
	Files      map[string]FileIndexEntry `json:"files"`
}

// BuildIndex scans projectRoot once to detect all stacks/frameworks and index
// relevant source/config files for instant POST_EDIT context lookups.
func BuildIndex(projectRoot string) (RepoIndex, error) {
	repo, err := Detect(projectRoot)
	if err != nil {
		return RepoIndex{}, err
	}
	idx := RepoIndex{
		Version:    indexSchemaVersion,
		BuiltAt:    time.Now().UTC(),
		Repository: repo,
		Files:      make(map[string]FileIndexEntry),
	}

	_ = filepath.WalkDir(repo.Root, func(path string, d fs.DirEntry, walkErr error) error {
		if walkErr != nil {
			return nil
		}
		if d.IsDir() {
			if path != repo.Root && ignoredDirs[d.Name()] {
				return filepath.SkipDir
			}
			return nil
		}
		rel, err := filepath.Rel(repo.Root, path)
		if err != nil {
			return nil
		}
		rel = filepath.ToSlash(rel)
		if !isIndexableFile(rel) {
			return nil
		}
		if entry, ok := indexSingleFile(rel, path); ok {
			idx.Files[rel] = entry
		}
		return nil
	})

	return idx, nil
}

// SaveIndex persists idx atomically to cachePath.
func SaveIndex(cachePath string, idx RepoIndex) error {
	if err := os.MkdirAll(filepath.Dir(cachePath), 0o755); err != nil {
		return err
	}
	data, err := json.MarshalIndent(idx, "", "  ")
	if err != nil {
		return err
	}
	tmp, err := os.CreateTemp(filepath.Dir(cachePath), ".index-*")
	if err != nil {
		return err
	}
	tmpName := tmp.Name()
	if _, err := tmp.Write(append(data, '\n')); err != nil {
		_ = tmp.Close()
		_ = os.Remove(tmpName)
		return err
	}
	if err := tmp.Close(); err != nil {
		_ = os.Remove(tmpName)
		return err
	}
	if err := os.Rename(tmpName, cachePath); err != nil {
		_ = os.Remove(cachePath)
		return os.Rename(tmpName, cachePath)
	}
	return nil
}

// LoadIndex reads a persisted RepoIndex if present and schema-compatible.
func LoadIndex(cachePath string) (RepoIndex, bool) {
	data, err := os.ReadFile(cachePath)
	if err != nil {
		return RepoIndex{}, false
	}
	var idx RepoIndex
	if err := json.Unmarshal(data, &idx); err != nil || idx.Version != indexSchemaVersion {
		return RepoIndex{}, false
	}
	if idx.Files == nil {
		idx.Files = make(map[string]FileIndexEntry)
	}
	return idx, true
}

// UpdateFile refreshes a single edited file inside idx (or removes it when deleted).
func (idx *RepoIndex) UpdateFile(relPath, absPath string) {
	rel := normalizeRel(relPath)
	if !isIndexableFile(rel) {
		return
	}
	if entry, ok := indexSingleFile(rel, absPath); ok {
		if idx.Files == nil {
			idx.Files = make(map[string]FileIndexEntry)
		}
		idx.Files[rel] = entry
	} else {
		delete(idx.Files, rel)
	}
}

func isIndexableFile(rel string) bool {
	low := strings.ToLower(rel)
	ext := filepath.Ext(low)
	switch ext {
	case ".java", ".go", ".cs", ".py", ".rs", ".ts", ".tsx", ".js", ".jsx", ".html", ".yml", ".yaml", ".properties", ".json", ".toml":
		return true
	}
	return strings.HasPrefix(filepath.Base(low), ".env")
}

func indexSingleFile(rel, absPath string) (FileIndexEntry, bool) {
	data, err := os.ReadFile(absPath)
	if err != nil {
		return FileIndexEntry{}, false
	}
	sum := sha256.Sum256(data)
	entry := FileIndexEntry{
		RelPath: rel,
		Hash:    hex.EncodeToString(sum[:])[:16],
	}
	// Quick lightweight scan for @Entity classes (Java/JPA) to accelerate SPR-015/016 lookups.
	if strings.HasSuffix(strings.ToLower(rel), ".java") && strings.Contains(string(data), "@Entity") {
		base := strings.TrimSuffix(filepath.Base(rel), filepath.Ext(rel))
		entry.EntityNames = []string{base}
	}
	sort.Strings(entry.EntityNames)
	return entry, true
}
