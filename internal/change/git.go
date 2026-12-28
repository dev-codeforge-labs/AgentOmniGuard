package change

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/dev-codeforge-labs/agentomniguard/internal/proc"
	"github.com/dev-codeforge-labs/agentomniguard/internal/relpath"
)

// ErrGitDubiousOwnership indicates git refused to read the repository due to safe.directory.
var ErrGitDubiousOwnership = errors.New("git refused to read repository (dubious ownership / safe.directory)")

// GitClient provides strictly read-only git queries (never mutates git state).
type GitClient interface {
	IsRepo(ctx context.Context) (bool, error)
	ShowHEAD(ctx context.Context, relPath string) (string, bool, error)
	DirtyFiles(ctx context.Context) ([]string, error)
	IsTracked(ctx context.Context, relPath string) (bool, error)
}

// ProcessGitClient executes read-only git commands via proc.Runner.
type ProcessGitClient struct {
	Runner  proc.Runner
	Dir     string
	Timeout time.Duration
}

// NewGitClient creates a read-only ProcessGitClient rooted at dir.
func NewGitClient(runner proc.Runner, dir string, timeout time.Duration) ProcessGitClient {
	if timeout <= 0 {
		timeout = 5 * time.Second
	}
	return ProcessGitClient{Runner: runner, Dir: dir, Timeout: timeout}
}

func (g ProcessGitClient) runGit(ctx context.Context, args ...string) (proc.Result, error) {
	cmd := append([]string{"git", "-c", "core.quotepath=false"}, args...)
	res, err := g.Runner.Run(ctx, proc.Request{
		Command:     cmd,
		Dir:         g.Dir,
		Timeout:     g.Timeout,
		SplitStderr: true, // a warning must end up neither in a path nor in the content of a file
	})
	if err != nil {
		return res, err
	}
	switch {
	case strings.Contains(strings.ToLower(res.Stderr), "dubious ownership"):
		return res, ErrGitDubiousOwnership
	case res.TimedOut:
		return res, fmt.Errorf("git %s timed out", args[0])
	case res.Truncated:
		return res, fmt.Errorf("the output of git %s is too large", args[0])
	}
	return res, nil
}

func (g ProcessGitClient) IsRepo(ctx context.Context) (bool, error) {
	res, err := g.runGit(ctx, "rev-parse", "--is-inside-work-tree")
	if err != nil {
		return false, err
	}
	return res.ExitCode == 0 && strings.TrimSpace(res.Output) == "true", nil
}

func (g ProcessGitClient) ShowHEAD(ctx context.Context, relPath string) (string, bool, error) {
	// "HEAD:./path" is resolved against g.Dir; plain "HEAD:path" would be repository-root-relative.
	p := relpath.Slash(relPath)
	res, err := g.runGit(ctx, "show", "HEAD:./"+p)
	if err != nil {
		return "", false, err
	}
	if res.ExitCode != 0 {
		return "", false, nil
	}
	return res.Output, true, nil
}

func (g ProcessGitClient) IsTracked(ctx context.Context, relPath string) (bool, error) {
	p := relpath.Slash(relPath)
	res, err := g.runGit(ctx, "ls-files", "--error-unmatch", "--", p)
	if err != nil {
		return false, err
	}
	return res.ExitCode == 0, nil
}

// repoPrefix returns g.Dir relative to the repository root ("" at the root, otherwise ending in "/").
func (g ProcessGitClient) repoPrefix(ctx context.Context) (string, error) {
	res, err := g.runGit(ctx, "rev-parse", "--show-prefix")
	if err != nil {
		return "", err
	}
	if res.ExitCode != 0 {
		return "", errors.New("git rev-parse failed: " + strings.TrimSpace(res.Stderr))
	}
	return strings.TrimRight(res.Output, "\r\n"), nil
}

// DirtyFiles returns project-relative paths of all modified, staged, or untracked files under g.Dir.
// A staged rename gives both paths, just like the deletion and the new file it consists of.
func (g ProcessGitClient) DirtyFiles(ctx context.Context) ([]string, error) {
	prefix, err := g.repoPrefix(ctx)
	if err != nil {
		return nil, err
	}
	res, err := g.runGit(ctx, "status", "--porcelain", "-z", "-uall", "--", ".")
	if err != nil {
		return nil, err
	}
	if res.ExitCode != 0 {
		return nil, errors.New("git status failed: " + strings.TrimSpace(res.Stderr))
	}
	var out []string
	seen := make(map[string]bool)
	for _, p := range parseStatus(res.Output) {
		// The paths are relative to the repository root, not to g.Dir.
		rel, inProject := strings.CutPrefix(p, prefix)
		if inProject && rel != "" && !seen[rel] {
			seen[rel] = true
			out = append(out, rel)
		}
	}
	return out, nil
}

// parseStatus returns the paths of `git status --porcelain -z`: "XY path", each one ended by NUL and
// never quoted. The old path of a rename or a copy comes next, as an entry of its own without XY.
func parseStatus(output string) []string {
	var paths []string
	entries := strings.Split(output, "\x00")
	for i := 0; i < len(entries); i++ {
		if len(entries[i]) < 4 {
			continue
		}
		status := entries[i][:2]
		paths = append(paths, entries[i][3:])
		if strings.ContainsAny(status, "RC") && i+1 < len(entries) {
			i++
			if strings.Contains(status, "R") { // the source of a copy did not change
				paths = append(paths, entries[i])
			}
		}
	}
	return paths
}
