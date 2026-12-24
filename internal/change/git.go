package change

import (
	"context"
	"errors"
	"strings"
	"time"

	"github.com/dev-codeforge-labs/agentomniguard/internal/proc"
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
		Command: cmd,
		Dir:     g.Dir,
		Timeout: g.Timeout,
	})
	if err != nil {
		return res, err
	}
	if strings.Contains(strings.ToLower(res.Output), "dubious ownership") {
		return res, ErrGitDubiousOwnership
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
	p := slashPath(relPath)
	res, err := g.runGit(ctx, "show", "HEAD:"+p)
	if err != nil {
		return "", false, err
	}
	if res.ExitCode != 0 {
		return "", false, nil
	}
	return res.Output, true, nil
}

func (g ProcessGitClient) IsTracked(ctx context.Context, relPath string) (bool, error) {
	p := slashPath(relPath)
	res, err := g.runGit(ctx, "ls-files", "--error-unmatch", "--", p)
	if err != nil {
		return false, err
	}
	return res.ExitCode == 0, nil
}

// DirtyFiles returns project-relative paths of all modified, staged, or untracked files.
func (g ProcessGitClient) DirtyFiles(ctx context.Context) ([]string, error) {
	res, err := g.runGit(ctx, "status", "--porcelain", "-uall")
	if err != nil {
		return nil, err
	}
	if res.ExitCode != 0 {
		return nil, errors.New("git status failed: " + strings.TrimSpace(res.Output))
	}
	var out []string
	seen := make(map[string]bool)
	for _, rawLine := range strings.Split(strings.ReplaceAll(res.Output, "\r\n", "\n"), "\n") {
		if len(rawLine) < 4 {
			continue
		}
		pathPart := strings.TrimSpace(rawLine[3:])
		// Handle renames: "old -> new"
		if _, dst, ok := strings.Cut(pathPart, " -> "); ok {
			pathPart = strings.TrimSpace(dst)
		}
		pathPart = strings.Trim(pathPart, `"`)
		p := slashPath(pathPart)
		if p != "" && !seen[p] {
			seen[p] = true
			out = append(out, p)
		}
	}
	return out, nil
}
