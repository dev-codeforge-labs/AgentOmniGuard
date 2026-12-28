// Package relpath is the only place that decides how a file is named inside a project: relative to
// the project root, with forward slashes. Ledgers, baselines, findings and git results are matched
// by that name, so two spellings of one file would count as two files.
package relpath

import (
	"path"
	"path/filepath"
	"regexp"
	"strings"
)

// mavenDrive matches the paths Maven prints on Windows: "/C:/repo/src/Foo.java".
var mavenDrive = regexp.MustCompile(`^/[A-Za-z]:[/\\]`)

// rooted matches absolute paths of any system, whichever this one is.
var rooted = regexp.MustCompile(`^(?:[/\\]|[A-Za-z]:[/\\])`)

// Slash returns p with forward slashes on every system.
func Slash(p string) string {
	return strings.ReplaceAll(filepath.ToSlash(p), `\`, "/")
}

// Within returns the name of abs inside root. ok is false when abs is root itself or lies outside.
// Either of them may go through a symbolic link that the other one does not.
func Within(root, abs string) (rel string, ok bool) {
	if rel, ok = within(root, abs); ok {
		return rel, true
	}
	// The file may be deleted, so only its folder is resolved.
	return within(Real(root), filepath.Join(Real(filepath.Dir(abs)), filepath.Base(abs)))
}

func within(root, abs string) (string, bool) {
	rel, err := filepath.Rel(root, abs)
	if err != nil || rel == "." || Escapes(rel) || filepath.IsAbs(rel) {
		return "", false
	}
	return Slash(rel), true
}

// Real returns p without symbolic links, or p itself when it does not exist.
func Real(p string) string {
	if real, err := filepath.EvalSymlinks(p); err == nil {
		return real
	}
	return p
}

// Escapes reports whether rel leaves the folder it is relative to. "..data" is an ordinary name.
func Escapes(rel string) bool {
	rel = Slash(rel)
	return rel == ".." || strings.HasPrefix(rel, "../")
}

// Join names, from the project root, a file that a tool reported relative to the stack in stackRoot.
func Join(stackRoot, file string) string {
	return path.Join(Slash(stackRoot), Slash(file))
}

// InStack is the inverse of Join: the name, inside the stack, of a file of the project.
func InStack(stackRoot, file string) string {
	file = path.Clean(Slash(file))
	if root := path.Clean(Slash(stackRoot)); root != "." {
		return strings.TrimPrefix(file, root+"/")
	}
	return file
}

// FromTool names, from the project root, a file as a build tool printed it: absolute, or relative to
// the stack it ran in. A file outside the project keeps the path that the tool gave.
func FromTool(raw, stackAbsRoot, stackRoot string) string {
	p := strings.TrimSpace(raw)
	if mavenDrive.MatchString(p) {
		p = p[1:]
	}
	if stackAbsRoot != "" {
		// Many tools print the real path of a project that was opened through a symbolic link, as
		// every temporary folder of macOS is.
		for _, root := range []string{stackAbsRoot, Real(stackAbsRoot)} {
			if rel, err := filepath.Rel(root, p); err == nil {
				if name := Join(stackRoot, rel); !Escapes(name) {
					return name
				}
			}
		}
	}
	if rooted.MatchString(p) {
		return Slash(p)
	}
	return Join(stackRoot, p)
}
