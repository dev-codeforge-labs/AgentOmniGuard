package project

import (
	"os"
	"path/filepath"
	"runtime"
	"strings"
)

// ToolExecutable describes a resolved native executable or project wrapper.
type ToolExecutable struct {
	Command []string
	Source  string // "wrapper" | "daemon" | "local-bin" | "path"
}

// LocateMaven resolves mvnw(.cmd) -> mvnd (if useDaemon) -> mvn(.cmd).
func LocateMaven(reactorRoot string, useDaemon bool, env map[string]string, windows bool) (ToolExecutable, bool) {
	wrapperName := "mvnw"
	if windows {
		wrapperName = "mvnw.cmd"
	}
	if p := filepath.Join(reactorRoot, wrapperName); fileExists(p) {
		return ToolExecutable{Command: []string{p}, Source: "wrapper"}, true
	}
	if useDaemon {
		if p, ok := FindOnPath("mvnd", env, windows); ok {
			return ToolExecutable{Command: []string{p}, Source: "daemon"}, true
		}
	}
	if p, ok := FindOnPath("mvn", env, windows); ok {
		return ToolExecutable{Command: []string{p}, Source: "path"}, true
	}
	return ToolExecutable{}, false
}

// LocateGradle resolves gradlew(.bat) -> gradle(.bat).
func LocateGradle(reactorRoot string, env map[string]string, windows bool) (ToolExecutable, bool) {
	wrapperName := "gradlew"
	if windows {
		wrapperName = "gradlew.bat"
	}
	if p := filepath.Join(reactorRoot, wrapperName); fileExists(p) {
		return ToolExecutable{Command: []string{p}, Source: "wrapper"}, true
	}
	if p, ok := FindOnPath("gradle", env, windows); ok {
		return ToolExecutable{Command: []string{p}, Source: "path"}, true
	}
	return ToolExecutable{}, false
}

// LocateNodeTool checks <stackRoot>/node_modules/.bin/<tool> before PATH.
func LocateNodeTool(stackRoot, tool string, env map[string]string, windows bool) (ToolExecutable, bool) {
	binDir := filepath.Join(stackRoot, "node_modules", ".bin")
	suffixes := []string{""}
	if windows {
		suffixes = []string{".cmd", ".exe", ".bat"}
	}
	for _, suf := range suffixes {
		candidate := filepath.Join(binDir, tool+suf)
		if fileExists(candidate) {
			return ToolExecutable{Command: []string{candidate}, Source: "local-bin"}, true
		}
	}
	if p, ok := FindOnPath(tool, env, windows); ok {
		return ToolExecutable{Command: []string{p}, Source: "path"}, true
	}
	return ToolExecutable{}, false
}

// LocateTool looks up a standard CLI tool (go, dotnet, cargo, pytest, ruff, etc.) on PATH.
func LocateTool(name string, env map[string]string, windows bool) (ToolExecutable, bool) {
	if p, ok := FindOnPath(name, env, windows); ok {
		return ToolExecutable{Command: []string{p}, Source: "path"}, true
	}
	return ToolExecutable{}, false
}

// FindOnPath searches PATH honoring Windows PATHEXT rules: an extensionless
// query like "mvn" on Windows never matches an extensionless Unix shell script
// when "mvn.cmd" exists (avoiding Win32 CreateProcess failures).
func FindOnPath(name string, env map[string]string, windows bool) (string, bool) {
	pathVar := getEnvCaseInsensitive(env, "PATH")
	if strings.TrimSpace(pathVar) == "" {
		return "", false
	}
	sep := ":"
	if windows {
		sep = ";"
	}
	suffixes := []string{""}
	if windows {
		suffixes = windowsPathExtensions(env, name)
	}
	for _, dir := range strings.Split(pathVar, sep) {
		dir = strings.TrimSpace(dir)
		if dir == "" {
			continue
		}
		for _, suf := range suffixes {
			candidate := filepath.Join(dir, name+suf)
			info, err := os.Stat(candidate)
			if err != nil || info.IsDir() {
				continue
			}
			if !windows && runtime.GOOS != "windows" && info.Mode()&0o111 == 0 {
				continue
			}
			abs, err := filepath.Abs(candidate)
			if err == nil {
				return abs, true
			}
			return candidate, true
		}
	}
	return "", false
}

func windowsPathExtensions(env map[string]string, name string) []string {
	pathext := getEnvCaseInsensitive(env, "PATHEXT")
	if strings.TrimSpace(pathext) == "" {
		pathext = ".COM;.EXE;.BAT;.CMD"
	}
	var suffixes []string
	if strings.Contains(name, ".") {
		suffixes = append(suffixes, "")
	}
	for _, ext := range strings.Split(pathext, ";") {
		if ext = strings.TrimSpace(ext); ext != "" {
			low := strings.ToLower(ext)
			suffixes = append(suffixes, low)
			if low != ext {
				suffixes = append(suffixes, ext)
			}
		}
	}
	return suffixes
}

func getEnvCaseInsensitive(env map[string]string, key string) string {
	if v, ok := env[key]; ok {
		return v
	}
	for k, v := range env {
		if strings.EqualFold(k, key) {
			return v
		}
	}
	return ""
}
