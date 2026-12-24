package notify

import (
	"context"
	"fmt"
	"net/http"
	"runtime"
	"strings"
	"time"

	"github.com/dev-codeforge-labs/agentomniguard/internal/config"
	"github.com/dev-codeforge-labs/agentomniguard/internal/proc"
)

const notifyTimeout = 2 * time.Second

// Event describes a user notification triggered on HALT or consultation status.
type Event struct {
	Title   string
	Message string
}

// Notifier delivers fire-and-forget alerts (errors are swallowed, never fatal).
type Notifier interface {
	Send(ctx context.Context, ev Event)
}

// SystemNotifier delivers OS sound, OS toast, and optional ntfy HTTP notifications.
type SystemNotifier struct {
	Config     config.NotifyConfig
	Runner     proc.Runner
	OS         string // defaults to runtime.GOOS
	HTTPClient *http.Client
}

// NewSystemNotifier creates a notifier bound to the host OS and proc.Runner.
func NewSystemNotifier(cfg config.NotifyConfig, runner proc.Runner) *SystemNotifier {
	return &SystemNotifier{
		Config:     cfg,
		Runner:     runner,
		OS:         runtime.GOOS,
		HTTPClient: &http.Client{Timeout: notifyTimeout},
	}
}

// Send dispatches enabled channels with a hard 2 s cap; failures are silently ignored.
func (n *SystemNotifier) Send(ctx context.Context, ev Event) {
	sendCtx, cancel := context.WithTimeout(ctx, notifyTimeout)
	defer cancel()

	if n.Config.Sound && n.Runner != nil {
		if cmd := SoundCommand(n.OS); len(cmd) > 0 {
			_, _ = n.Runner.Run(sendCtx, proc.Request{Command: cmd, Timeout: notifyTimeout})
		}
	}
	if n.Config.Toast && n.Runner != nil {
		if cmd := ToastCommand(n.OS, ev.Title, ev.Message); len(cmd) > 0 {
			_, _ = n.Runner.Run(sendCtx, proc.Request{Command: cmd, Timeout: notifyTimeout})
		}
	}
	if n.Config.Ntfy.Enabled && strings.TrimSpace(n.Config.Ntfy.URL) != "" {
		n.sendNtfy(sendCtx, ev)
	}
}

// SoundCommand builds the OS-native alert sound command line.
func SoundCommand(goos string) []string {
	switch goos {
	case "windows":
		return []string{"powershell", "-NoProfile", "-Command", "[System.Media.SystemSounds]::Exclamation.Play()"}
	case "darwin":
		return []string{"afplay", "/System/Library/Sounds/Funk.aiff"}
	default:
		return []string{"paplay", "/usr/share/sounds/freedesktop/stereo/dialog-warning.oga"}
	}
}

// ToastCommand builds the OS-native desktop notification command line.
func ToastCommand(goos, title, message string) []string {
	safeTitle := sanitizeSingleLine(title)
	safeMsg := sanitizeSingleLine(message)
	switch goos {
	case "windows":
		script := fmt.Sprintf(
			`[Windows.UI.Notifications.ToastNotificationManager, Windows.UI.Notifications, ContentType = WindowsRuntime] | Out-Null; `+
				`$xml = [Windows.UI.Notifications.ToastNotificationManager]::GetTemplateContent([Windows.UI.Notifications.ToastTemplateType]::ToastText02); `+
				`$nodes = $xml.GetElementsByTagName('text'); `+
				`$nodes.Item(0).AppendChild($xml.CreateTextNode('%s')) | Out-Null; `+
				`$nodes.Item(1).AppendChild($xml.CreateTextNode('%s')) | Out-Null; `+
				`[Windows.UI.Notifications.ToastNotificationManager]::CreateToastNotifier('AgentOmniGuard').Show([Windows.UI.Notifications.ToastNotification]::new($xml))`,
			escapePS(safeTitle), escapePS(safeMsg),
		)
		return []string{"powershell", "-NoProfile", "-Command", script}
	case "darwin":
		script := fmt.Sprintf(`display notification %q with title %q`, safeMsg, safeTitle)
		return []string{"osascript", "-e", script}
	default:
		return []string{"notify-send", safeTitle, safeMsg}
	}
}

func (n *SystemNotifier) sendNtfy(ctx context.Context, ev Event) {
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, n.Config.Ntfy.URL, strings.NewReader(ev.Message))
	if err != nil {
		return
	}
	if ev.Title != "" {
		req.Header.Set("Title", sanitizeSingleLine(ev.Title))
	}
	client := n.HTTPClient
	if client == nil {
		client = &http.Client{Timeout: notifyTimeout}
	}
	resp, err := client.Do(req)
	if err == nil && resp != nil {
		_ = resp.Body.Close()
	}
}

func sanitizeSingleLine(s string) string {
	s = strings.ReplaceAll(s, "\r", " ")
	s = strings.ReplaceAll(s, "\n", " ")
	if len(s) > 240 {
		s = s[:240]
	}
	return strings.TrimSpace(s)
}

func escapePS(s string) string {
	return strings.ReplaceAll(s, "'", "''")
}
