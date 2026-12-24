package notify

import (
	"strings"
	"testing"
)

func TestOSNotificationCommands(t *testing.T) {
	if cmd := SoundCommand("windows"); cmd[0] != "powershell" {
		t.Errorf("windows sound cmd = %v", cmd)
	}
	if cmd := SoundCommand("darwin"); cmd[0] != "afplay" {
		t.Errorf("darwin sound cmd = %v", cmd)
	}
	if cmd := SoundCommand("linux"); cmd[0] != "paplay" {
		t.Errorf("linux sound cmd = %v", cmd)
	}
	if cmd := ToastCommand("windows", "Title", "Agent's stuck"); cmd[0] != "powershell" || !strings.Contains(cmd[3], "Agent''s stuck") {
		t.Errorf("windows toast cmd = %v", cmd)
	}
	if cmd := ToastCommand("linux", "Title", "Msg"); cmd[0] != "notify-send" {
		t.Errorf("linux toast cmd = %v", cmd)
	}
}
