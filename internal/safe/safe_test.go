package safe

import (
	"errors"
	"testing"
)

func TestDoTurnsAPanicIntoAnError(t *testing.T) {
	var m map[string]int
	err := Do(func() error { m["x"] = 1; return nil })
	if !errors.Is(err, ErrPanic) {
		t.Errorf("got %v", err)
	}
	want := errors.New("ordinary")
	if err := Do(func() error { return want }); err != want {
		t.Errorf("an ordinary error must stay as it is, got %v", err)
	}
	if err := Do(func() error { return nil }); err != nil {
		t.Errorf("got %v", err)
	}
}
