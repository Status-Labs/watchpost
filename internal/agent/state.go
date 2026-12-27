package agent

import (
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
)

// state is what was already posted, per destination, so one that's down catches
// up later without repeats in the others.
type state struct {
	// Runs in a row that had an error, and when that streak began (Unix seconds).
	Failures     int                   `json:"failures"`
	FailingSince int64                 `json:"failing_since"`
	Destinations map[string]*destState `json:"destinations"`
	// Messages the AI wrote, by message ID, until the run after they're posted.
	// A chat that's down doesn't make the AI write them again.
	Written map[string]string `json:"written,omitempty"`
}

type destState struct {
	// The first summary was posted.
	Started bool            `json:"started"`
	Sent    map[string]bool `json:"sent"`
	// Watched names whose existing CVEs were recorded, so only new ones post.
	Names  map[string]bool `json:"names"`
	Warned bool            `json:"warned"`
	// When the last weekly summary was posted, or was turned on (Unix seconds).
	Weekly int64 `json:"weekly,omitempty"`
}

func (s *state) dest(name string) *destState {
	d := s.Destinations[name]
	if d == nil {
		d = &destState{}
		s.Destinations[name] = d
	}
	if d.Sent == nil {
		d.Sent = map[string]bool{}
	}
	if d.Names == nil {
		d.Names = map[string]bool{}
	}
	return d
}

func loadState(path string) (*state, error) {
	s := &state{}
	raw, err := os.ReadFile(path)
	if err != nil && !errors.Is(err, fs.ErrNotExist) {
		return nil, err
	}
	if err == nil {
		if err := json.Unmarshal(raw, s); err != nil {
			return nil, fmt.Errorf("%s is damaged; delete it to start over: %w", path, err)
		}
	}
	if s.Written == nil {
		s.Written = map[string]string{}
	}
	if s.Destinations == nil {
		s.Destinations = map[string]*destState{}
	}
	return s, nil
}

// save replaces the file in one step, so a crash can't leave half of it.
func (s *state) save(path string) error {
	raw, err := json.Marshal(s)
	if err != nil {
		return err
	}
	dir := filepath.Dir(path)
	// It lists what's vulnerable here, so only this user can read it.
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	f, err := os.CreateTemp(dir, ".state-*")
	if err != nil {
		return err
	}
	defer os.Remove(f.Name())
	_, err = f.Write(raw)
	if err := errors.Join(err, f.Sync(), f.Close()); err != nil {
		return err
	}
	return os.Rename(f.Name(), path)
}
