package engine

import (
	"context"
	"testing"
	"time"

	"github.com/keelwatch/keelwatch/internal/store"
)

// A crash-looping container starts a scan every few seconds. That must not push
// out the score history or finish the learning phase early.
func TestFrequentScans(t *testing.T) {
	f := &fakeSource{now: time.Now().UTC()}
	e, st, _ := fakeDocker(t, Config{ScanInterval: 30 * time.Minute}, f, nil, map[string]string{
		"/info":               `{"Name":"pi"}`,
		"/containers/json":    `[{"Id":"a"}]`,
		"/containers/a/json":  `{"Id":"a","Name":"/a","Image":"i","State":{"Running":true}}`,
		"/containers/a/top":   `{"Titles":["CMD"],"Processes":[["app"]]}`,
		"/containers/a/stats": `{}`,
	})
	check := func(when string, points, learned int) {
		t.Helper()
		e.ScanNow(context.Background())
		st.View(func(s *store.State) {
			if len(s.History) != points || s.Baselines["a"].Scans != learned {
				t.Errorf("%s: %d history points and %d learning scans, want %d and %d", when, len(s.History), s.Baselines["a"].Scans, points, learned)
			}
		})
	}
	check("first", 1, 1)
	for range 5 {
		f.now = f.now.Add(20 * time.Second)
		check("burst", 1, 1)
	}
	f.now = f.now.Add(29 * time.Minute)
	check("next interval", 2, 2)
	f.now = f.now.Add(-time.Hour) // a Pi without a clock battery can start in the past
	check("clock moved back", 3, 3)
}
