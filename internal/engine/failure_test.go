package engine

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/keelwatch/keelwatch/internal/docker"
	"github.com/keelwatch/keelwatch/internal/notify"
	"github.com/keelwatch/keelwatch/internal/store"
)

// Losing Docker must be visible, and announced once when it lasts.
func TestLostDocker(t *testing.T) {
	var sent atomic.Int32
	var status atomic.Int32
	status.Store(http.StatusServiceUnavailable)
	hook := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		sent.Add(1)
		w.WriteHeader(int(status.Load()))
	}))
	defer hook.Close()
	f := &fakeSource{now: time.Now().UTC()}
	e, st, _ := fakeDocker(t, Config{NotifyMinSev: "critical"}, f, notify.New(notify.Config{WebhookURL: hook.URL}),
		map[string]string{"/info": `{"Name":"pi"}`, "/containers/json": `[]`})
	good := e.dc
	step := func(when string, wantOK bool, wantSent int32) {
		t.Helper()
		if ok := e.ScanNow(context.Background()); ok != wantOK {
			t.Errorf("%s: scan ok=%v", when, ok)
		}
		st.View(func(s *store.State) {
			if (s.ScanFailure == nil) != wantOK {
				t.Errorf("%s: failure recorded as %+v", when, s.ScanFailure)
			}
			if s.ScanFailure != nil && !strings.Contains(s.ScanFailure.Error, "cannot reach Docker") {
				t.Errorf("%s: error %q", when, s.ScanFailure.Error)
			}
		})
		if sent.Load() != wantSent {
			t.Errorf("%s: %d messages sent, want %d", when, sent.Load(), wantSent)
		}
	}
	step("working", true, 0)
	e.dc, _ = docker.New("tcp://127.0.0.1:1")
	step("just lost", false, 0) // may be a short restart
	f.now = f.now.Add(6 * time.Minute)
	step("still lost, channel down", false, 1)
	status.Store(http.StatusOK)
	step("channel back", false, 2)
	step("already announced", false, 2)
	e.dc = good
	step("recovered", true, 2)
	e.dc, _ = docker.New("tcp://127.0.0.1:1")
	cancelled, cancel := context.WithCancel(context.Background())
	cancel()
	e.ScanNow(cancelled) // shutting down is not a failure
	st.View(func(s *store.State) {
		if s.ScanFailure != nil {
			t.Error("shutdown recorded as a failure")
		}
	})
}
