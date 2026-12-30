package engine

import (
	"context"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/keelwatch/keelwatch/internal/demo"
	"github.com/keelwatch/keelwatch/internal/docker"
	"github.com/keelwatch/keelwatch/internal/model"
	"github.com/keelwatch/keelwatch/internal/notify"
	"github.com/keelwatch/keelwatch/internal/store"
)

// fakeSource is both the CVE scanner and the registry; fail makes every check error.
type fakeSource struct {
	now  time.Time
	fail bool
	cve  atomic.Int32
	reg  atomic.Int32
}

func (f *fakeSource) Available() bool { return true }

func (f *fakeSource) Scan(_ context.Context, ref, id string) *model.ImageScan {
	f.cve.Add(1)
	if f.fail {
		return &model.ImageScan{ImageID: id, Ref: ref, ScannedAt: f.now, Error: "trivy: no network", Counts: map[string]int{}}
	}
	return &model.ImageScan{ImageID: id, Ref: ref, ScannedAt: f.now, Counts: map[string]int{"critical": 3}}
}

type fakeRegistry struct{ f *fakeSource }

func (r fakeRegistry) Check(_ context.Context, ref string, _ []string) *model.UpdateStatus {
	r.f.reg.Add(1)
	if r.f.fail {
		return &model.UpdateStatus{Ref: ref, CheckedAt: r.f.now, Error: "no network"}
	}
	return &model.UpdateStatus{Ref: ref, CheckedAt: r.f.now, DigestNew: true, RemoteDigs: "sha256:new"}
}

func demoEngine(t *testing.T, cfg Config, f *fakeSource, n *notify.Notifier) (*Engine, *store.Store) {
	t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	dir := t.TempDir()
	host, err := demo.Start(ctx, dir)
	if err != nil {
		t.Fatal(err)
	}
	dc, _ := docker.New(host)
	st, err := store.Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	e := New(cfg, dc, fakeRegistry{f}, f, st, n, slog.New(slog.NewTextHandler(io.Discard, nil)))
	e.now = func() time.Time { return f.now }
	return e, st
}

// A failed check must not hide what the last good one found. (Short test name: it is part of a unix socket path.)
func TestFailedChecks(t *testing.T) {
	start := time.Now().UTC()
	f := &fakeSource{now: start}
	e, _ := demoEngine(t, Config{CheckUpdates: true}, f, nil)
	rules := func() map[string]model.Finding {
		t.Helper()
		snap, err := e.ScanOnce(context.Background())
		if err != nil {
			t.Fatal(err)
		}
		if warned := strings.Contains(strings.Join(snap.Errors, "\n"), "CVE scan failed for "); warned != f.fail {
			t.Errorf("CVE scans fail: %v, but report warnings are %q", f.fail, snap.Errors)
		}
		out := map[string]model.Finding{}
		for _, x := range snap.Findings {
			out[x.Rule] = x
		}
		return out
	}
	check := func(when string, fs map[string]model.Finding) {
		t.Helper()
		for _, r := range []string{"cve-critical", "digest-stale"} {
			if x, ok := fs[r]; !ok || !x.FirstSeen.Equal(start) {
				t.Errorf("%s: %s found=%v firstSeen=%v, want it kept since %v", when, r, ok, x.FirstSeen, start)
			}
		}
	}
	check("first scan", rules())
	f.fail, f.now = true, start.Add(25*time.Hour)
	check("failed rescan", rules())

	cve, reg := f.cve.Load(), f.reg.Load()
	f.now = f.now.Add(time.Minute)
	check("straight after", rules())
	if f.cve.Load() != cve || f.reg.Load() != reg {
		t.Errorf("failed checks retried at once: cve %d->%d, registry %d->%d", cve, f.cve.Load(), reg, f.reg.Load())
	}
	f.now = f.now.Add(2 * time.Hour)
	f.fail = false
	check("recovered", rules())
	if f.cve.Load() == cve || f.reg.Load() == reg {
		t.Error("failed checks were not retried well before the TTL")
	}
}

// A finding counts as announced only once a channel has accepted the message.
func TestNotifyRetry(t *testing.T) {
	var hits atomic.Int32
	var status atomic.Int32
	status.Store(http.StatusServiceUnavailable)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		hits.Add(1)
		w.WriteHeader(int(status.Load()))
	}))
	defer srv.Close()
	broken := httptest.NewServer(http.NotFoundHandler())
	defer broken.Close()

	n := notify.New(notify.Config{})
	e, st := demoEngine(t, Config{}, &fakeSource{now: time.Now().UTC()}, n)
	scan := func(when string, wantHits int32, wantMarked bool) {
		t.Helper()
		if _, err := e.ScanOnce(context.Background()); err != nil {
			t.Fatal(err)
		}
		if hits.Load() != wantHits {
			t.Errorf("%s: %d messages sent, want %d", when, hits.Load(), wantHits)
		}
		st.View(func(s *store.State) {
			if (len(s.NotifiedIDs) > 0) != wantMarked {
				t.Errorf("%s: %d findings marked as notified, want any=%v", when, len(s.NotifiedIDs), wantMarked)
			}
		})
	}
	scan("no channel", 0, false)
	n.SetOverride(notify.Config{WebhookURL: srv.URL})
	scan("server down", 1, false)
	status.Store(http.StatusOK)
	n.SetOverride(notify.Config{WebhookURL: srv.URL, NtfyURL: broken.URL}) // one dead channel must not cause repeats
	scan("server back", 2, true)
	scan("already sent", 2, true)
}
