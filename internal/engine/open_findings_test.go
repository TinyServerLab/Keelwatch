package engine

import (
	"context"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/keelwatch/keelwatch/internal/docker"
	"github.com/keelwatch/keelwatch/internal/model"
	"github.com/keelwatch/keelwatch/internal/notify"
	"github.com/keelwatch/keelwatch/internal/store"
)

func scanOK(t *testing.T, e *Engine) *model.Snapshot {
	t.Helper()
	snap, err := e.ScanOnce(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	return snap
}

func rules(snap *model.Snapshot) string {
	var out []string
	for _, f := range snap.Findings {
		out = append(out, f.Rule)
	}
	return " " + strings.Join(out, " ") + " "
}

type cveRecorder struct{ asked []string }

func (*cveRecorder) Available() bool { return true }
func (r *cveRecorder) Scan(_ context.Context, ref, id string) *model.ImageScan {
	r.asked = append(r.asked, ref)
	return &model.ImageScan{ImageID: id, Ref: ref, ScannedAt: time.Now(), Counts: map[string]int{}}
}

// After `docker compose pull` the tag points to an image that is not running yet.
func TestCVEScanChecksTheRunningImage(t *testing.T) {
	for _, tc := range []struct{ tagID, want string }{{"sha256:old", "nginx:1.27"}, {"sha256:new", "sha256:old"}} {
		e, st, _ := fakeDocker(t, Config{}, &fakeSource{now: time.Now().UTC()}, nil, map[string]string{
			"/info": `{}`, "/containers/json": `[{"Id":"c"}]`,
			"/containers/c/json":      `{"Id":"c","Name":"/web","Image":"sha256:old","Config":{"Image":"nginx:1.27"}}`,
			"/images/json":            `[{"Id":"sha256:old"}]`,
			"/images/nginx:1.27/json": `{"Id":"` + tc.tagID + `"}`,
		})
		r := &cveRecorder{}
		e.cve = r
		scanOK(t, e)
		st.View(func(s *store.State) {
			if fmt.Sprint(r.asked) != "["+tc.want+"]" || s.ImageScans["sha256:old"].Ref != "nginx:1.27" {
				t.Errorf("tag is %s: scanned %v, want %s, stored as %+v", tc.tagID, r.asked, tc.want, s.ImageScans)
			}
		})
	}
}

func TestNewBuildClearsAfterUpdating(t *testing.T) {
	paths := map[string]string{"/info": `{}`, "/containers/json": `[{"Id":"c"}]`,
		"/containers/c/json": `{"Id":"c","Name":"/web","Image":"i1","Config":{"Image":"nginx:1.27"}}`,
		"/images/json":       `[{"Id":"i1","RepoTags":["nginx:1.27"],"RepoDigests":["nginx@sha256:old"]}]`}
	f := &fakeSource{now: time.Now().UTC()}
	e, _, _ := fakeDocker(t, Config{CheckUpdates: true}, f, nil, paths)
	if snap := scanOK(t, e); !snap.Images[0].Update.DigestNew {
		t.Fatal("new build not reported")
	}
	paths["/containers/c/json"] = `{"Id":"c","Name":"/web","Image":"i2","Config":{"Image":"nginx:1.27"}}`
	paths["/images/json"] = `[{"Id":"i2","RepoTags":["nginx:1.27"],"RepoDigests":["nginx@sha256:new"]}]`
	if snap := scanOK(t, e); snap.Images[0].Update.DigestNew || strings.Contains(rules(snap), "digest") {
		t.Errorf("still reported after the update: %s", rules(snap))
	}
	if n := f.reg.Load(); n != 1 {
		t.Errorf("%d registry checks, want the cached one", n)
	}
}

func TestSlowDockerKeepsFindings(t *testing.T) {
	good := `{"Id":"c","Name":"/web","Image":"i","State":{"Status":"running","Running":true},"HostConfig":{"Privileged":true},"Config":{"Image":"x:1"}}`
	top := `{"Titles":["CMD"],"Processes":[["/tmp/xmrig"]]}`
	paths := map[string]string{"/info": `{}`, "/containers/json": `[{"Id":"c","State":"running"}]`, "/containers/c/json": good, "/containers/c/top": top}
	e, st, _ := fakeDocker(t, Config{}, &fakeSource{now: time.Now().UTC()}, nil, paths)
	first := scanOK(t, e)
	if !strings.Contains(rules(first), " proc-miner ") || !strings.Contains(rules(first), " privileged ") {
		t.Fatal(rules(first))
	}
	paths["/containers/c/json"], paths["/containers/c/top"] = "{broken", "{broken"
	st.Update(func(s *store.State) { s.Suppressed["x"] = "" })
	if snap := scanOK(t, e); rules(snap) != rules(first) || len(snap.Containers) != 1 || len(snap.Errors) < 2 {
		t.Errorf("after an unreadable container:%s containers %d, warnings %v", rules(snap), len(snap.Containers), snap.Errors)
	}
	delete(paths, "/containers/c/json") // 404: removed
	paths["/containers/json"] = `[]`
	if snap := scanOK(t, e); strings.Contains(rules(snap), "proc-miner") || len(snap.Containers) != 0 {
		t.Errorf("removed container still reported: %s", rules(snap))
	}
}

func TestEveryCommandIsRecorded(t *testing.T) {
	sent := make(chan bool, 50)
	hook := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { sent <- true }))
	defer hook.Close()
	n := notify.New(notify.Config{WebhookURL: hook.URL})
	e, st, _ := fakeDocker(t, Config{NotifyMinSev: model.SevMedium}, &fakeSource{now: time.Now()}, n, nil)
	add := func(id, cmd string) {
		e.AddAlert(context.Background(), model.Alert{ID: id, Container: "app", Title: "Command executed in app", Detail: cmd, Severity: model.SevMedium})
	}
	add("1", "ls")
	add("2", "cat /run/secrets/db")
	add("3", "ls") // a repeat
	count := func() (n int) { st.View(func(s *store.State) { n = len(s.Alerts) }); return }
	if count() != 2 {
		t.Errorf("%d alerts stored, want both commands once", count())
	}
	for i := range 100 {
		add(fmt.Sprint("many", i), fmt.Sprint("cmd ", i))
	}
	if count() > 20 {
		t.Errorf("a noisy source stored %d alerts and could push out older ones", count())
	}
	<-sent
	time.Sleep(200 * time.Millisecond)
	if len(sent) != 0 {
		t.Errorf("%d extra notifications", len(sent))
	}
}

func TestHealthCheckKnownBeforeTheFirstScan(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/containers/c1/json" {
			fmt.Fprint(w, `{"Id":"c1","Name":"/db","Config":{"Healthcheck":{"Test":["CMD","pg_isready","-q"]}}}`)
			return
		}
		for i, cmd := range []string{"pg_isready -q", "cat /etc/passwd"} {
			fmt.Fprintf(w, `{"Type":"container","Action":"exec_start: %s","time":1700000000,"timeNano":%d,"Actor":{"ID":"c1","Attributes":{"name":"db"}}}`+"\n", cmd, 1700000000000000001+i)
		}
		w.(http.Flusher).Flush()
		<-r.Context().Done()
	}))
	defer srv.Close()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	dc, _ := docker.New("tcp://" + strings.TrimPrefix(srv.URL, "http://"))
	st, _ := store.Open(t.TempDir())
	e := New(Config{}, dc, nil, nil, st, nil, slog.New(slog.NewTextHandler(io.Discard, nil)))
	go e.watchEvents(ctx)
	var got []string
	for end := time.Now().Add(3 * time.Second); time.Now().Before(end) && !strings.Contains(fmt.Sprint(got), "passwd"); time.Sleep(20 * time.Millisecond) {
		got = nil
		st.View(func(s *store.State) {
			for _, a := range s.Alerts {
				got = append(got, a.Detail)
			}
		})
	}
	if fmt.Sprint(got) != "[docker exec: cat /etc/passwd]" {
		t.Errorf("alerts %v, want only the command that is not the health check", got)
	}
}

func TestStateForgetsDeletedImagesAndContainers(t *testing.T) {
	now := time.Now().UTC()
	paths := map[string]string{"/info": `{}`, "/containers/json": `[{"Id":"c"}]`, "/images/json": `[{"Id":"i"}]`,
		"/containers/c/json": `{"Id":"c","Name":"/web","Image":"i","Config":{"Image":"x:1"}}`}
	e, st, _ := fakeDocker(t, Config{}, &fakeSource{now: now}, nil, paths)
	fill := func() {
		_ = st.Update(func(s *store.State) {
			for _, k := range []string{"i", "gone"} {
				s.ImageScans[k] = &model.ImageScan{ScannedAt: now}
			}
			s.Updates = map[string]*model.UpdateStatus{"x:1": {}, "y:1": {}}
			s.Baselines = map[string]*store.Baseline{"web": {}, "recent": {LastScan: now.Add(-24 * time.Hour)}, "old": {LastScan: now.Add(-60 * 24 * time.Hour)}}
		})
	}
	sizes := func() (out string) {
		st.View(func(s *store.State) { out = fmt.Sprint(len(s.ImageScans), len(s.Updates), len(s.Baselines)) })
		return
	}
	fill()
	scanOK(t, e)
	if sizes() != "1 1 2" {
		t.Errorf("images, updates, baselines left: %s, want 1 1 2", sizes())
	}
	delete(paths, "/images/json") // the list failed: nothing is known to be deleted
	fill()
	scanOK(t, e)
	if sizes() != "2 1 2" {
		t.Errorf("after a failed image list: %s, want 2 1 2", sizes())
	}
}

// Scans, events and commands in new containers all use the health-check list; run with -race.
func TestHealthCommandsDuringScans(t *testing.T) {
	js := `{"Id":"c","Name":"/web","Config":{"Healthcheck":{"Test":["CMD","true"]}}}`
	e, st, _ := fakeDocker(t, Config{}, &fakeSource{now: time.Now().UTC()}, nil, map[string]string{
		"/info": `{}`, "/containers/json": `[{"Id":"c"}]`, "/containers/c/json": js, "/containers/n/json": js})
	_ = st.Update(func(s *store.State) {
		for i := range 500 {
			s.Baselines[fmt.Sprint(i)] = &store.Baseline{LastScan: time.Now()}
		}
	})
	stop, done := make(chan bool), make(chan bool)
	go func() {
		defer close(done)
		for i := 0; ; i++ {
			select {
			case <-stop:
				return
			default:
				e.healthCmd(context.Background(), fmt.Sprint("new", i), "n")
			}
		}
	}()
	for range 20 {
		scanOK(t, e)
	}
	close(stop)
	<-done
}

// An image can be in use without being listed, e.g. after a forced removal of its tag.
func TestUnlistedImageInUseKeepsItsResult(t *testing.T) {
	f := &fakeSource{now: time.Now().UTC()}
	e, _, _ := fakeDocker(t, Config{}, f, nil, map[string]string{"/info": `{}`, "/containers/json": `[{"Id":"c"}]`, "/images/json": `[]`,
		"/containers/c/json": `{"Id":"c","Name":"/web","Image":"i","Config":{"Image":"x:1"}}`})
	for i := range 3 {
		if snap := scanOK(t, e); !strings.Contains(rules(snap), " cve-critical ") {
			t.Errorf("scan %d lost the CVE finding", i+1)
		}
	}
	if n := f.cve.Load(); n != 1 {
		t.Errorf("scanned %d times, want once", n)
	}
}

type scriptedRegistry struct{ answers []*model.UpdateStatus }

func (r *scriptedRegistry) Check(context.Context, string, []string) *model.UpdateStatus {
	a := r.answers[0]
	r.answers = r.answers[1:]
	return a
}

func TestNewBuildSurvivesRegistryTrouble(t *testing.T) {
	f := &fakeSource{now: time.Now().UTC()}
	e, _, _ := fakeDocker(t, Config{CheckUpdates: true}, f, nil, map[string]string{"/info": `{}`, "/containers/json": `[{"Id":"c"}]`,
		"/images/json":       `[{"Id":"i","RepoTags":["x:1"],"RepoDigests":["x@sha256:old"]}]`,
		"/containers/c/json": `{"Id":"c","Name":"/web","Image":"i","Config":{"Image":"x:1"}}`})
	start := f.now
	at := func(h int) time.Time { return start.Add(time.Duration(h) * time.Hour) }
	reg := &scriptedRegistry{answers: []*model.UpdateStatus{
		{Ref: "x:1", CheckedAt: at(0), RemoteDigs: "sha256:new", Error: "version list: 429", NoTags: true},
		{Ref: "x:1", CheckedAt: at(2), Error: "no network"},
		{Ref: "x:1", CheckedAt: at(4), RemoteDigs: "sha256:new", NewestTag: "1.1", Bump: "minor"},
		{Ref: "x:1", CheckedAt: at(12), RemoteDigs: "sha256:newer", Error: "version list: 429", NoTags: true},
	}}
	e.reg = reg
	for i, h := range []int{0, 2, 4, 12} {
		f.now = at(h)
		for range 2 { // the second scan must use the cached answer
			if u := scanOK(t, e).Images[0].Update; !u.DigestNew || (h >= 4) != (u.NewestTag == "1.1") || h == 12 && u.RemoteDigs != "sha256:newer" {
				t.Errorf("after %d h: %+v", h, u)
			}
		}
		if left := len(reg.answers); left != 3-i {
			t.Fatalf("after %d h: %d answers left, want %d", h, left, 3-i)
		}
	}
}
