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
	"github.com/keelwatch/keelwatch/internal/notify"
	"github.com/keelwatch/keelwatch/internal/store"
)

// fakeDocker answers the API paths given; every other path is a 404.
func fakeDocker(t *testing.T, cfg Config, f *fakeSource, n *notify.Notifier, paths map[string]string) (*Engine, *store.Store, *httptest.Server) {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, ok := paths[r.URL.Path]
		if !ok {
			http.NotFound(w, r)
			return
		}
		fmt.Fprint(w, body)
	}))
	t.Cleanup(srv.Close)
	dc, err := docker.New("tcp://" + strings.TrimPrefix(srv.URL, "http://"))
	if err != nil {
		t.Fatal(err)
	}
	st, err := store.Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	e := New(cfg, dc, fakeRegistry{f}, f, st, n, slog.New(slog.NewTextHandler(io.Discard, nil)))
	e.now = func() time.Time { return f.now }
	return e, st, srv
}

// A container using another one's network (typical for a VPN) is reachable through that one's ports.
func TestSharedNetwork(t *testing.T) {
	e, _, _ := fakeDocker(t, Config{}, &fakeSource{now: time.Now().UTC()}, nil, map[string]string{
		"/info":            `{"Name":"pi"}`,
		"/containers/json": `[{"Id":"v1"},{"Id":"t1"}]`,
		"/containers/v1/json": `{"Id":"v1","Name":"/vpn","HostConfig":{"NetworkMode":"media_default"},
			"NetworkSettings":{"Networks":{"media_default":{}},"Ports":{"8080/tcp":[{"HostIp":"0.0.0.0","HostPort":"32768"}]}}}`,
		"/containers/t1/json": `{"Id":"t1","Name":"/torrent","HostConfig":{"NetworkMode":"container:v1"},"NetworkSettings":{"Networks":{}}}`,
	})
	snap, err := e.ScanOnce(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range snap.Containers {
		if fmt.Sprintf("%v %v %s", c.Ports, c.Networks, c.NetworkMode) != "[0.0.0.0:32768→8080/tcp] [media_default] media_default" || (c.Name == "torrent") != (c.NetworkOf == "vpn") {
			t.Errorf("%s: ports %v, networks %v, mode %s, shares %q", c.Name, c.Ports, c.Networks, c.NetworkMode, c.NetworkOf)
		}
	}
	var exposed []string
	for _, f := range snap.Findings {
		if f.Rule == "exposed-port" {
			exposed = append(exposed, f.Target)
		}
	}
	if fmt.Sprint(exposed) != "[vpn]" {
		t.Errorf("exposed-port findings for %v, want only the container that publishes it", exposed)
	}
}
