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
	"github.com/keelwatch/keelwatch/internal/store"
)

// After a lost connection the watcher asks Docker for what it missed, without repeating what it saw.
func TestEventsAfterReconnect(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	event := func(name string, nano int64) string {
		return fmt.Sprintf(`{"Type":"container","Action":"exec_start: sh","time":1700000000,"timeNano":%d,"Actor":{"Attributes":{"name":%q}}}`+"\n", nano, name)
	}
	since := make(chan string, 8)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/events" {
			http.NotFound(w, r)
			return
		}
		q := r.URL.Query().Get("since")
		since <- q
		switch q {
		case "": // first connection: one event, then the stream breaks
			fmt.Fprint(w, event("before", 1700000000000000005))
		default:
			fmt.Fprint(w, event("before", 1700000000000000005), event("missed", 1700000000000000009))
			w.(http.Flusher).Flush()
			<-r.Context().Done()
		}
	}))
	defer srv.Close()
	defer cancel() // before Close, which waits for the open stream
	dc, _ := docker.New("tcp://" + strings.TrimPrefix(srv.URL, "http://"))
	st, _ := store.Open(t.TempDir())
	e := New(Config{}, dc, nil, nil, st, nil, slog.New(slog.NewTextHandler(io.Discard, nil)))
	go e.watchEvents(ctx)
	<-since
	if q := <-since; q != "1700000000.000000005" {
		t.Errorf("reconnected with since=%q", q)
	}
	var names []string
	for deadline := time.Now().Add(5 * time.Second); time.Now().Before(deadline) && len(names) < 2; time.Sleep(20 * time.Millisecond) {
		names = nil
		st.View(func(s *store.State) {
			for _, a := range s.Alerts {
				names = append(names, a.Container)
			}
		})
	}
	if fmt.Sprint(names) != "[before missed]" {
		t.Errorf("alerts for %v, want each event once", names)
	}
}
