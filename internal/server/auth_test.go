package server

import (
	"context"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"sync"
	"testing"

	"github.com/keelwatch/keelwatch/internal/store"
)

func loginServer(t *testing.T, dir string, opt Options) http.Handler {
	t.Helper()
	st, err := store.Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	opt.Password = "correct horse"
	srv, err := New(opt, nil, st, nil, slog.New(slog.NewTextHandler(io.Discard, nil)))
	if err != nil {
		t.Fatal(err)
	}
	return srv.Handler()
}

func call(h http.Handler, method, path, body, peer, forwarded string, cookies ...*http.Cookie) *http.Response {
	r := httptest.NewRequest(method, path, strings.NewReader(body))
	r.RemoteAddr = peer + ":1234"
	if forwarded != "" {
		r.Header.Set("X-Forwarded-For", forwarded)
	}
	for _, c := range cookies {
		r.AddCookie(c)
	}
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)
	return w.Result()
}

const (
	wrong = `{"password":"nope"}`
	right = `{"password":"correct horse"}`
)

// guess sends n wrong passwords at the same moment and counts the answers.
func guess(h http.Handler, n int, peer, forwarded string) map[int]int {
	var mu sync.Mutex
	var wg sync.WaitGroup
	got := map[int]int{}
	for range n {
		wg.Add(1)
		go func() {
			defer wg.Done()
			code := call(h, "POST", "/api/login", wrong, peer, forwarded).StatusCode
			mu.Lock()
			got[code]++
			mu.Unlock()
		}()
	}
	wg.Wait()
	return got
}

func TestParallelGuessesAreLimited(t *testing.T) {
	h := loginServer(t, t.TempDir(), Options{})
	if got := guess(h, 9, "192.0.2.1", ""); got[401] != 9 {
		t.Fatalf("first 9 guesses: %v", got)
	}
	if c := call(h, "POST", "/api/login", right, "192.0.2.1", "").StatusCode; c != 200 {
		t.Fatalf("right password after 9 mistakes: %d", c)
	}
	if got := guess(h, 40, "192.0.2.1", ""); got[401] != 10 || got[429] != 30 {
		t.Errorf("40 guesses at once: %v, want 10 checked and 30 refused", got)
	}
}

func TestVisitorsBehindAProxyAreCountedSeparately(t *testing.T) {
	proxies := []netip.Addr{netip.MustParseAddr("172.18.0.5"), netip.MustParseAddr("172.18.0.2")}
	a := &auth{proxies: proxies}
	for _, tc := range []struct {
		name, peer, forwarded, want string
	}{
		{"behind the proxy", "172.18.0.5", "203.0.113.9", "203.0.113.9"},
		{"through two proxies", "172.18.0.5", "203.0.113.9, 172.18.0.2", "203.0.113.9"},
		{"invented address in front", "172.18.0.5", "198.51.100.7, 203.0.113.9", "203.0.113.9"},
		{"visitor seen as the Docker gateway", "172.18.0.5", "198.51.100.7, 172.18.0.1", "172.18.0.1"},
		{"not a known proxy", "192.0.2.1", "203.0.113.9", "192.0.2.1"},
		{"IPv6 network", "172.18.0.5", "2001:db8::1", "2001:db8::/64"},
		{"no address given", "172.18.0.5", "", "172.18.0.5"},
		{"not an address", "172.18.0.5", "203.0.113.9, unknown", "172.18.0.5"},
		{"IPv4 written as IPv6", "[::ffff:172.18.0.5]", "::ffff:203.0.113.9", "203.0.113.9"},
	} {
		r := httptest.NewRequest("POST", "/api/login", nil)
		r.RemoteAddr = tc.peer + ":1234"
		r.Header.Set("X-Forwarded-For", tc.forwarded)
		if got := a.clientIP(r); got != tc.want {
			t.Errorf("%s: counted as %s, want %s", tc.name, got, tc.want)
		}
	}
	h := loginServer(t, t.TempDir(), Options{Proxies: proxies})
	guess(h, 10, "172.18.0.5", "203.0.113.9")
	if c := call(h, "POST", "/api/login", right, "172.18.0.5", "198.51.100.7").StatusCode; c != 200 {
		t.Errorf("admin locked out by a stranger's guesses: %d", c)
	}
}

func TestSessionCookie(t *testing.T) {
	dir := t.TempDir()
	h := loginServer(t, dir, Options{BasePath: "/keelwatch"})
	login := func() *http.Cookie {
		t.Helper()
		var session *http.Cookie
		oldGone := false
		for _, c := range call(h, "POST", "/keelwatch/api/login", right, "192.0.2.1", "").Cookies() {
			switch {
			case c.MaxAge > 0:
				session = c
			case c.Name == "kw_session" && c.Path == "/": // left by versions up to 0.1.10
				oldGone = true
			}
		}
		if session == nil || session.Name == "kw_session" || session.Path != "/keelwatch" || !oldGone {
			t.Fatalf("session cookie %v, old cookie removed: %v", session, oldGone)
		}
		return session
	}
	in := func(h http.Handler, c *http.Cookie) bool {
		return call(h, "GET", "/keelwatch/api/hosts", "", "192.0.2.1", "", c).StatusCode == 200
	}
	laptop, phone := login(), login()
	if !in(h, laptop) || !in(h, phone) {
		t.Fatal("not signed in")
	}
	call(h, "POST", "/keelwatch/api/logout", "", "192.0.2.1", "", laptop)
	if in(h, laptop) {
		t.Error("a copied cookie still works after signing out")
	}
	if !in(h, phone) {
		t.Error("signing out on one device signed out the other")
	}
	if h = loginServer(t, dir, Options{BasePath: "/keelwatch"}); in(h, laptop) || !in(h, phone) {
		t.Error("sign-out was forgotten after a restart")
	}
	phone.Value = strings.Replace(phone.Value, ".", ".x", 1)
	if in(h, phone) {
		t.Error("changed cookie accepted")
	}
	if c := loginServer(t, t.TempDir(), Options{}); call(c, "POST", "/api/login", right, "192.0.2.1", "").Cookies()[0].Path != "/" {
		t.Error("without a base path the cookie must cover the whole site")
	}
}

// A guess whose sender has gone must not keep the admin waiting.
func TestAbandonedGuessIsNotHashed(t *testing.T) {
	a := &auth{hashing: make(chan struct{}, 1)}
	a.hashing <- struct{}{} // busy
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if a.check(ctx, "x") {
		t.Error("accepted")
	}
}
