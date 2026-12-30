package server

import (
	"context"
	"crypto/hmac"
	"crypto/pbkdf2"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/hex"
	"io"
	"maps"
	"net/http"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/keelwatch/keelwatch/internal/store"
)

const (
	cookieName = "kw_sid"
	oldCookie  = "kw_session" // up to 0.1.10, always for the whole host name
	sessionTTL = 7 * 24 * time.Hour
	pbkdfIter  = 210_000
)

type auth struct {
	disabled bool
	secret   []byte
	hash     []byte
	salt     []byte
	st       *store.Store
	path     string // cookie path
	proxies  []netip.Addr
	hashing  chan struct{}
	mu       sync.Mutex
	tries    map[string][]time.Time
}

func randHex(n int) string {
	b := make([]byte, n)
	_, _ = rand.Read(b)
	return hex.EncodeToString(b)
}

func randPassword() string {
	const alpha = "abcdefghjkmnpqrstuvwxyzABCDEFGHJKLMNPQRSTUVWXYZ23456789"
	b := make([]byte, 20)
	_, _ = rand.Read(b)
	for i := range b {
		b[i] = alpha[int(b[i])%len(alpha)]
	}
	return string(b)
}

func derive(pw string, salt []byte) []byte {
	k, _ := pbkdf2.Key(sha256.New, pw, salt, pbkdfIter, 32)
	return k
}

// initAuth loads or creates credentials. It returns a freshly generated
// password (to be logged once) when none was configured.
func initAuth(st *store.Store, envPassword string, disabled bool) (*auth, string, error) {
	a := &auth{disabled: disabled, st: st, path: "/", hashing: make(chan struct{}, 2), tries: map[string][]time.Time{}}
	generated := ""
	err := st.Update(func(s *store.State) {
		if s.AuthSecret == "" {
			s.AuthSecret = randHex(32)
		}
		switch {
		case envPassword != "":
			salt, _ := hex.DecodeString(s.PassSalt)
			if s.PassHash == "" || hex.EncodeToString(derive(envPassword, salt)) != s.PassHash {
				s.PassSalt = randHex(16)
				salt, _ = hex.DecodeString(s.PassSalt)
				s.PassHash = hex.EncodeToString(derive(envPassword, salt))
				s.AuthSecret = randHex(32) // password changed: invalidate sessions
			}
		case s.PassHash == "" && !disabled:
			generated = randPassword()
			s.PassSalt = randHex(16)
			salt, _ := hex.DecodeString(s.PassSalt)
			s.PassHash = hex.EncodeToString(derive(generated, salt))
		}
		a.secret, _ = hex.DecodeString(s.AuthSecret)
		a.hash, _ = hex.DecodeString(s.PassHash)
		a.salt, _ = hex.DecodeString(s.PassSalt)
	})
	return a, generated, err
}

func (a *auth) sign(payload string) string {
	m := hmac.New(sha256.New, a.secret)
	_, _ = io.WriteString(m, payload)
	return base64.RawURLEncoding.EncodeToString(m.Sum(nil))
}

// setCookie stores the session under the base path, so that other apps on the
// same host name do not receive it. An empty value removes it.
func (a *auth) setCookie(w http.ResponseWriter, r *http.Request, value string, maxAge int) {
	c := http.Cookie{Name: cookieName, Value: value, Path: a.path, MaxAge: maxAge,
		HttpOnly: true, SameSite: http.SameSiteStrictMode, Secure: isHTTPS(r)}
	http.SetCookie(w, &c)
	c.Name, c.Path, c.Value, c.MaxAge = oldCookie, "/", "", -1
	http.SetCookie(w, &c)
}

// issue starts a session. The cookie is "expiry.id.signature".
func (a *auth) issue(w http.ResponseWriter, r *http.Request) {
	v := strconv.FormatInt(time.Now().Add(sessionTTL).Unix(), 10) + "." + randHex(16)
	a.setCookie(w, r, v+"."+a.sign(v), int(sessionTTL.Seconds()))
}

// session returns the ID and expiry of the request's session.
func (a *auth) session(r *http.Request) (id string, exp int64, ok bool) {
	c, err := r.Cookie(cookieName)
	if err != nil {
		return "", 0, false
	}
	p := strings.Split(c.Value, ".")
	if len(p) != 3 || !hmac.Equal([]byte(p[2]), []byte(a.sign(p[0]+"."+p[1]))) {
		return "", 0, false
	}
	exp, err = strconv.ParseInt(p[0], 10, 64)
	if err != nil || time.Now().Unix() > exp {
		return "", 0, false
	}
	a.st.View(func(s *store.State) { _, ok = s.SignedOut[p[1]] })
	return p[1], exp, !ok
}

func (a *auth) valid(r *http.Request) bool {
	if a.disabled {
		return true
	}
	_, _, ok := a.session(r)
	return ok
}

// revoke ends the request's session, also for anyone holding a copy of its cookie.
func (a *auth) revoke(r *http.Request) error {
	id, exp, ok := a.session(r)
	if !ok {
		return nil
	}
	return a.st.Update(func(s *store.State) {
		if s.SignedOut == nil {
			s.SignedOut = map[string]int64{}
		}
		maps.DeleteFunc(s.SignedOut, func(_ string, exp int64) bool { return time.Now().Unix() > exp })
		s.SignedOut[id] = exp
	})
}

// check hashes at most two passwords at a time, to leave the CPU usable.
func (a *auth) check(ctx context.Context, pw string) bool {
	select {
	case a.hashing <- struct{}{}:
	case <-ctx.Done(): // the sender has gone
		return false
	}
	defer func() { <-a.hashing }()
	return subtle.ConstantTimeCompare(derive(pw, a.salt), a.hash) == 1
}

// attempt counts a login try before the password is checked, so that parallel
// guesses cannot slip past the limit: 10 tries per address per 15 minutes.
func (a *auth) attempt(ip string) bool {
	a.mu.Lock()
	defer a.mu.Unlock()
	cut := time.Now().Add(-15 * time.Minute)
	for k, ts := range a.tries {
		if ts = slices.DeleteFunc(ts, cut.After); len(ts) == 0 {
			delete(a.tries, k)
		} else {
			a.tries[k] = ts
		}
	}
	if len(a.tries[ip]) >= 10 {
		return false
	}
	a.tries[ip] = append(a.tries[ip], time.Now())
	return true
}

func (a *auth) succeeded(ip string) {
	a.mu.Lock()
	defer a.mu.Unlock()
	delete(a.tries, ip)
}

// clientIP returns the address whose login tries are counted together.
// X-Forwarded-For is read from the right, and only as far as known proxies
// wrote it: anything further left can be made up by the visitor.
func (a *auth) clientIP(r *http.Request) string {
	peer, err := netip.ParseAddrPort(r.RemoteAddr)
	if err != nil {
		return r.RemoteAddr
	}
	ip := peer.Addr().Unmap()
	hops := strings.Split(strings.Join(r.Header.Values("X-Forwarded-For"), ","), ",")
	for i := len(hops) - 1; i >= 0 && a.isProxy(ip); i-- {
		next, err := netip.ParseAddr(strings.TrimSpace(hops[i]))
		if err != nil {
			break
		}
		ip = next.Unmap().WithZone("")
	}
	if ip.Is6() { // one visitor usually has a whole /64
		p, _ := ip.Prefix(64)
		return p.String()
	}
	return ip.String()
}

func (a *auth) isProxy(ip netip.Addr) bool {
	return slices.Contains(a.proxies, ip)
}

func isHTTPS(r *http.Request) bool {
	return r.TLS != nil || strings.EqualFold(r.Header.Get("X-Forwarded-Proto"), "https")
}
