package notify

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
)

func TestOverrideFallsBackToEnv(t *testing.T) {
	var envHits, uiHits atomic.Int32
	envSrv := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { envHits.Add(1) }))
	defer envSrv.Close()
	uiSrv := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { uiHits.Add(1) }))
	defer uiSrv.Close()

	n := New(Config{NtfyURL: envSrv.URL, TelegramChat: "123"})
	if got := n.Sources(); got["ntfyURL"] != "env" || got["discordWebhook"] != "" {
		t.Fatalf("sources: %v", got)
	}
	n.SetOverride(Config{NtfyURL: uiSrv.URL, WebhookURL: uiSrv.URL})
	if got := n.Sources(); got["ntfyURL"] != "ui" || got["telegramChat"] != "env" {
		t.Fatalf("sources after override: %v", got)
	}
	if err := n.Send(context.Background(), Message{Title: "t"}); err != nil {
		t.Fatal(err)
	}
	if envHits.Load() != 0 || uiHits.Load() != 2 {
		t.Fatalf("override not used: env=%d ui=%d", envHits.Load(), uiHits.Load())
	}
	n.SetOverride(Config{}) // cleared in Settings -> env again
	if err := n.Send(context.Background(), Message{Title: "t"}); err != nil || envHits.Load() != 1 {
		t.Fatalf("env fallback: err=%v env=%d", err, envHits.Load())
	}
}

func TestFieldCheck(t *testing.T) {
	get := func(k string) Field {
		for _, f := range Fields {
			if f.Key == k {
				return f
			}
		}
		t.Fatal("no field " + k)
		return Field{}
	}
	ok := map[string]string{"ntfyURL": "https://ntfy.sh/x", "telegramChat": "-100123", "telegramToken": "1:abc", "webhookURL": ""}
	for k, v := range ok {
		if err := get(k).Check(v); err != nil {
			t.Errorf("%s=%q: %v", k, v, err)
		}
	}
	bad := map[string]string{"ntfyURL": "ftp://x", "discordWebhook": "https://", "telegramChat": "chat", "telegramToken": "a\nb"}
	for k, v := range bad {
		if get(k).Check(v) == nil {
			t.Errorf("%s=%q accepted", k, v)
		}
	}
}

func TestErrorsNeverContainTheWebhookSecret(t *testing.T) {
	refuse := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusForbidden) }))
	defer refuse.Close()
	down := httptest.NewServer(http.NotFoundHandler())
	down.Close()
	host := strings.TrimPrefix(down.URL, "http://")
	for _, u := range []string{
		down.URL + "/hooks/s3cr3t",
		"http://me:s3cr3t@" + host + "/x",
		down.URL + "?token=s3cr3t",
		"http://me:s3cr3t@" + strings.TrimPrefix(refuse.URL, "http://"),
		"http://example.com:s3cr3t/x", // not a valid URL
		"http://example.com/s3cr3t\x7f",
	} {
		err := New(Config{WebhookURL: u}).Send(context.Background(), Message{Title: "t"})
		if err == nil {
			t.Fatalf("%q: no error", u)
		}
		if strings.Contains(err.Error(), "s3cr3t") {
			t.Errorf("secret in error: %v", err)
		}
	}
	err := New(Config{WebhookURL: down.URL + "/x"}).Send(context.Background(), Message{})
	if !strings.Contains(err.Error(), host) || !strings.Contains(err.Error(), "refused") {
		t.Errorf("error should still name the host and the cause: %v", err)
	}
}
