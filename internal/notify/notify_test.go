package notify

import (
	"context"
	"net/http"
	"net/http/httptest"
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
