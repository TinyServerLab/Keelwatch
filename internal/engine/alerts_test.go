package engine

import (
	"context"
	"strings"
	"testing"
	"time"

	"github.com/keelwatch/keelwatch/internal/model"
	"github.com/keelwatch/keelwatch/internal/store"
)

// Alerts count until someone acknowledges them, however old, one finding per kind and container.
func TestAlertsCountUntilAcknowledged(t *testing.T) {
	now := time.Now().UTC()
	e, st, _ := fakeDocker(t, Config{}, &fakeSource{now: now}, nil, map[string]string{"/info": `{"Name":"pi"}`, "/containers/json": `[]`})
	alert := func(id, title string, sev model.Severity, age time.Duration) model.Alert {
		return model.Alert{ID: id, Title: title, Severity: sev, Container: "web", Source: "falco", Time: now.Add(-age)}
	}
	_ = st.Update(func(s *store.State) {
		s.Alerts = []model.Alert{
			alert("new", "shell", model.SevMedium, time.Hour),
			alert("old", "shell", model.SevHigh, 72*time.Hour),
			alert("low", "notice", model.SevLow, 48*time.Hour),
			alert("info", "fyi", model.SevInfo, time.Hour),
		}
	})
	found := func() map[string]model.Finding {
		t.Helper()
		snap, err := e.ScanOnce(context.Background())
		if err != nil {
			t.Fatal(err)
		}
		out := map[string]model.Finding{}
		for _, f := range snap.Findings {
			if f.Rule == "runtime-alert" {
				out[f.ID] = f
			}
		}
		return out
	}
	fs := found()
	shell := fs[model.MakeID("alert", "old", "")]
	if len(fs) != 2 || shell.Severity != model.SevHigh || !strings.Contains(shell.Detail, "2 times") {
		t.Errorf("want one finding for both shells and one for the notice: %+v", fs)
	}
	_ = st.Update(func(s *store.State) {
		for i := range s.Alerts {
			s.Alerts[i].Acked = true
		}
	})
	if fs := found(); len(fs) != 0 {
		t.Errorf("acknowledged alerts still count: %+v", fs)
	}
}
