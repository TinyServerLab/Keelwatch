package store

import (
	"fmt"
	"testing"
	"time"

	"github.com/keelwatch/keelwatch/internal/model"
)

// A noisy container must not push out an open critical alert.
func TestTooManyAlertsDropTheLeastImportant(t *testing.T) {
	s, err := Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	_ = s.Update(func(st *State) {
		st.Alerts = append(st.Alerts, model.Alert{ID: "critical", Severity: model.SevCritical, Time: now}, model.Alert{ID: "done", Severity: model.SevCritical, Acked: true, Time: now})
		for i := range maxAlerts + 5 {
			st.Alerts = append(st.Alerts, model.Alert{ID: fmt.Sprint(i), Severity: model.SevMedium, Time: now.Add(time.Duration(i+1) * time.Second)})
		}
	})
	s.View(func(st *State) {
		if len(st.Alerts) != maxAlerts || st.Alerts[0].ID != "critical" || st.Alerts[maxAlerts-1].ID != "6" {
			t.Errorf("%d alerts, from %s to %s, want 1000 from critical to 6", len(st.Alerts), st.Alerts[0].ID, st.Alerts[len(st.Alerts)-1].ID)
		}
	})
}
