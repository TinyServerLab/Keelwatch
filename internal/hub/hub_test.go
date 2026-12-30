package hub

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/keelwatch/keelwatch/internal/model"
	"github.com/keelwatch/keelwatch/internal/store"
)

func TestParseAgents(t *testing.T) {
	tok, tok2 := strings.Repeat("a", 24), strings.Repeat("b", 24)
	got, err := ParseAgents("pi-b=" + tok + ",\n# comment\n vps.1 = " + tok2 + "\n")
	if err != nil || got["pi-b"] != tok || got["vps.1"] != tok2 || len(got) != 2 {
		t.Fatalf("got %v %v", got, err)
	}
	for _, bad := range []string{"../etc=" + tok, "a/b=" + tok, "pi=short", "pi", "pi=" + tok + ",pi=" + tok2, "a=" + tok + ",b=" + tok, ".hidden=" + tok} {
		if _, err := ParseAgents(bad); err == nil {
			t.Errorf("accepted %q", bad)
		}
	}
	if m, err := ParseAgents(""); err != nil || len(m) != 0 {
		t.Errorf("empty: %v %v", m, err)
	}
}

// An alert acked on the hub survives the next report and is acked on the agent.
func TestAckSync(t *testing.T) {
	alert := model.Alert{ID: "a1", Severity: model.SevHigh, Title: "exec"}
	snap := func() *model.Snapshot {
		return &model.Snapshot{ScannedAt: time.Now(), Findings: []model.Finding{
			{ID: model.MakeID("alert", "a1", ""), Rule: "runtime-alert", Severity: model.SevHigh, FirstSeen: time.Now()},
		}}
	}
	hubSt := &store.State{Suppressed: map[string]string{}}
	agentSt := &store.State{Suppressed: map[string]string{"x": "agent note"}, Alerts: []model.Alert{alert}, Snapshot: snap()}

	r := Receive(hubSt, Report{Snapshot: snap(), Alerts: []model.Alert{alert}, Suppressed: agentSt.Suppressed}, time.Now())
	if hubSt.Suppressed["x"] != "agent note" || len(r.Acked) != 0 {
		t.Fatalf("first report should seed suppressions: %+v %+v", hubSt.Suppressed, r)
	}
	hubSt.Alerts[0].Acked = true // admin acks on the hub
	r = Receive(hubSt, Report{Snapshot: snap(), Alerts: []model.Alert{alert}}, time.Now())
	if len(r.Acked) != 1 || len(hubSt.Snapshot.Findings) != 0 {
		t.Fatalf("ack lost or alert finding kept: %+v findings=%d", r, len(hubSt.Snapshot.Findings))
	}
	Apply(agentSt, r)
	if !agentSt.Alerts[0].Acked || len(agentSt.Snapshot.Findings) != 0 || agentSt.Suppressed["x"] != "agent note" {
		t.Fatalf("agent did not apply reply: %+v", agentSt)
	}
}

// The dashboard encodes the stored snapshot after the store lock is released, so Rescore must not edit it.
func TestRescoreLeavesOldSnapshotAlone(t *testing.T) {
	st := &store.State{Suppressed: map[string]string{}, Snapshot: &model.Snapshot{
		ScannedAt:  time.Now(),
		Containers: []model.ContainerView{{ID: "a"}, {ID: "b"}},
		Findings: []model.Finding{
			{ID: "1", Severity: model.SevCritical, Category: model.CatConfig, TargetType: model.TargetContainer, TargetID: "b", FirstSeen: time.Now()},
		},
	}}
	Rescore(st)
	old := st.Snapshot
	before, _ := json.Marshal(old)
	st.Suppressed["1"] = "ok"
	Rescore(st)
	if after, _ := json.Marshal(old); string(after) != string(before) {
		t.Errorf("snapshot changed under its readers:\n%s\n%s", before, after)
	}
	if st.Snapshot.Score != 100 {
		t.Errorf("suppression not applied: score %d", st.Snapshot.Score)
	}
}

// The hub must be able to clear every open alert of an agent, however many there are.
func TestManyAlertsCanBeCleared(t *testing.T) {
	hubSt := &store.State{Suppressed: map[string]string{}}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var rep Report
		_ = json.NewDecoder(r.Body).Decode(&rep)
		_ = json.NewEncoder(w).Encode(Receive(hubSt, rep, time.Now()))
	}))
	defer srv.Close()
	agent, err := store.Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	_ = agent.Update(func(s *store.State) {
		s.Alerts = []model.Alert{{ID: "miner", Title: "miner", Severity: model.SevCritical, Time: now.Add(-90 * 24 * time.Hour)}}
		for i := range 400 {
			s.Alerts = append(s.Alerts, model.Alert{ID: fmt.Sprint(i), Title: "shell", Severity: model.SevHigh, Time: now.Add(time.Duration(i) * time.Second)})
		}
		s.Snapshot = &model.Snapshot{ScannedAt: now}
		Rescore(s)
	})
	c := &Client{URL: srv.URL}
	push := func() {
		t.Helper()
		if err := c.Push(context.Background(), agent); err != nil {
			t.Fatal(err)
		}
	}
	push()
	if n := len(hubSt.Snapshot.Findings); n != 2 {
		t.Fatalf("%d alert findings on the hub, want 2", n)
	}
	for i := range hubSt.Alerts { // Acknowledge all
		hubSt.Alerts[i].Acked = true
	}
	Rescore(hubSt)
	push()
	agent.View(func(s *store.State) {
		if len(hubSt.Snapshot.Findings) != 0 || len(s.Snapshot.Findings) != 0 || hubSt.Snapshot.Score != 100 {
			t.Errorf("left after acknowledging all: %d on the hub, %d on the agent, score %d", len(hubSt.Snapshot.Findings), len(s.Snapshot.Findings), hubSt.Snapshot.Score)
		}
	})
}
