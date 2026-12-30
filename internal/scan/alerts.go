package scan

import (
	"fmt"
	"time"

	"github.com/keelwatch/keelwatch/internal/model"
)

// AlertFindings turns unacknowledged runtime alerts into findings that count
// until someone acknowledges them. Repeats of one alert share a finding. It is
// named after the newest, so accepting it does not hide what happens next, and
// dated from the oldest, so its age keeps counting.
func AlertFindings(alerts []model.Alert, snap *model.Snapshot) []model.Finding {
	type group struct {
		last  model.Alert
		first time.Time
		sev   model.Severity
		n     int
	}
	groups := map[string]*group{}
	var order []*group
	for _, a := range alerts {
		if a.Acked || a.Severity.Rank() == 0 {
			continue
		}
		key := a.Container + "|" + a.Title
		g := groups[key]
		if g == nil {
			g = &group{last: a, first: a.Time, sev: a.Severity}
			groups[key] = g
			order = append(order, g)
		}
		g.n++
		if a.Time.Before(g.first) {
			g.first = a.Time
		}
		if a.Time.After(g.last.Time) {
			g.last = a
		}
		if a.Severity.Rank() > g.sev.Rank() {
			g.sev = a.Severity
		}
	}
	ids := map[string]string{}
	for _, c := range snap.Containers {
		ids[c.Name] = c.ID
	}
	host := snap.Host.Name
	if host == "" {
		host = "docker"
	}
	var out []model.Finding
	for _, g := range order {
		a, times := g.last, ""
		if g.n > 1 {
			times = fmt.Sprintf("%d times, latest ", g.n)
		}
		tt, target, id := model.TargetContainer, a.Container, ids[a.Container]
		if id == "" {
			tt = model.TargetHost
			if target == "" {
				target = "host:" + host
			}
		}
		out = append(out, model.Finding{
			ID: model.MakeID("alert", a.ID, ""), Rule: "runtime-alert", Category: model.CatRuntime, Severity: g.sev,
			Title: "Unreviewed alert: " + a.Title, Detail: a.Detail + " (" + a.Source + ", " + times + a.Time.Format(time.RFC3339) + ")",
			Remediation: "Review it on the Runtime page and acknowledge it once explained.",
			TargetType:  tt, Target: target, TargetID: id, FirstSeen: g.first, LastSeen: snap.ScannedAt,
		})
	}
	return out
}
