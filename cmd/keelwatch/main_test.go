package main

import (
	"testing"

	"github.com/keelwatch/keelwatch/internal/model"
)

// A check that did not happen must not look like a pass.
func TestExitCode(t *testing.T) {
	high := []model.Finding{{Severity: model.SevHigh}}
	accepted := []model.Finding{{Severity: model.SevCritical, Suppressed: true}}
	failed := []string{"CVE scan failed for app:1: no network"}
	for _, c := range []struct {
		name     string
		findings []model.Finding
		errors   []string
		failOn   string
		want     int
	}{
		{"report only", high, failed, "", 0},
		{"clean", high, nil, "critical", 0},
		{"found", high, nil, "high", 3},
		{"suppressed", accepted, nil, "critical", 0},
		{"incomplete", high, failed, "critical", 4},
		{"found and incomplete", high, failed, "high", 3},
	} {
		if got := exitCode(&model.Snapshot{Findings: c.findings, Errors: c.errors}, c.failOn); got != c.want {
			t.Errorf("%s: exit code %d, want %d", c.name, got, c.want)
		}
	}
}
