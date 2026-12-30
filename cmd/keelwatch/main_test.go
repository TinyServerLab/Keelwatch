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

func TestParseProxies(t *testing.T) {
	got, err := parseProxies(" 172.18.0.5, ::ffff:10.0.0.2 ,::1,")
	if err != nil || len(got) != 3 || got[1].String() != "10.0.0.2" || got[2].String() != "::1" {
		t.Errorf("%v %v", got, err)
	}
	for _, v := range []string{"shared-web", "172.18.0.0/16"} { // in a network, visitors could pose as proxies
		if _, err := parseProxies(v); err == nil {
			t.Errorf("%s was accepted", v)
		}
	}
}

func TestFailOnTypoIsAnError(t *testing.T) {
	if code := cliScan([]string{"--fail-on", "crit"}); code != 2 {
		t.Errorf("exit %d for an unknown severity, want 2", code)
	}
}
