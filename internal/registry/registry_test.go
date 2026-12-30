package registry

import "testing"

func TestParseRef(t *testing.T) {
	cases := map[string]Ref{
		"nginx":                           {Registry: "registry-1.docker.io", Repo: "library/nginx", Tag: "latest"},
		"nginx:1.25-alpine":               {Registry: "registry-1.docker.io", Repo: "library/nginx", Tag: "1.25-alpine"},
		"louislam/uptime-kuma:1":          {Registry: "registry-1.docker.io", Repo: "louislam/uptime-kuma", Tag: "1"},
		"ghcr.io/home/app:v2.0.1":         {Registry: "ghcr.io", Repo: "home/app", Tag: "v2.0.1"},
		"localhost:5000/me/app":           {Registry: "localhost:5000", Repo: "me/app", Tag: "latest"},
		"lscr.io/linuxserver/x@sha256:ab": {Registry: "lscr.io", Repo: "linuxserver/x", Digest: "sha256:ab"},
	}
	for in, want := range cases {
		if got := ParseRef(in); got != want {
			t.Errorf("%s: got %+v want %+v", in, got, want)
		}
	}
}

func TestNewestTag(t *testing.T) {
	tags := []string{"1.24.0", "1.25.3", "1.25.4", "1.26.0", "2.0.0-rc1", "1.25.5-alpine", "latest", "1.25", "20240101"}
	cur, _ := parseVersion("1.25.3")
	if best, bump := newestTag(cur, tags); best != "1.26.0" || bump != "minor" {
		t.Errorf("got %s %s", best, bump)
	}
	cur, _ = parseVersion("1.25-alpine")
	if best, _ := newestTag(cur, []string{"1.26-alpine", "1.27", "2.0-alpine"}); best != "2.0-alpine" {
		t.Errorf("suffix match failed: %s", best)
	}
	cur, _ = parseVersion("1.26.0")
	if best, _ := newestTag(cur, tags); best != "" {
		t.Errorf("should be newest already, got %s", best)
	}
	if _, ok := parseVersion("latest"); ok {
		t.Error("latest is not a version")
	}
}

// The patch for the version line in use must not be hidden by a newer minor or major version.
func TestSameLineUpdate(t *testing.T) {
	for _, c := range []struct {
		cur                          string
		tags                         []string
		newest, bump, line, lineBump string
	}{
		{"1.4.1", []string{"1.4.1", "1.4.9", "1.5.0", "2.0.0"}, "2.0.0", "major", "1.4.9", "patch"},
		{"1.4.1", []string{"1.5.2", "2.0.0"}, "2.0.0", "major", "1.5.2", "minor"},
		{"16.2", []string{"16.6", "17.0"}, "17.0", "major", "16.6", "minor"},
		{"1.4.1", []string{"1.4.9"}, "1.4.9", "patch", "", ""},
		{"1.4.1", []string{"2.0.0"}, "2.0.0", "major", "", ""},
	} {
		cur, _ := parseVersion(c.cur)
		newest, bump := newestTag(cur, c.tags)
		line, lineBump := sameLineTag(cur, c.tags)
		if line == newest {
			line, lineBump = "", ""
		}
		if newest != c.newest || bump != c.bump || line != c.line || lineBump != c.lineBump {
			t.Errorf("%s of %v: newest %s (%s), same line %s (%s)", c.cur, c.tags, newest, bump, line, lineBump)
		}
	}
}
