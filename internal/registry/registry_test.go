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

// Numbers inside the suffix (base image, build counter) change between releases.
func TestNewestTagWithNumberedSuffix(t *testing.T) {
	for _, c := range []struct {
		cur  string
		tags []string
		want string
	}{
		{"16.4-alpine3.20", []string{"16.4-alpine3.21", "16.6-alpine3.21"}, "16.6-alpine3.21"},
		{"4.0.1-ls45", []string{"4.0.9-ls9", "4.0.9-ls60", "4.0.9-ls58"}, "4.0.9-ls60"},
		{"4.0.1.2940-ls45", []string{"4.0.9.3100-ls60"}, "4.0.9.3100-ls60"},
		{"6.4-php8.2", []string{"6.6-php8.1", "6.6-php8.2", "6.6-php8.3"}, "6.6-php8.2"}, // same variant wins
		{"16.4-alpine3.20", []string{"16.6-alpine3.19"}, ""},                             // never an older base
		{"10.1.5-jdk17", []string{"10.1.8-jdk17", "10.1.9-jdk21"}, "10.1.8-jdk17"},
		{"1.25-arm32v7", []string{"1.27-arm64v8"}, ""},          // another CPU type
		{"4.0.1-ls386", []string{"4.0.9-ls390"}, "4.0.9-ls390"}, // a build number, not a CPU
		{"16.4-alpine3.20", []string{"16.6-bookworm", "16.6"}, ""},
		{"16.4-alpine3.20", []string{"16.4-alpine3.21"}, ""}, // same version: not an update
	} {
		cur, _ := parseVersion(c.cur)
		if got, _ := newestTag(cur, c.tags); got != c.want {
			t.Errorf("%s of %v: got %q, want %q", c.cur, c.tags, got, c.want)
		}
	}
}
