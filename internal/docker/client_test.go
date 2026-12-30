package docker

import (
	"encoding/json"
	"fmt"
	"testing"
)

func TestPublishedPorts(t *testing.T) {
	for _, c := range []struct{ name, json, want string }{
		{"fixed", `{"HostConfig":{"PortBindings":{"80/tcp":[{"HostIp":"","HostPort":"8080"}]}},"NetworkSettings":{"Ports":{"80/tcp":[{"HostIp":"0.0.0.0","HostPort":"8080"},{"HostIp":"::","HostPort":"8080"}]}}}`,
			"[{80/tcp 0.0.0.0 8080 false}]"},
		{"docker run -P", `{"HostConfig":{"PortBindings":{}},"NetworkSettings":{"Ports":{"80/tcp":[{"HostIp":"0.0.0.0","HostPort":"32768"},{"HostIp":"::","HostPort":"32768"}],"443/tcp":null}}}`,
			"[{80/tcp 0.0.0.0 32768 true}]"},
		{"random host port", `{"HostConfig":{"PortBindings":{"80/tcp":[{"HostIp":"127.0.0.1","HostPort":""}]}},"NetworkSettings":{"Ports":{"80/tcp":[{"HostIp":"127.0.0.1","HostPort":"32769"}]}}}`,
			"[{80/tcp 127.0.0.1 32769 true}]"},
		{"random, stopped", `{"HostConfig":{"PortBindings":{"80/tcp":[{"HostIp":"","HostPort":""}]}}}`,
			"[{80/tcp 0.0.0.0  true}]"},
		{"fixed on localhost and random on all", `{"HostConfig":{"PortBindings":{"80/tcp":[{"HostIp":"127.0.0.1","HostPort":"8086"},{"HostIp":"","HostPort":""}]}},"NetworkSettings":{"Ports":{"80/tcp":[{"HostIp":"127.0.0.1","HostPort":"8086"},{"HostIp":"0.0.0.0","HostPort":"32770"},{"HostIp":"::","HostPort":"32770"}]}}}`,
			"[{80/tcp 0.0.0.0 32770 true} {80/tcp 127.0.0.1 8086 false}]"},
		{"IPv6 only", `{"NetworkSettings":{"Ports":{"80/tcp":[{"HostIp":"127.0.0.1","HostPort":"32771"},{"HostIp":"::","HostPort":"32772"}]}}}`,
			"[{80/tcp 127.0.0.1 32771 true} {80/tcp :: 32772 true}]"},
	} {
		var ct ContainerJSON
		if err := json.Unmarshal([]byte(c.json), &ct); err != nil {
			t.Fatal(err)
		}
		if got := fmt.Sprint(ct.PublishedPorts()); got != c.want {
			t.Errorf("%s: got %s, want %s", c.name, got, c.want)
		}
	}
}
