package scan

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/keelwatch/keelwatch/internal/docker"
	"github.com/keelwatch/keelwatch/internal/model"
)

// Without daemon.json the report must say what was not checked, and guess nothing.
func TestHostRulesWithoutDaemonJSON(t *testing.T) {
	var info docker.Info
	if err := json.Unmarshal([]byte(`{"Name":"pi","LoggingDriver":"json-file","RegistryConfig":{
		"InsecureRegistryCIDRs":["::1/128","127.0.0.0/8","10.0.0.0/8"],
		"IndexConfigs":{"docker.io":{"Name":"docker.io","Secure":true},"nas:5000":{"Name":"nas:5000","Secure":false}}}}`), &info); err != nil {
		t.Fatal(err)
	}
	r := rulesOf(HostRules(info, docker.Version{}, nil, nil, nil))
	if _, ok := r["daemon-log-rotation"]; ok {
		t.Error("log rotation reported although daemon.json was not read")
	}
	if f := r["daemon-json-not-read"]; f.Severity != model.SevInfo {
		t.Errorf("nothing says daemon.json was not checked: %+v", f)
	}
	if f := r["insecure-registry"]; f.Evidence != "10.0.0.0/8, nas:5000" {
		t.Errorf("insecure registries from the engine: %q", f.Evidence)
	}
	r = rulesOf(HostRules(info, docker.Version{}, nil, nil, &DaemonJSON{InsecureRegs: []string{"nas:5000"}}))
	if _, ok := r["daemon-log-rotation"]; !ok {
		t.Error("missing log rotation in daemon.json not reported")
	}
	if _, ok := r["daemon-json-not-read"]; ok || strings.Count(r["insecure-registry"].Evidence, "nas") != 1 {
		t.Errorf("with daemon.json: %+v", r["insecure-registry"])
	}
}
