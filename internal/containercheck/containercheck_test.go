package containercheck

import "testing"

func TestAnalyzeInspectJSON(t *testing.T) {
	raw := []byte(`[
	  {
	    "Name": "/risky-app",
	    "Config": { "Image": "nginx:latest", "User": "" },
	    "HostConfig": {
	      "Privileged": true,
	      "NetworkMode": "host",
	      "CapAdd": ["CAP_SYS_ADMIN"],
	      "PortBindings": { "6379/tcp": [{ "HostIp": "0.0.0.0", "HostPort": "6379" }] }
	    },
	    "Mounts": [{ "Source": "/var/run/docker.sock", "Destination": "/var/run/docker.sock", "RW": true }]
	  },
	  {
	    "Name": "/safe-app",
	    "Config": { "Image": "alpine:3.20", "User": "1000:1000" },
	    "HostConfig": {
	      "Privileged": false,
	      "NetworkMode": "bridge",
	      "PortBindings": { "6379/tcp": [{ "HostIp": "127.0.0.1", "HostPort": "6379" }] }
	    },
	    "Mounts": []
	  }
	]`)
	finds, err := AnalyzeInspectJSON(raw)
	if err != nil {
		t.Fatal(err)
	}
	got := map[string]bool{}
	for _, f := range finds {
		if f.Container == "safe-app" {
			t.Fatalf("safe-app should have no findings, got %+v", f)
		}
		got[f.Rule] = true
	}
	for _, want := range []string{"privileged", "host_network", "runs_as_root", "dangerous_cap", "docker_sock_mount", "exposed_db_port"} {
		if !got[want] {
			t.Fatalf("missing expected rule %q in %+v", want, finds)
		}
	}
}
