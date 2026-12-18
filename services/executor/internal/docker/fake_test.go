package docker

import (
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

const infoFixture = `{
  "ID": "ABCD:EFGH",
  "Name": "nas",
  "ServerVersion": "27.0.1",
  "OperatingSystem": "Debian GNU/Linux 12 (bookworm)",
  "OSType": "linux",
  "Architecture": "x86_64",
  "KernelVersion": "6.1.0-18-amd64",
  "NCPU": 8,
  "MemTotal": 16777216000,
  "Containers": 3,
  "ContainersRunning": 2,
  "ContainersPaused": 0,
  "ContainersStopped": 1,
  "Images": 5,
  "DockerRootDir": "/var/lib/docker",
  "SomethingNew": {"x": 1}
}`

const listFixture = `[
  {"Id": "aaa111", "Names": ["/web"], "Image": "nginx:1.27", "ImageID": "sha256:1", "Command": "nginx -g secretcmd",
   "Created": 1700000000, "State": "running", "Status": "Up 2 hours",
   "Ports": [{"IP": "0.0.0.0", "PrivatePort": 80, "PublicPort": 8080, "Type": "tcp"}],
   "Labels": {"app": "web", "tier": "front"}},
  {"Id": "bbb222", "Names": ["/db"], "Image": "postgres:16", "State": "exited", "Status": "Exited (0) 1 hour ago",
   "Created": 1700000100, "Ports": [], "Labels": null}
]`

const inspectFixture = `{
  "Id": "aaa111",
  "Name": "/web",
  "Created": "2023-11-14T22:13:20.123456789Z",
  "Path": "/entry-secret",
  "Args": ["--token=hunter2"],
  "Config": {
    "Image": "nginx:1.27",
    "Env": ["SECRET_TOKEN=hunter2", "PATH=/usr/bin"],
    "Cmd": ["sh", "-c", "echo supersecretcmd"],
    "Entrypoint": ["/entry-secret"],
    "Labels": {"app": "web"}
  },
  "State": {"Status": "running", "Running": true, "Paused": false, "Restarting": false, "ExitCode": 0,
            "StartedAt": "2023-11-14T22:13:21Z", "FinishedAt": "0001-01-01T00:00:00Z",
            "Health": {"Status": "healthy"}},
  "HostConfig": {"RestartPolicy": {"Name": "unless-stopped", "MaximumRetryCount": 0}},
  "Mounts": [{"Type": "bind", "Source": "/srv/web", "Destination": "/usr/share/nginx/html", "RW": false}],
  "NetworkSettings": {
    "Ports": {"80/tcp": [{"HostIp": "0.0.0.0", "HostPort": "8080"}], "443/tcp": null},
    "Networks": {"bridge": {"IPAddress": "172.17.0.2", "Gateway": "172.17.0.1"}}
  }
}`

// fakeDocker is a Docker Engine API served over a Unix socket. It records
// every request so tests can prove which methods and paths arrive.
type fakeDocker struct {
	Socket string

	mu       sync.Mutex
	methods  []string
	requests []string
	override http.HandlerFunc
}

func newFakeDocker(t *testing.T) *fakeDocker {
	t.Helper()
	// Unix socket paths are limited to ~104 bytes, so use a short directory.
	dir, err := os.MkdirTemp("", "dk")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	sock := filepath.Join(dir, "d.sock")
	l, err := net.Listen("unix", sock)
	if err != nil {
		t.Fatal(err)
	}
	f := &fakeDocker{Socket: sock}
	srv := httptest.NewUnstartedServer(http.HandlerFunc(f.serve))
	_ = srv.Listener.Close()
	srv.Listener = l
	srv.Start()
	t.Cleanup(srv.Close)
	return f
}

func (f *fakeDocker) serve(w http.ResponseWriter, r *http.Request) {
	f.mu.Lock()
	f.methods = append(f.methods, r.Method)
	f.requests = append(f.requests, r.Method+" "+r.URL.RequestURI())
	override := f.override
	f.mu.Unlock()
	if override != nil {
		override(w, r)
		return
	}
	engineHandler(w, r)
}

func engineHandler(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Api-Version", "1.46")
	path := strings.TrimPrefix(r.URL.Path, "/"+apiVersion)
	switch {
	case r.Method == http.MethodPost:
		engineVerb(w, path)
	case path == "/info":
		_, _ = w.Write([]byte(infoFixture))
	case path == "/containers/json":
		_, _ = w.Write([]byte(listFixture))
	case path == "/containers/aaa111/json" || path == "/containers/web/json":
		_, _ = w.Write([]byte(inspectFixture))
	case path == "/containers/tty1/json":
		_, _ = w.Write([]byte(`{"Id":"tty1","Name":"/tty","Config":{"Tty":true}}`))
	default:
		w.WriteHeader(http.StatusNotFound)
		_, _ = w.Write([]byte(`{"message":"No such container: secret-detail"}`))
	}
}

// engineVerb answers POST /containers/{id}/{start,stop,restart}: 204 for running
// containers, 304 for start and stop of "stopped", 500 for "boom", else 404.
func engineVerb(w http.ResponseWriter, path string) {
	parts := strings.Split(strings.TrimPrefix(path, "/"), "/")
	if len(parts) != 3 || parts[0] != "containers" {
		w.WriteHeader(http.StatusNotFound)
		return
	}
	switch parts[1] {
	case "aaa111", "web":
		w.WriteHeader(http.StatusNoContent)
	case "stopped":
		if parts[2] == "restart" {
			w.WriteHeader(http.StatusNoContent)
			return
		}
		w.WriteHeader(http.StatusNotModified)
	case "boom":
		w.WriteHeader(http.StatusInternalServerError)
		_, _ = w.Write([]byte(`{"message":"secret-detail"}`))
	default:
		w.WriteHeader(http.StatusNotFound)
		_, _ = w.Write([]byte(`{"message":"No such container: secret-detail"}`))
	}
}

func (f *fakeDocker) setHandler(h http.HandlerFunc) {
	f.mu.Lock()
	f.override = h
	f.mu.Unlock()
}

func (f *fakeDocker) seen() (methods, requests []string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]string(nil), f.methods...), append([]string(nil), f.requests...)
}

func (f *fakeDocker) client(t *testing.T) *Client {
	t.Helper()
	c, err := NewClient(Endpoint{Name: "local", Socket: f.Socket})
	if err != nil {
		t.Fatal(err)
	}
	c.timeout = 2 * time.Second
	return c
}
