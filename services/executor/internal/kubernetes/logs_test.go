package kubernetes

import (
	"context"
	"errors"
	"net/http"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/tezmanian/orvo/services/executor/internal/action"
)

const (
	logTS1 = "2026-01-02T03:04:05.123456789Z"
	logTS2 = "2026-01-02T03:04:06Z"
)

// collector is an action.StreamWriter that stores the frames.
type collector struct {
	mu     sync.Mutex
	frames []action.Frame
	fail   error
	onSeen func(n int, c *collector)
	delay  time.Duration
}

func (c *collector) WriteFrame(f action.Frame) error {
	if c.delay > 0 {
		time.Sleep(c.delay)
	}
	c.mu.Lock()
	if c.fail != nil {
		err := c.fail
		c.mu.Unlock()
		return err
	}
	c.frames = append(c.frames, f)
	n := len(c.frames)
	cb := c.onSeen
	c.mu.Unlock()
	if cb != nil {
		cb(n, c)
	}
	return nil
}

func (c *collector) got() []action.Frame {
	c.mu.Lock()
	defer c.mu.Unlock()
	return append([]action.Frame(nil), c.frames...)
}

// serveLogs answers log requests with a fixed body.
func serveLogs(body string) http.HandlerFunc {
	return func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "text/plain")
		_, _ = w.Write([]byte(body))
	}
}

// serveThenBlock writes body, flushes and keeps the response open until the
// client goes away. closed is closed when the server noticed that.
func serveThenBlock(body string, closed chan<- struct{}) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/plain")
		_, _ = w.Write([]byte(body))
		w.(http.Flusher).Flush()
		select {
		case <-r.Context().Done():
			close(closed)
		case <-time.After(10 * time.Second):
		}
	}
}

func waitClosed(t *testing.T, ch <-chan struct{}) {
	t.Helper()
	select {
	case <-ch:
	case <-time.After(5 * time.Second):
		t.Fatal("upstream connection was not closed")
	}
}

func TestStreamLogsFrames(t *testing.T) {
	c, f := tokenClient(t)
	f.setOverride(serveLogs(logTS1 + " hello\n" + logTS2 + " world\r\nno timestamp here\npartial"))
	col := &collector{}
	reason, err := c.StreamLogs(context.Background(), "default", "web-1", LogOptions{Tail: 10}, col)
	if err != nil || reason != action.EndCompleted {
		t.Fatalf("reason = %q, err = %v", reason, err)
	}
	want := []action.Frame{
		{Stream: "stdout", Time: logTS1, Line: "hello"},
		{Stream: "stdout", Time: logTS2, Line: "world"},
		{Stream: "stdout", Line: "no timestamp here"},
		{Stream: "stdout", Line: "partial"},
	}
	got := col.got()
	if len(got) != len(want) {
		t.Fatalf("frames = %+v", got)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Fatalf("frame %d = %+v, want %+v", i, got[i], want[i])
		}
	}
	r := lastRequest(t, f)
	if r.Method != http.MethodGet || r.Path != "/api/v1/namespaces/default/pods/web-1/log" || r.Auth != "Bearer "+secretToken {
		t.Fatalf("request = %+v", r)
	}
}

func TestStreamLogsQuery(t *testing.T) {
	cases := []struct {
		opts LogOptions
		want []string
		not  []string
	}{
		{LogOptions{Tail: 100}, []string{"tailLines=100", "timestamps=true"}, []string{"follow", "container", "sinceSeconds"}},
		{LogOptions{Container: "app", Follow: true, Tail: 7, Since: 60},
			[]string{"container=app", "follow=true", "tailLines=7", "sinceSeconds=60", "timestamps=true"}, nil},
		{LogOptions{Tail: 0}, []string{"tailLines=0"}, nil},
	}
	for _, tc := range cases {
		c, f := tokenClient(t)
		f.setOverride(serveLogs(""))
		reason, err := c.StreamLogs(context.Background(), "default", "web-1", tc.opts, &collector{})
		if err != nil || reason != action.EndCompleted {
			t.Fatalf("reason = %q, err = %v", reason, err)
		}
		q := lastRequest(t, f).Query
		for _, w := range tc.want {
			if !strings.Contains(q, w) {
				t.Errorf("query %q lacks %q", q, w)
			}
		}
		for _, n := range tc.not {
			if strings.Contains(q, n) {
				t.Errorf("query %q must not contain %q", q, n)
			}
		}
	}
}

func TestStreamLogsRejectsInvalidArguments(t *testing.T) {
	c, f := tokenClient(t)
	for _, a := range []struct{ ns, pod, container string }{
		{"../x", "web-1", ""},
		{"default", "../secrets", ""},
		{"default", "web-1/exec", ""},
		{"default", "", ""},
		{"default", "web-1", "a/b"},
		{"default", "web-1", "App"},
	} {
		_, err := c.StreamLogs(context.Background(), a.ns, a.pod, LogOptions{Container: a.container}, &collector{})
		wantCode(t, err, action.CodeInvalidParams)
	}
	if got := f.requests(); len(got) != 0 {
		t.Fatalf("server saw requests: %+v", got)
	}
}

func TestStreamLogsClientDisconnectClosesUpstream(t *testing.T) {
	c, f := tokenClient(t)
	closed := make(chan struct{})
	f.setOverride(serveThenBlock(logTS1+" first\n", closed))
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	col := &collector{onSeen: func(int, *collector) { cancel() }}
	reason, err := c.StreamLogs(ctx, "default", "web-1", LogOptions{Follow: true, Tail: 1}, col)
	if err != nil || reason != action.EndClientGone {
		t.Fatalf("reason = %q, err = %v", reason, err)
	}
	if n := len(col.got()); n != 1 {
		t.Fatalf("frames = %d", n)
	}
	waitClosed(t, closed)
}

func TestStreamLogsMaxDuration(t *testing.T) {
	c, f := tokenClient(t, WithStreamLimits(300*time.Millisecond, 0))
	closed := make(chan struct{})
	f.setOverride(serveThenBlock(logTS1+" first\n", closed))
	start := time.Now()
	col := &collector{}
	reason, err := c.StreamLogs(context.Background(), "default", "web-1", LogOptions{Follow: true}, col)
	if err != nil || reason != action.EndMaxDuration {
		t.Fatalf("reason = %q, err = %v", reason, err)
	}
	if d := time.Since(start); d > 5*time.Second {
		t.Fatalf("stream took %v", d)
	}
	if n := len(col.got()); n != 1 {
		t.Fatalf("frames = %d", n)
	}
	waitClosed(t, closed)
}

func TestStreamLogsMaxDurationBeforeFirstByte(t *testing.T) {
	c, f := tokenClient(t, WithStreamLimits(200*time.Millisecond, 0))
	closed := make(chan struct{})
	f.setOverride(func(w http.ResponseWriter, r *http.Request) {
		<-r.Context().Done()
		close(closed)
	})
	reason, err := c.StreamLogs(context.Background(), "default", "web-1", LogOptions{Follow: true}, &collector{})
	if err != nil || reason != action.EndMaxDuration {
		t.Fatalf("reason = %q, err = %v", reason, err)
	}
	waitClosed(t, closed)
}

func TestStreamLogsMaxBytes(t *testing.T) {
	c, f := tokenClient(t, WithStreamLimits(0, 10))
	body := ""
	for i := 0; i < 5; i++ {
		body += logTS1 + " aaaa\n"
	}
	f.setOverride(serveLogs(body))
	col := &collector{}
	reason, err := c.StreamLogs(context.Background(), "default", "web-1", LogOptions{Tail: 10}, col)
	if err != nil || reason != action.EndMaxBytes {
		t.Fatalf("reason = %q, err = %v", reason, err)
	}
	// Timestamps do not count; 2 lines of 4 bytes fit into 10, the third not.
	if n := len(col.got()); n != 2 {
		t.Fatalf("frames = %d, want 2", n)
	}
}

func TestStreamLogsLongLinesAreSplit(t *testing.T) {
	c, f := tokenClient(t)
	const total = 150000
	f.setOverride(serveLogs(strings.Repeat("a", total) + "\nnext\n"))
	col := &collector{}
	reason, err := c.StreamLogs(context.Background(), "default", "web-1", LogOptions{Tail: 10}, col)
	if err != nil || reason != action.EndCompleted {
		t.Fatalf("reason = %q, err = %v", reason, err)
	}
	got := col.got()
	sum := 0
	for _, fr := range got[:len(got)-1] {
		if len(fr.Line) > maxLineBytes {
			t.Fatalf("line of %d bytes exceeds the limit", len(fr.Line))
		}
		sum += len(fr.Line)
	}
	if len(got) < 4 || sum != total || got[len(got)-1].Line != "next" {
		t.Fatalf("frames = %d, sum = %d", len(got), sum)
	}
}

func TestStreamLogsSlowConsumerGetsEverythingInOrder(t *testing.T) {
	c, f := tokenClient(t)
	body := ""
	for i := 0; i < 20; i++ {
		body += logTS1 + " line" + string(rune('a'+i)) + "\n"
	}
	f.setOverride(serveLogs(body))
	col := &collector{delay: 5 * time.Millisecond}
	reason, err := c.StreamLogs(context.Background(), "default", "web-1", LogOptions{Tail: 100}, col)
	if err != nil || reason != action.EndCompleted {
		t.Fatalf("reason = %q, err = %v", reason, err)
	}
	got := col.got()
	if len(got) != 20 {
		t.Fatalf("frames = %d", len(got))
	}
	for i, fr := range got {
		if fr.Line != "line"+string(rune('a'+i)) {
			t.Fatalf("frame %d = %q", i, fr.Line)
		}
	}
}

func TestStreamLogsWriteFailureClosesUpstream(t *testing.T) {
	c, f := tokenClient(t)
	closed := make(chan struct{})
	f.setOverride(serveThenBlock(logTS1+" first\n"+logTS1+" second\n", closed))
	col := &collector{fail: errors.New("consumer gone")}
	reason, err := c.StreamLogs(context.Background(), "default", "web-1", LogOptions{Follow: true}, col)
	if err != nil || reason != action.EndWriteFailed {
		t.Fatalf("reason = %q, err = %v", reason, err)
	}
	waitClosed(t, closed)
}

func TestStreamLogsErrorsBeforeFirstByte(t *testing.T) {
	cases := []struct {
		status int
		code   action.Code
	}{
		{http.StatusNotFound, action.CodeNotFound},
		{http.StatusBadRequest, action.CodeInvalidParams},
		{http.StatusForbidden, action.CodeUpstreamError},
		{http.StatusUnauthorized, action.CodeUpstreamError},
		{http.StatusInternalServerError, action.CodeUpstreamError},
	}
	for _, tc := range cases {
		c, f := tokenClient(t)
		f.setOverride(func(w http.ResponseWriter, _ *http.Request) {
			w.WriteHeader(tc.status)
			_, _ = w.Write([]byte(`{"message":"detail ` + secretToken + ` hunter2"}`))
		})
		col := &collector{}
		reason, err := c.StreamLogs(context.Background(), "default", "web-1", LogOptions{Tail: 1}, col)
		if reason != "" {
			t.Fatalf("status %d: reason = %q", tc.status, reason)
		}
		ae := wantCode(t, err, tc.code)
		s := ae.Error() + ae.Message + ae.Reason
		assertNoSecret(t, s)
		if strings.Contains(s, "hunter2") {
			t.Fatalf("response body leaked into error: %s", s)
		}
		if len(col.got()) != 0 {
			t.Fatalf("status %d: frames were sent", tc.status)
		}
	}
}

func TestStreamLogsErrorAfterFirstByte(t *testing.T) {
	c, f := tokenClient(t)
	f.setOverride(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte(logTS1 + " secretline hunter2\n"))
		w.(http.Flusher).Flush()
		panic(http.ErrAbortHandler)
	})
	col := &collector{}
	reason, err := c.StreamLogs(context.Background(), "default", "web-1", LogOptions{Follow: true}, col)
	ae := wantCode(t, err, action.CodeUpstreamError)
	if reason != "" {
		t.Fatalf("reason = %q", reason)
	}
	s := ae.Error() + ae.Message + ae.Reason
	if strings.Contains(s, "hunter2") || strings.Contains(s, "secretline") {
		t.Fatalf("log line leaked into error: %s", s)
	}
	if n := len(col.got()); n != 1 {
		t.Fatalf("frames before the failure = %d, want 1", n)
	}
}

func TestStreamLogsUnreachable(t *testing.T) {
	c, f := tokenClient(t)
	f.srv.Close()
	_, err := c.StreamLogs(context.Background(), "default", "web-1", LogOptions{Tail: 1}, &collector{})
	ae := wantCode(t, err, action.CodeUpstreamUnavailable)
	assertNoSecret(t, ae.Error()+ae.Message+ae.Reason)
}

func TestSplitTimestamp(t *testing.T) {
	cases := []struct{ in, ts, rest string }{
		{logTS1 + " hello", logTS1, "hello"},
		{logTS2 + " ", logTS2, ""},
		{"hello world", "", "hello world"},
		{"2026 is a year", "", "2026 is a year"},
		{"2026-13-45T99:00:00Z oops", "", "2026-13-45T99:00:00Z oops"},
		{"", "", ""},
	}
	for _, tc := range cases {
		ts, rest := splitTimestamp([]byte(tc.in))
		if ts != tc.ts || string(rest) != tc.rest {
			t.Errorf("splitTimestamp(%q) = %q, %q", tc.in, ts, rest)
		}
	}
}

func TestLineSplitterChunks(t *testing.T) {
	var lines []string
	emit := func(l []byte) error { lines = append(lines, string(l)); return nil }
	s := &lineSplitter{}
	for _, chunk := range []string{"ab", "c\nd", "e\r\n\nf"} {
		if err := s.feed([]byte(chunk), emit); err != nil {
			t.Fatal(err)
		}
	}
	if err := s.flush(emit); err != nil {
		t.Fatal(err)
	}
	want := []string{"abc", "de", "", "f"}
	if strings.Join(lines, "|") != strings.Join(want, "|") || len(lines) != len(want) {
		t.Fatalf("lines = %q", lines)
	}
}

// openLogs runs an envelope through OpenStream.
func (e *env) openLogs(role, params string) (*action.Stream, error) {
	body := `{"user":"u1","role":"` + role + `","action":"` + ActionPodLogs + `","target":"lab","params":` + params + `}`
	return e.d.OpenStream(context.Background(), strings.NewReader(body))
}

func TestLogsActionThroughDispatcher(t *testing.T) {
	e := setup(t)
	e.f.setOverride(serveLogs(logTS1 + " password=hunter2\n"))

	for _, p := range []string{
		`{}`,
		`{"namespace":"default"}`,
		`{"pod":"web-1"}`,
		`{"namespace":"default","pod":"web-1","tail":5001}`,
		`{"namespace":"default","pod":"web-1","tail":-1}`,
		`{"namespace":"default","pod":"web-1","since":-1}`,
		`{"namespace":"default","pod":"web-1","since":99999999999}`,
		`{"namespace":"default","pod":"web-1","follow":"yes"}`,
		`{"namespace":"default","pod":"web-1","container":"A/b"}`,
		`{"namespace":"default","pod":"web-1","container":""}`,
		`{"namespace":"../x","pod":"web-1"}`,
		`{"namespace":"default","pod":"../web-1"}`,
		`{"namespace":"default","pod":"web-1","maxDuration":1}`,
		`{"namespace":"default","pod":"web-1","previous":true}`,
	} {
		_, err := e.openLogs("viewer", p)
		wantCode(t, err, action.CodeInvalidParams)
	}
	if _, err := e.openLogs("guest", `{"namespace":"default","pod":"web-1"}`); action.CodeOf(err) != action.CodeInvalidRequest {
		t.Fatalf("guest: %v", err)
	}
	if got := e.f.requests(); len(got) != 0 {
		t.Fatalf("rejected calls reached the cluster: %+v", got)
	}

	st, err := e.openLogs("viewer", `{"namespace":"default","pod":"web-1","container":"app"}`)
	if err != nil {
		t.Fatal(err)
	}
	col := &collector{}
	reason, err := st.Run(context.Background(), col)
	if err != nil || reason != action.EndCompleted || len(col.got()) != 1 {
		t.Fatalf("reason = %q, err = %v, frames = %+v", reason, err, col.got())
	}
	r := lastRequest(t, e.f)
	if r.Path != "/api/v1/namespaces/default/pods/web-1/log" || !strings.Contains(r.Query, "tailLines=100") || !strings.Contains(r.Query, "container=app") {
		t.Fatalf("request = %+v", r)
	}

	// Audit: stream_start and stream_end, but never the log lines.
	logs := e.logs.String()
	if !strings.Contains(logs, `"event":"stream_start"`) || !strings.Contains(logs, `"event":"stream_end"`) ||
		!strings.Contains(logs, `"end_reason":"completed"`) || !strings.Contains(logs, `"action":"`+ActionPodLogs+`"`) {
		t.Fatalf("audit log = %s", logs)
	}
	if strings.Contains(logs, "hunter2") {
		t.Fatalf("log line leaked into the executor log: %s", logs)
	}

	// A streaming action does not run through Execute.
	_, err = e.d.Execute(context.Background(), action.Envelope{
		User: "u1", Role: "viewer", Action: ActionPodLogs, Target: "lab", Params: []byte(`{"namespace":"default","pod":"web-1"}`),
	})
	wantCode(t, err, action.CodeInvalidRequest)
}

func TestLogsActionErrorBeforeFirstByteIsAudited(t *testing.T) {
	e := setup(t)
	e.f.setOverride(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusNotFound) })
	st, err := e.openLogs("viewer", `{"namespace":"default","pod":"gone"}`)
	if err != nil {
		t.Fatal(err)
	}
	_, err = st.Run(context.Background(), &collector{})
	wantCode(t, err, action.CodeNotFound)
	if !strings.Contains(e.logs.String(), `"event":"stream_end"`) {
		t.Fatalf("audit log = %s", e.logs.String())
	}
}

func TestLogsActionUnknownCluster(t *testing.T) {
	e := setup(t)
	body := `{"user":"u1","role":"viewer","action":"` + ActionPodLogs + `","target":"nope","params":{"namespace":"default","pod":"web-1"}}`
	st, err := e.d.OpenStream(context.Background(), strings.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	_, err = st.Run(context.Background(), &collector{})
	wantCode(t, err, action.CodeNotFound)
}
