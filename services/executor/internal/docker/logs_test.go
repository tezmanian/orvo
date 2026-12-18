package docker

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"io"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"testing"
	"testing/iotest"
	"time"

	"github.com/tezmanian/orvo/services/executor/internal/action"
)

const ts1 = "2024-01-02T03:04:05.123456789Z"

// mux encodes one multiplexed frame.
func mux(kind byte, s string) []byte {
	hdr := make([]byte, 8)
	hdr[0] = kind
	binary.BigEndian.PutUint32(hdr[4:], uint32(len(s)))
	return append(hdr, s...)
}

func cat(parts ...[]byte) []byte { return bytes.Join(parts, nil) }

type collector struct {
	mu     sync.Mutex
	frames []action.Frame
	fail   error // returned by WriteFrame once set
}

func (c *collector) WriteFrame(f action.Frame) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.fail != nil {
		return c.fail
	}
	c.frames = append(c.frames, f)
	return nil
}

func (c *collector) got() []action.Frame {
	c.mu.Lock()
	defer c.mu.Unlock()
	return append([]action.Frame(nil), c.frames...)
}

func TestDemuxer(t *testing.T) {
	huge := make([]byte, 8)
	huge[0] = 1
	binary.BigEndian.PutUint32(huge[4:], maxFrameBytes+1)
	cases := []struct {
		name    string
		in      []byte
		want    []string // "stream:payload"
		wantErr error
	}{
		{"empty", nil, nil, nil},
		{"mixed", cat(mux(1, "a\n"), mux(2, "b\n"), mux(1, "c\n")), []string{"stdout:a\n", "stderr:b\n", "stdout:c\n"}, nil},
		{"stdin type is stdout", mux(0, "x"), []string{"stdout:x"}, nil},
		{"zero length", cat(mux(1, ""), mux(2, "z")), []string{"stderr:z"}, nil},
		{"unknown type", mux(3, "x"), nil, errBadFrame},
		{"nonzero padding", append([]byte{1, 0, 9, 0, 0, 0, 0, 1}, 'x'), nil, errBadFrame},
		{"too large", huge, nil, errFrameTooLarge},
		{"truncated header", mux(1, "abc")[:5], nil, io.ErrUnexpectedEOF},
		{"truncated body", mux(1, "abcdef")[:11], nil, io.ErrUnexpectedEOF},
		{"header only", mux(1, "abc")[:8], nil, io.ErrUnexpectedEOF},
	}
	for _, tc := range cases {
		for _, oneByte := range []bool{false, true} {
			var r io.Reader = bytes.NewReader(tc.in)
			if oneByte {
				r = iotest.OneByteReader(r)
			}
			d := &demuxer{r: r}
			var got []string
			var err error
			for {
				var stream string
				var p []byte
				stream, p, err = d.next()
				if err != nil {
					break
				}
				if len(p) > 0 {
					got = append(got, stream+":"+string(p))
				}
			}
			wantErr := tc.wantErr
			if wantErr == nil {
				wantErr = io.EOF
			}
			if !errors.Is(err, wantErr) {
				t.Errorf("%s (oneByte=%v): err = %v, want %v", tc.name, oneByte, err, wantErr)
			}
			if strings.Join(got, "|") != strings.Join(tc.want, "|") {
				t.Errorf("%s (oneByte=%v): frames = %q, want %q", tc.name, oneByte, got, tc.want)
			}
		}
	}
}

func TestLineSplitter(t *testing.T) {
	var got []string
	emit := func(stream string, line []byte) error {
		got = append(got, stream+":"+string(line))
		return nil
	}
	s := newLineSplitter()
	steps := []struct{ stream, data string }{
		{streamStdout, "one\ntw"},
		{streamStderr, "err1\r\n"},
		{streamStdout, "o\n\nthree"},
		{streamStderr, "partial"},
	}
	for _, st := range steps {
		if err := s.feed(st.stream, []byte(st.data), emit); err != nil {
			t.Fatal(err)
		}
	}
	if err := s.flush(emit); err != nil {
		t.Fatal(err)
	}
	want := "stdout:one|stderr:err1|stdout:two|stdout:|stdout:three|stderr:partial"
	if strings.Join(got, "|") != want {
		t.Fatalf("lines = %q\nwant %q", strings.Join(got, "|"), want)
	}

	// Overlong lines are split instead of buffered without limit.
	got = nil
	s = newLineSplitter()
	if err := s.feed(streamStdout, bytes.Repeat([]byte("a"), maxLineBytes*2+5), emit); err != nil {
		t.Fatal(err)
	}
	if len(got) != 2 || len(got[0]) != len("stdout:")+maxLineBytes {
		t.Fatalf("lines = %d", len(got))
	}
}

func TestSplitTimestamp(t *testing.T) {
	ts, rest := splitTimestamp([]byte(ts1 + " hello world"))
	if ts != ts1 || string(rest) != "hello world" {
		t.Fatalf("got %q %q", ts, rest)
	}
	for _, in := range []string{"no timestamp here at all really", "2024 short", ts1, ""} {
		if ts, rest := splitTimestamp([]byte(in)); ts != "" || string(rest) != in {
			t.Errorf("%q: got %q %q", in, ts, rest)
		}
	}
}

// onLogs lets h answer the log endpoint; everything else is the normal fake.
func onLogs(f *fakeDocker, h http.HandlerFunc) {
	f.setHandler(func(w http.ResponseWriter, r *http.Request) {
		if strings.HasSuffix(r.URL.Path, "/logs") {
			h(w, r)
			return
		}
		engineHandler(w, r)
	})
}

func flush(w http.ResponseWriter) { w.(http.Flusher).Flush() }

func TestStreamLogsDemultiplexes(t *testing.T) {
	f := newFakeDocker(t)
	onLogs(f, func(w http.ResponseWriter, r *http.Request) {
		data := cat(
			mux(1, ts1+" first\n"+ts1+" second\n"),
			mux(2, ts1+" err "),
			mux(1, ts1+" third\n"),
			mux(2, "tail\n"),
			mux(1, ""),
			mux(1, ts1+" last-no-newline"),
		)
		// Deliver in tiny chunks so frames and headers are split across reads.
		for i := 0; i < len(data); i += 5 {
			end := min(i+5, len(data))
			_, _ = w.Write(data[i:end])
			flush(w)
		}
	})
	col := &collector{}
	reason, err := f.client(t).StreamLogs(context.Background(), "aaa111", LogOptions{Tail: 10}, col)
	if err != nil || reason != action.EndCompleted {
		t.Fatalf("reason = %q, err = %v", reason, err)
	}
	want := []action.Frame{
		{Stream: "stdout", Time: ts1, Line: "first"},
		{Stream: "stdout", Time: ts1, Line: "second"},
		{Stream: "stdout", Time: ts1, Line: "third"},
		{Stream: "stderr", Time: ts1, Line: "err tail"},
		{Stream: "stdout", Time: ts1, Line: "last-no-newline"},
	}
	got := col.got()
	if len(got) != len(want) {
		t.Fatalf("frames = %+v", got)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Errorf("frame %d = %+v, want %+v", i, got[i], want[i])
		}
	}
}

func TestStreamLogsTTYIsRaw(t *testing.T) {
	f := newFakeDocker(t)
	onLogs(f, func(w http.ResponseWriter, r *http.Request) {
		// No frame headers. The bytes would be an invalid header if demultiplexed.
		_, _ = w.Write([]byte(ts1 + " plain line\n" + ts1 + " second\n"))
	})
	col := &collector{}
	reason, err := f.client(t).StreamLogs(context.Background(), "tty1", LogOptions{Tail: 10}, col)
	if err != nil || reason != action.EndCompleted {
		t.Fatalf("reason = %q, err = %v", reason, err)
	}
	got := col.got()
	if len(got) != 2 || got[0] != (action.Frame{Stream: "stdout", Time: ts1, Line: "plain line"}) || got[1].Line != "second" {
		t.Fatalf("frames = %+v", got)
	}
}

func TestStreamLogsQueryParameters(t *testing.T) {
	cases := []struct {
		opts LogOptions
		want url.Values
	}{
		{LogOptions{Tail: 100}, url.Values{"tail": {"100"}}},
		{LogOptions{Tail: 0, Follow: true, Since: 1700000000}, url.Values{"tail": {"0"}, "follow": {"1"}, "since": {"1700000000"}}},
	}
	for _, tc := range cases {
		f := newFakeDocker(t)
		var mu sync.Mutex
		var q url.Values
		onLogs(f, func(w http.ResponseWriter, r *http.Request) {
			mu.Lock()
			q = r.URL.Query()
			mu.Unlock()
		})
		if _, err := f.client(t).StreamLogs(context.Background(), "aaa111", tc.opts, &collector{}); err != nil {
			t.Fatal(err)
		}
		mu.Lock()
		want := tc.want
		want.Set("stdout", "1")
		want.Set("stderr", "1")
		want.Set("timestamps", "1")
		if len(q) != len(want) {
			t.Errorf("query = %v, want %v", q, want)
		}
		for k := range want {
			if q.Get(k) != want.Get(k) {
				t.Errorf("query %s = %q, want %q", k, q.Get(k), want.Get(k))
			}
		}
		mu.Unlock()
	}
}

func TestStreamLogsErrors(t *testing.T) {
	f := newFakeDocker(t)
	_, err := f.client(t).StreamLogs(context.Background(), "missing", LogOptions{}, &collector{})
	wantCode(t, err, action.CodeNotFound)

	onLogs(f, func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(http.StatusInternalServerError) })
	_, err = f.client(t).StreamLogs(context.Background(), "aaa111", LogOptions{}, &collector{})
	wantCode(t, err, action.CodeUpstreamError)

	onLogs(f, func(w http.ResponseWriter, r *http.Request) { _, _ = w.Write(mux(1, "abc")[:6]) })
	_, err = f.client(t).StreamLogs(context.Background(), "aaa111", LogOptions{}, &collector{})
	wantCode(t, err, action.CodeUpstreamError)

	onLogs(f, func(w http.ResponseWriter, r *http.Request) { _, _ = w.Write(mux(9, "abc")) })
	_, err = f.client(t).StreamLogs(context.Background(), "aaa111", LogOptions{}, &collector{})
	wantCode(t, err, action.CodeUpstreamError)

	_, err = unreachableClient(t).StreamLogs(context.Background(), "aaa111", LogOptions{}, &collector{})
	wantCode(t, err, action.CodeUpstreamUnavailable)
}

func TestStreamLogsMaxDuration(t *testing.T) {
	f := newFakeDocker(t)
	upstreamDone := make(chan struct{})
	onLogs(f, func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write(mux(1, ts1+" hello\n"))
		flush(w)
		<-r.Context().Done()
		close(upstreamDone)
	})
	c := f.client(t)
	c.maxStreamDuration = 300 * time.Millisecond
	col := &collector{}
	start := time.Now()
	reason, err := c.StreamLogs(context.Background(), "aaa111", LogOptions{Follow: true}, col)
	if err != nil || reason != action.EndMaxDuration {
		t.Fatalf("reason = %q, err = %v", reason, err)
	}
	if time.Since(start) > 5*time.Second {
		t.Fatal("stream outlived the maximum duration")
	}
	if got := col.got(); len(got) != 1 || got[0].Line != "hello" {
		t.Fatalf("frames = %+v", got)
	}
	waitClosed(t, upstreamDone, "upstream request was not cancelled")
}

func TestStreamLogsMaxBytes(t *testing.T) {
	f := newFakeDocker(t)
	onLogs(f, func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write(cat(mux(1, "12345\n"), mux(1, "67890\n"), mux(1, "abcde\n")))
	})
	c := f.client(t)
	c.maxStreamBytes = 10
	col := &collector{}
	reason, err := c.StreamLogs(context.Background(), "aaa111", LogOptions{}, col)
	if err != nil || reason != action.EndMaxBytes {
		t.Fatalf("reason = %q, err = %v", reason, err)
	}
	if got := col.got(); len(got) != 2 || got[1].Line != "67890" {
		t.Fatalf("frames = %+v", got)
	}
}

func waitClosed(t *testing.T, ch <-chan struct{}, msg string) {
	t.Helper()
	select {
	case <-ch:
	case <-time.After(5 * time.Second):
		t.Fatal(msg)
	}
}

func TestStreamLogsClientDisconnectStopsUpstream(t *testing.T) {
	f := newFakeDocker(t)
	started := make(chan struct{})
	upstreamDone := make(chan struct{})
	onLogs(f, func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write(mux(1, ts1+" hello\n"))
		flush(w)
		close(started)
		<-r.Context().Done()
		close(upstreamDone)
	})
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	type result struct {
		reason string
		err    error
	}
	res := make(chan result, 1)
	c := f.client(t)
	go func() {
		reason, err := c.StreamLogs(ctx, "aaa111", LogOptions{Follow: true}, &collector{})
		res <- result{reason, err}
	}()
	waitClosed(t, started, "stream did not start")
	cancel()
	select {
	case r := <-res:
		if r.err != nil || r.reason != action.EndClientGone {
			t.Fatalf("reason = %q, err = %v", r.reason, r.err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("StreamLogs did not return after cancel")
	}
	waitClosed(t, upstreamDone, "upstream request was not cancelled")
}

func TestStreamLogsWriteFailureStopsUpstream(t *testing.T) {
	f := newFakeDocker(t)
	upstreamDone := make(chan struct{})
	onLogs(f, func(w http.ResponseWriter, r *http.Request) {
		for i := 0; i < 1000; i++ {
			if _, err := w.Write(mux(1, "line\n")); err != nil {
				break
			}
			flush(w)
			select {
			case <-r.Context().Done():
				close(upstreamDone)
				return
			case <-time.After(5 * time.Millisecond):
			}
		}
		close(upstreamDone)
	})
	col := &collector{fail: errors.New("client too slow")}
	reason, err := f.client(t).StreamLogs(context.Background(), "aaa111", LogOptions{Follow: true}, col)
	if err != nil || reason != action.EndWriteFailed {
		t.Fatalf("reason = %q, err = %v", reason, err)
	}
	waitClosed(t, upstreamDone, "upstream request was not cancelled")
}

// Through the dispatcher: schema limits, role and the default tail.
func TestLogsActionThroughDispatcher(t *testing.T) {
	f := newFakeDocker(t)
	onLogs(f, func(w http.ResponseWriter, r *http.Request) { _, _ = w.Write(mux(1, ts1+" hi\n")) })
	d, _ := newDispatcher(t, map[string]*Client{"local": f.client(t)})

	open := func(role, params string) (*action.Stream, error) {
		body := `{"user":"u1","role":"` + role + `","action":"` + ActionContainerLogs + `","target":"local","params":` + params + `}`
		return d.OpenStream(context.Background(), strings.NewReader(body))
	}
	for _, p := range []string{
		`{"id":"aaa111","tail":5001}`, `{"id":"aaa111","tail":-1}`, `{"id":"aaa111","since":-1}`,
		`{"id":"aaa111","since":99999999999}`, `{"id":"a/b"}`, `{"id":"aaa111","follow":"yes"}`,
		`{"id":"aaa111","maxDuration":1}`, `{}`,
	} {
		_, err := open("viewer", p)
		wantCode(t, err, action.CodeInvalidParams)
	}
	if _, err := open("guest", `{"id":"aaa111"}`); action.CodeOf(err) != action.CodeInvalidRequest {
		t.Fatalf("guest: %v", err)
	}
	if _, reqs := f.seen(); len(reqs) != 0 {
		t.Fatalf("requests = %v", reqs)
	}

	st, err := open("viewer", `{"id":"aaa111"}`)
	if err != nil {
		t.Fatal(err)
	}
	col := &collector{}
	reason, err := st.Run(context.Background(), col)
	if err != nil || reason != action.EndCompleted || len(col.got()) != 1 {
		t.Fatalf("reason = %q, err = %v, frames = %+v", reason, err, col.got())
	}
	_, reqs := f.seen()
	last := reqs[len(reqs)-1]
	if !strings.HasPrefix(last, "GET /v1.41/containers/aaa111/logs?") || !strings.Contains(last, "tail=100") {
		t.Fatalf("log request = %q", last)
	}

	// A streaming action does not run through Execute.
	_, err = d.Execute(context.Background(), action.Envelope{
		User: "u1", Role: "viewer", Action: ActionContainerLogs, Target: "local", Params: []byte(`{"id":"aaa111"}`),
	})
	wantCode(t, err, action.CodeInvalidRequest)
}
