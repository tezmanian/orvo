package confirm

import (
	"errors"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

type fakeClock struct{ t time.Time }

func (c *fakeClock) now() time.Time { return c.t }

func newStore(opts ...Option) (*Store, *fakeClock) {
	c := &fakeClock{t: time.Date(2026, 1, 1, 12, 0, 0, 0, time.UTC)}
	return New(append([]Option{WithClock(c.now)}, opts...)...), c
}

func TestTokenUsableOnce(t *testing.T) {
	s, _ := newStore()
	tok, exp, err := s.Issue("u1", "docker.container.stop", "web")
	if err != nil {
		t.Fatal(err)
	}
	if exp.Sub(time.Date(2026, 1, 1, 12, 0, 0, 0, time.UTC)) != 60*time.Second {
		t.Fatalf("expiry = %v, want +60s", exp)
	}
	if err := s.Consume(tok, "u1", "docker.container.stop", "web"); err != nil {
		t.Fatalf("first consume: %v", err)
	}
	if err := s.Consume(tok, "u1", "docker.container.stop", "web"); !errors.Is(err, ErrUnknown) {
		t.Fatalf("reuse = %v, want ErrUnknown", err)
	}
}

func TestExpiredToken(t *testing.T) {
	s, c := newStore()
	tok, _, _ := s.Issue("u1", "a.b.c", "t")
	c.t = c.t.Add(61 * time.Second)
	if err := s.Consume(tok, "u1", "a.b.c", "t"); !errors.Is(err, ErrExpired) {
		t.Fatalf("got %v, want ErrExpired", err)
	}
}

func TestMismatchInvalidatesToken(t *testing.T) {
	cases := [][3]string{{"u2", "a.b.c", "t"}, {"u1", "a.b.d", "t"}, {"u1", "a.b.c", "other"}}
	for _, tc := range cases {
		s, _ := newStore()
		tok, _, _ := s.Issue("u1", "a.b.c", "t")
		if err := s.Consume(tok, tc[0], tc[1], tc[2]); !errors.Is(err, ErrMismatch) {
			t.Fatalf("%v: got %v, want ErrMismatch", tc, err)
		}
		// Fail closed: the correct binding no longer works.
		if err := s.Consume(tok, "u1", "a.b.c", "t"); !errors.Is(err, ErrUnknown) {
			t.Fatalf("%v: retry = %v, want ErrUnknown", tc, err)
		}
	}
}

func TestUnknownToken(t *testing.T) {
	s, _ := newStore()
	if err := s.Consume("nope", "u", "a.b.c", "t"); !errors.Is(err, ErrUnknown) {
		t.Fatalf("got %v", err)
	}
}

func TestTokensAreRandomAndHashed(t *testing.T) {
	s, _ := newStore()
	a, _, _ := s.Issue("u", "a.b.c", "t")
	b, _, _ := s.Issue("u", "a.b.c", "t")
	if a == b || len(a) < 43 {
		t.Fatalf("tokens not unique/long enough: %q %q", a, b)
	}
	for h := range s.entries {
		if string(h[:]) == a {
			t.Fatal("plain token stored")
		}
	}
}

func TestMaxOpenTokens(t *testing.T) {
	s, c := newStore(WithMaxOpen(2))
	for i := 0; i < 2; i++ {
		if _, _, err := s.Issue("u", "a.b.c", "t"); err != nil {
			t.Fatal(err)
		}
	}
	if _, _, err := s.Issue("u", "a.b.c", "t"); !errors.Is(err, ErrCapacity) {
		t.Fatalf("got %v, want ErrCapacity", err)
	}
	c.t = c.t.Add(2 * TTL)
	if _, _, err := s.Issue("u", "a.b.c", "t"); err != nil {
		t.Fatalf("after expiry: %v", err)
	}
	if s.Len() != 1 {
		t.Fatalf("Len = %d, want 1", s.Len())
	}
}

func TestSweep(t *testing.T) {
	s, c := newStore()
	_, _, _ = s.Issue("u", "a.b.c", "t")
	c.t = c.t.Add(TTL)
	s.Sweep()
	if s.Len() != 0 {
		t.Fatalf("Len = %d, want 0", s.Len())
	}
}

func TestConcurrentConsumeOnlyOneWins(t *testing.T) {
	s, _ := newStore()
	tok, _, _ := s.Issue("u", "a.b.c", "t")
	var wins atomic.Int32
	var wg sync.WaitGroup
	for i := 0; i < 32; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if s.Consume(tok, "u", "a.b.c", "t") == nil {
				wins.Add(1)
			}
		}()
	}
	wg.Wait()
	if wins.Load() != 1 {
		t.Fatalf("%d consumers won, want 1", wins.Load())
	}
}
