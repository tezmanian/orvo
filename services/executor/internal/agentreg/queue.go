package agentreg

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"sync"
	"time"
)

// Limits of the job queue.
const (
	// MaxQueuePerAgent is the number of jobs waiting for an agent to poll.
	MaxQueuePerAgent = 8
	// MaxInflightPerAgent is the number of jobs queued or delivered but not
	// yet answered.
	MaxInflightPerAgent = 16
	// MaxResultBytes limits the body of a result upload.
	MaxResultBytes = 64 << 10
	// DefaultJobTimeout is how long a caller waits for an agent's result.
	DefaultJobTimeout = 30 * time.Second
)

// Hub errors.
var (
	ErrQueueFull     = errors.New("agent job queue is full")
	ErrJobTimeout    = errors.New("agent did not answer in time")
	ErrAgentRevoked  = errors.New("agent revoked")
	ErrUnknownJob    = errors.New("unknown job")
	ErrInvalidResult = errors.New("invalid job result")
	ErrAgentReported = errors.New("agent reported an error")
)

// Job is what an agent receives when it polls.
type Job struct {
	ID     string          `json:"id"`
	Action string          `json:"action"`
	Params json.RawMessage `json:"params"`
}

// Validator checks the raw result data of a job against the expected schema
// and returns the typed value.
type Validator func(data json.RawMessage) (any, error)

type outcome struct {
	value any
	err   error
}

type pending struct {
	job       Job
	agentID   string
	validate  Validator
	delivered bool
	done      chan outcome
}

type agentQueue struct {
	jobs     chan *pending
	revoked  context.Context
	cancel   context.CancelFunc
	inflight int
}

// Hub holds the bounded per-agent job queues. Callers submit a job and wait
// for the result; agents poll for jobs and upload results.
type Hub struct {
	mu     sync.Mutex
	queues map[string]*agentQueue
	jobs   map[string]*pending
}

// NewHub returns an empty hub.
func NewHub() *Hub {
	return &Hub{queues: map[string]*agentQueue{}, jobs: map[string]*pending{}}
}

// queue returns the queue of an agent, creating it. The caller holds h.mu.
func (h *Hub) queue(agentID string) *agentQueue {
	q, ok := h.queues[agentID]
	if !ok {
		ctx, cancel := context.WithCancel(context.Background())
		q = &agentQueue{jobs: make(chan *pending, MaxQueuePerAgent), revoked: ctx, cancel: cancel}
		h.queues[agentID] = q
	}
	return q
}

// removeLocked forgets a job. It reports whether the job was still known.
func (h *Hub) removeLocked(p *pending) bool {
	if h.jobs[p.job.ID] != p {
		return false
	}
	delete(h.jobs, p.job.ID)
	if q := h.queues[p.agentID]; q != nil && q.inflight > 0 {
		q.inflight--
	}
	return true
}

func newJobID() (string, error) {
	b := make([]byte, 16)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return hex.EncodeToString(b), nil
}

// Submit queues a job for agentID and waits for its validated result. It
// returns ErrQueueFull when the agent has too many open jobs, ErrJobTimeout
// when no result arrives within timeout (for example because the agent does
// not poll) and ErrAgentRevoked when the agent is revoked meanwhile. params
// must be a JSON object.
func (h *Hub) Submit(ctx context.Context, agentID, action string, params json.RawMessage, timeout time.Duration, validate Validator) (any, error) {
	id, err := newJobID()
	if err != nil {
		return nil, err
	}
	p := &pending{
		job:      Job{ID: id, Action: action, Params: params},
		agentID:  agentID,
		validate: validate,
		done:     make(chan outcome, 1),
	}
	h.mu.Lock()
	q := h.queue(agentID)
	if q.revoked.Err() != nil {
		h.mu.Unlock()
		return nil, ErrAgentRevoked
	}
	if q.inflight >= MaxInflightPerAgent {
		h.mu.Unlock()
		return nil, ErrQueueFull
	}
	select {
	case q.jobs <- p:
	default:
		h.mu.Unlock()
		return nil, ErrQueueFull
	}
	q.inflight++
	h.jobs[id] = p
	h.mu.Unlock()

	defer func() {
		h.mu.Lock()
		h.removeLocked(p)
		h.mu.Unlock()
	}()
	timer := time.NewTimer(timeout)
	defer timer.Stop()
	select {
	case o := <-p.done:
		return o.value, o.err
	case <-timer.C:
		return nil, ErrJobTimeout
	case <-ctx.Done():
		return nil, ctx.Err()
	case <-q.revoked.Done():
		return nil, ErrAgentRevoked
	}
}

// Next waits for the next job of agentID until ctx ends. It returns ctx's
// error on timeout or disconnect and ErrAgentRevoked once the agent is
// revoked (also for polls that are already waiting).
func (h *Hub) Next(ctx context.Context, agentID string) (*Job, error) {
	h.mu.Lock()
	q := h.queue(agentID)
	h.mu.Unlock()
	for {
		if q.revoked.Err() != nil {
			return nil, ErrAgentRevoked
		}
		select {
		case p := <-q.jobs:
			h.mu.Lock()
			live := h.jobs[p.job.ID] == p // abandoned jobs are skipped
			if live {
				p.delivered = true
			}
			h.mu.Unlock()
			if live {
				job := p.job
				return &job, nil
			}
		case <-ctx.Done():
			return nil, ctx.Err()
		case <-q.revoked.Done():
			return nil, ErrAgentRevoked
		}
	}
}

// Complete accepts the result of a delivered job from the agent it was
// delivered to. success=false means the agent reports a failure; data is
// ignored then. A result that does not match the action's schema fails the
// job with ErrInvalidResult.
func (h *Hub) Complete(agentID, jobID string, success bool, data json.RawMessage) error {
	h.mu.Lock()
	p, ok := h.jobs[jobID]
	if !ok || p.agentID != agentID || !p.delivered {
		h.mu.Unlock()
		return ErrUnknownJob
	}
	h.removeLocked(p)
	h.mu.Unlock()

	if !success {
		p.done <- outcome{err: ErrAgentReported}
		return nil
	}
	value, err := p.validate(data)
	if err != nil {
		p.done <- outcome{err: ErrInvalidResult}
		return ErrInvalidResult
	}
	p.done <- outcome{value: value}
	return nil
}

// Revoke ends all waiting polls and open jobs of an agent and rejects new
// ones.
func (h *Hub) Revoke(agentID string) {
	h.mu.Lock()
	defer h.mu.Unlock()
	q := h.queue(agentID)
	q.cancel()
	for _, p := range h.jobs {
		if p.agentID == agentID {
			h.removeLocked(p)
		}
	}
}
