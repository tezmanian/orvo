'use client';

import { useEffect, useRef, useState } from 'react';
import { Button } from '@/components/ui/button';
import { dockerApi } from '@/lib/api';
import { LOG_TAIL_MAX } from '@/lib/api/docker';
import { logEndSchema, logErrorSchema, logLineSchema } from '@/lib/api/schemas';
import {
  LogBuffer,
  initialReconnectState,
  nextReconnect,
  type DisplayLine,
  type ReconnectDecision,
  type StreamEvent,
} from '@/lib/docker/log-buffer';

type Status = 'connecting' | 'connected' | 'reconnecting' | 'ended' | 'stopped' | 'resumable';

const STATUS_TEXT: Record<Status, string> = {
  connecting: 'Connecting…',
  connected: 'Live',
  reconnecting: 'Connection lost, reconnecting…',
  ended: 'Stream ended',
  stopped: 'Stream unavailable',
  resumable: 'Disconnected',
};

const INITIAL_TAIL = 200;
const RENDER_INTERVAL_MS = 100;

interface Controls {
  togglePause: () => void;
  clear: () => void;
  resume: () => void;
}

/**
 * Live logs through one EventSource. The browser's automatic reconnect is
 * never used: the source is closed on the first error and reconnects follow
 * `nextReconnect` (backoff, a single automatic retry after the API's 5-minute
 * `timeout`, no retry for fatal outcomes). Everything is torn down when the
 * container changes or the viewer unmounts. Lines are rendered as text only.
 */
export function LogViewer({ host, id }: { host: string; id: string }) {
  const [lines, setLines] = useState<DisplayLine[]>([]);
  const [status, setStatus] = useState<Status>('connecting');
  const [paused, setPaused] = useState(false);
  const [pending, setPending] = useState(0);
  const [dropped, setDropped] = useState(0);
  const [autoscroll, setAutoscroll] = useState(true);
  const controls = useRef<Controls | null>(null);
  const scroller = useRef<HTMLDivElement>(null);

  useEffect(() => {
    const buffer = new LogBuffer();
    let source: EventSource | null = null;
    let reconnectTimer: ReturnType<typeof setTimeout> | undefined;
    let renderTimer: ReturnType<typeof setTimeout> | undefined;
    let reconnectState = initialReconnectState;
    let disposed = false;
    let first = true;

    const flush = () => {
      renderTimer = undefined;
      if (disposed) return;
      setLines(buffer.lines());
      setPending(buffer.pendingCount);
      setDropped(buffer.dropped);
      setPaused(buffer.paused);
    };
    const scheduleFlush = () => {
      renderTimer ??= setTimeout(flush, RENDER_INTERVAL_MS);
    };

    const closeSource = () => {
      if (source) {
        source.close();
        source = null;
      }
    };

    const apply = (decision: ReconnectDecision) => {
      closeSource();
      switch (decision.action) {
        case 'reconnect':
          setStatus('reconnecting');
          reconnectTimer = setTimeout(connect, decision.delayMs);
          break;
        case 'offer-resume':
          setStatus('resumable');
          break;
        case 'stop':
          setStatus('ended');
          break;
        case 'none':
          break;
      }
    };

    const handle = (event: StreamEvent) => {
      const next = nextReconnect(reconnectState, event);
      reconnectState = next.state;
      return next.decision;
    };

    function connect() {
      reconnectTimer = undefined;
      if (disposed) return;
      let url: string;
      try {
        if (first) {
          url = dockerApi.logsUrl(host, id, { tail: INITIAL_TAIL, follow: true });
        } else {
          buffer.prepareReconnect();
          const since = buffer.sinceSeconds();
          url = dockerApi.logsUrl(host, id, {
            tail: since === undefined ? INITIAL_TAIL : LOG_TAIL_MAX,
            follow: true,
            since,
          });
        }
      } catch {
        setStatus('stopped');
        return;
      }
      first = false;
      setStatus('connecting');
      const es = new EventSource(url);
      source = es;
      es.onopen = () => {
        if (disposed || source !== es) return;
        handle({ type: 'opened' });
        setStatus('connected');
      };
      es.addEventListener('log', (event) => {
        if (disposed || source !== es) return;
        const parsed = logLineSchema.safeParse(parseJson((event as MessageEvent).data));
        if (!parsed.success) return;
        buffer.push(parsed.data);
        scheduleFlush();
      });
      es.addEventListener('end', (event) => {
        if (disposed || source !== es) return;
        const parsed = logEndSchema.safeParse(parseJson((event as MessageEvent).data));
        apply(handle({ type: 'end', reason: parsed.success ? parsed.data.reason : 'unknown' }));
      });
      // `error` is both the server's `event: error` (has data) and the browser's
      // connection error (no data). Either way this source is closed right away.
      es.addEventListener('error', (event) => {
        if (disposed || source !== es) return;
        const data = event instanceof MessageEvent ? (event.data as unknown) : undefined;
        if (typeof data === 'string') {
          const parsed = logErrorSchema.safeParse(parseJson(data));
          apply(handle({ type: 'error', code: parsed.success ? parsed.data.code : 'unknown' }));
        } else {
          apply(handle({ type: 'connection-lost' }));
        }
      });
    }

    controls.current = {
      togglePause: () => {
        if (buffer.paused) buffer.resume();
        else buffer.pause();
        flush();
      },
      clear: () => {
        buffer.clear();
        flush();
      },
      resume: () => {
        if (reconnectTimer !== undefined) clearTimeout(reconnectTimer);
        closeSource();
        apply(handle({ type: 'manual-resume' }));
      },
    };

    connect();
    return () => {
      disposed = true;
      closeSource();
      if (reconnectTimer !== undefined) clearTimeout(reconnectTimer);
      if (renderTimer !== undefined) clearTimeout(renderTimer);
      controls.current = null;
    };
  }, [host, id]);

  useEffect(() => {
    const element = scroller.current;
    if (autoscroll && element) element.scrollTop = element.scrollHeight;
  }, [lines, autoscroll]);

  return (
    <div className="space-y-2">
      <div className="flex flex-wrap items-center gap-2">
        <span role="status" className="text-sm text-muted-foreground">
          {STATUS_TEXT[status]}
        </span>
        <div className="ml-auto flex gap-2">
          {status === 'resumable' ? (
            <Button type="button" size="sm" onClick={() => controls.current?.resume()}>
              Resume
            </Button>
          ) : null}
          <Button
            type="button"
            size="sm"
            variant="outline"
            onClick={() => controls.current?.togglePause()}
          >
            {paused ? `Continue${pending > 0 ? ` (${pending})` : ''}` : 'Pause'}
          </Button>
          <Button
            type="button"
            size="sm"
            variant="outline"
            onClick={() => controls.current?.clear()}
          >
            Clear
          </Button>
          <Button
            type="button"
            size="sm"
            variant={autoscroll ? 'secondary' : 'outline'}
            aria-pressed={autoscroll}
            onClick={() => setAutoscroll((value) => !value)}
          >
            Autoscroll
          </Button>
        </div>
      </div>
      {dropped > 0 ? (
        <p className="text-xs text-muted-foreground">{dropped} older lines were discarded.</p>
      ) : null}
      <div
        ref={scroller}
        tabIndex={0}
        aria-label="Container logs"
        onScroll={(event) => {
          const el = event.currentTarget;
          setAutoscroll(el.scrollHeight - el.scrollTop - el.clientHeight < 24);
        }}
        className="h-80 overflow-auto rounded-md border bg-black/40 p-2 font-mono text-xs"
      >
        {lines.length === 0 ? (
          <p className="text-muted-foreground">No log lines yet.</p>
        ) : (
          lines.map((line) => (
            <div
              key={line.id}
              className={`whitespace-pre-wrap break-all ${line.stream === 'stderr' ? 'text-red-300' : ''}`}
            >
              {line.text}
            </div>
          ))
        )}
      </div>
    </div>
  );
}

function parseJson(data: unknown): unknown {
  if (typeof data !== 'string') return undefined;
  try {
    return JSON.parse(data);
  } catch {
    return undefined;
  }
}
