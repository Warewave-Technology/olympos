// /display (SPEC §23.8, docs/design/metrics-displays.html): the page a screen on a wall opens. Not paired, it shows a
// pairing code and waits for an operator to type it in Monitoring › Displays; paired, it plays its playlist with its
// own display token (a cookie the page never sees), read-only and without anyone signed in. It keeps the last data
// through short outages; "updated … ago" turns amber after 2 missed refreshes and red after 5 minutes.
import { useCallback, useEffect, useRef, useState } from 'react';
import { keepPreviousData, useQuery, useQueryClient } from '@tanstack/react-query';
import { ApiError, request } from '../../api/client';
import type { MetricsDashboard, MetricsDisplayMe, MetricsPanelData } from '../../api/types';
import { CrosshairProvider } from '../../ui/metrics/TimeSeries';
import { PanelBody } from '../../ui/metrics/Panel';
import { UpdatedAgo, WarRoom, WAR_ROOM_REFRESH_MS, type WarRoomSource } from '../warroom/WarRoom';
import { expiresIn } from './expiry';

const BASE = '/display/api/v1';
/** How often a display reads again. */
export const DISPLAY_REFRESH_MS = WAR_ROOM_REFRESH_MS;
/** How often a waiting screen asks whether its code was entered. */
export const PAIR_POLL_MS = 3_000;

const ME_KEY = ['display', 'me'] as const;

/** A request of the display API: never the sign-in redirect; a 401 means "not paired" and is handled here. */
function displayRequest<T>(path: string, signal?: AbortSignal): Promise<T> {
  return request<T>(BASE + path, { signal, noRedirect: true, noBusyRetry: true });
}

function unpaired(e: unknown): boolean {
  return e instanceof ApiError && e.status === 401;
}

export function DisplayPage() {
  const me = useQuery({
    queryKey: ME_KEY,
    queryFn: ({ signal }) => displayRequest<MetricsDisplayMe>('/me', signal),
    // Paired: read again every minute (a revoke shows the pairing screen). Not paired: only when the code was
    // entered, since a read without data goes back to pending and would replace the code on the screen.
    refetchInterval: (q) => (q.state.data ? 60_000 : false),
    refetchOnWindowFocus: false,
    retry: false,
  });
  const qc = useQueryClient();
  const onPaired = useCallback(() => void qc.invalidateQueries({ queryKey: ME_KEY }), [qc]);
  if (me.isPending) return <div className="display-screen" aria-busy="true" />;
  if (me.isError && (unpaired(me.error) || !me.data)) {
    const e = me.error;
    if (e instanceof ApiError && e.status === 403) {
      return (
        <div className="display-screen">
          <div className="display-card">
            <span className="wordmark">olympos</span>
            <h1>This screen may not show this display</h1>
            <p className="muted">The display’s IP allowlist does not include this screen’s address. Ask its operator to add it in Monitoring › Displays.</p>
          </div>
        </div>
      );
    }
    if (!unpaired(e)) {
      return (
        <div className="display-screen">
          <div className="display-card">
            <span className="wordmark">olympos</span>
            <h1>Cannot reach Olympos</h1>
            <p className="muted">Trying again every minute.</p>
          </div>
        </div>
      );
    }
    return <PairingScreen onPaired={onPaired} />;
  }
  return <Player me={me.data!} />;
}

// ---------------------------------------------------------------- pairing

type Pairing = { code: string; expires_at: string } | { error: string } | null;

function PairingScreen({ onPaired }: { onPaired: () => void }) {
  const [pairing, setPairing] = useState<Pairing>(null);
  const asked = useRef(0);
  const ask = useCallback(async () => {
    asked.current++;
    try {
      setPairing(await request<{ code: string; expires_at: string }>(`${BASE}/pair`, { method: 'POST', noRedirect: true }));
    } catch (e) {
      const wait = e instanceof ApiError && e.retryAfter ? ` Try again in ${Math.ceil(e.retryAfter / 60)} min.` : '';
      setPairing({ error: e instanceof ApiError && e.status === 429 ? `Too many codes were asked for from this address.${wait}` : 'Olympos cannot be reached. Reload this page to try again.' });
    }
  }, []);
  useEffect(() => {
    if (asked.current === 0) void ask();
  }, [ask]);
  const code = pairing && 'code' in pairing ? pairing.code : null;
  useEffect(() => {
    if (!code) return;
    const t = setInterval(async () => {
      try {
        const r = await request<{ state: string }>(`${BASE}/pair`, { noRedirect: true });
        if (r.state === 'paired') {
          clearInterval(t);
          onPaired();
        }
      } catch (e) {
        // Expired, or the claim is gone: a new code (bounded by the server's limit per address).
        if (e instanceof ApiError && (e.status === 410 || e.status === 404)) {
          clearInterval(t);
          if (asked.current < 6) void ask();
          else setPairing({ error: 'The codes expired. Reload this page for a new one.' });
        }
      }
    }, PAIR_POLL_MS);
    return () => clearInterval(t);
  }, [code, ask, onPaired]);
  return (
    <div className="display-screen">
      <div className="display-card">
        <span className="wordmark">olympos</span>
        <h1>Pair this screen</h1>
        {pairing && 'error' in pairing ? (
          <p className="note warn">{pairing.error}</p>
        ) : (
          <>
            <p className="muted">In Olympos, open Monitoring › Displays, edit the display this screen should show and type this code. It works for 10 minutes.</p>
            <div className="display-code" aria-label="Pairing code" aria-live="polite">
              {code ?? '…'}
            </div>
            <p className="muted small">The screen then shows only that display’s dashboards, read-only. Nobody signs in here.</p>
          </>
        )}
      </div>
    </div>
  );
}

// ---------------------------------------------------------------- playing

function Player({ me }: { me: MetricsDisplayMe }) {
  const qc = useQueryClient();
  const [index, setIndex] = useState(0);
  const n = me.playlist.length;
  useEffect(() => {
    if (n < 2) return;
    const t = setInterval(() => setIndex((i) => (i + 1) % n), me.rotation_seconds * 1000);
    return () => clearInterval(t);
  }, [n, me.rotation_seconds]);
  const i = index % Math.max(n, 1);
  const item = me.playlist[i];
  const def = item ? me.dashboards[item.dashboard] : undefined;
  // From 14 days before the token expires, as the displays list says it (a renewal moves it within a minute).
  const expires = expiresIn(me.expires_at, useNowEvery(60_000));
  const dots = (
    <>
      {n > 1 && (
        <span className="display-dots" aria-label={`Screen ${i + 1} of ${n}`}>
          {me.playlist.map((_, j) => (
            <i key={j} className={j === i ? 'on' : undefined} />
          ))}
        </span>
      )}
      {expires && (
        <span className="muted small" title="An operator renews this display in Monitoring › Displays.">
          {expires}
        </span>
      )}
    </>
  );
  if (!item || !def) {
    return (
      <div className="display-screen">
        <div className="display-card">
          <h1>{me.name}</h1>
          <p className="muted">This display’s playlist is empty. Edit it in Monitoring › Displays.</p>
          {expires && <p className="muted small">This display {expires}.</p>}
        </div>
      </div>
    );
  }
  if (def.layout === 'tv') {
    const src: WarRoomSource = {
      key: `display-${i}`,
      panel: (id) => `${BASE}/screens/${i}/panels/${id}`,
      firing: `${BASE}/firing`,
      poll: DISPLAY_REFRESH_MS,
      // Revoked or expired: back to the pairing screen.
      onUnauthorized: () => void qc.invalidateQueries({ queryKey: ME_KEY }),
    };
    return <WarRoom key={i} src={src} def={def} title={me.name} extra={dots} />;
  }
  return <GridScreen key={i} index={i} def={def} title={me.name} cluster={item.cluster_name} dots={dots} />;
}

function useNowEvery(ms: number): number {
  const [now, setNow] = useState(() => Date.now());
  useEffect(() => {
    const t = setInterval(() => setNow(Date.now()), ms);
    return () => clearInterval(t);
  }, [ms]);
  return now;
}

/** A grid dashboard of the playlist: its panels, read through the display API with the item's own settings. */
function GridScreen({ index, def, title, cluster, dots }: { index: number; def: MetricsDashboard; title: string; cluster?: string; dots: React.ReactNode }) {
  const now = useNowEvery(1000);
  const [updated, setUpdated] = useState(0);
  const seen = useCallback((at: number) => setUpdated((u) => Math.max(u, at)), []);
  return (
    <div className="warroom display-grid">
      <header className="wr-head">
        <div className="wr-title">
          <span className="wordmark">olympos</span> · {title} · {def.title}
          {cluster && <span className="mono muted"> · {cluster}</span>}
        </div>
        <div className="wr-meta">
          {dots}
          <UpdatedAgo updatedAt={updated} now={now} pollMs={DISPLAY_REFRESH_MS} />
        </div>
      </header>
      <CrosshairProvider>
        <div className="mgrid">
          {def.panels.map((p) => (
            <DisplayPanel key={p.id} index={index} def={def} p={p} onUpdated={seen} />
          ))}
        </div>
      </CrosshairProvider>
    </div>
  );
}

function DisplayPanel({ index, def, p, onUpdated }: { index: number; def: MetricsDashboard; p: MetricsDashboard['panels'][number]; onUpdated: (at: number) => void }) {
  const qc = useQueryClient();
  const q = useQuery({
    queryKey: ['display', 'panel', index, def.id, p.id],
    queryFn: async ({ signal }) => {
      try {
        return await displayRequest<MetricsPanelData>(`/screens/${index}/panels/${p.id}`, signal);
      } catch (e) {
        // Revoked or expired: back to the pairing screen.
        if (unpaired(e)) void qc.invalidateQueries({ queryKey: ME_KEY });
        throw e;
      }
    },
    enabled: p.type !== 'text',
    refetchInterval: DISPLAY_REFRESH_MS,
    placeholderData: keepPreviousData,
    retry: false,
  });
  useEffect(() => {
    if (q.dataUpdatedAt) onUpdated(q.dataUpdatedAt);
  }, [q.dataUpdatedAt, onUpdated]);
  return (
    <section className={`mpanel t-${p.type}`} style={{ gridColumn: `span ${p.span || 12}` }} aria-label={p.title}>
      <h3>
        <span>
          {p.title}
          {p.subtitle && <span className="muted psub"> {p.subtitle}</span>}
        </span>
      </h3>
      <PanelBody p={p} q={q} />
    </section>
  );
}
