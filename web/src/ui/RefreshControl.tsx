// The refresh control of a data page (docs/design/ui-refresh.md): "updated 12 s ago" · Refresh · Auto: off, in the
// page header before the page's own controls. Refresh re-reads the page's queries (invalidateQueries for its keys):
// it never reloads the page, so filters, sort, paging, open drawers, the scroll position and drafts stay, and the old
// data stays on screen while the new arrives. It is not "collect now": it reads what Olympos already has.
import { useCallback, useEffect, useRef, useState, useSyncExternalStore } from 'react';
import { partialMatchKey, useQueryClient, type QueryKey } from '@tanstack/react-query';
import { openDialogCount, subscribeDialogs } from '../lib/focusTrap';
import { ago } from '../lib/format';
import { openDraftCount, subscribeDrafts } from '../lib/openDrafts';
import { IconRefresh } from './icons';
import { useNow } from './kit';
import { Select } from './Select';

/** The query keys (prefixes) a page reads; the first is its main query, whose age the control shows. */
export type RefreshKeys = readonly [QueryKey, ...QueryKey[]];

/** Auto refresh choices in ms; 0 is off. */
export const AUTO_CHOICES = [0, 15_000, 30_000, 60_000, 300_000] as const;
export type AutoMs = (typeof AUTO_CHOICES)[number];
const AUTO_LABEL: Record<AutoMs, string> = { 0: 'off', 15_000: '15 s', 30_000: '30 s', 60_000: '1 min', 300_000: '5 min' };

/** localStorage key of a page's auto refresh choice. */
export const autoStorageKey = (pageId: string) => `olympos.refresh.auto.${pageId}`;

/** The stored choice of a page, or `fallback`; storage may be off or full, so every access is guarded. */
export function readAuto(pageId: string, fallback: AutoMs): AutoMs {
  try {
    const v = window.localStorage.getItem(autoStorageKey(pageId));
    if (v === null) return fallback;
    const n = Number(v);
    return (AUTO_CHOICES as readonly number[]).includes(n) ? (n as AutoMs) : fallback;
  } catch {
    return fallback;
  }
}

/** Written only when the user picks a choice: opening a page never writes to storage. */
function writeAuto(pageId: string, ms: AutoMs) {
  try {
    window.localStorage.setItem(autoStorageKey(pageId), String(ms));
  } catch {
    // the choice then lasts as long as the page
  }
}

export type PauseReason = 'hidden' | 'dialog' | 'draft';
const PAUSE_TEXT: Record<PauseReason, string> = {
  hidden: 'Auto refresh waits while the tab is hidden',
  dialog: 'Auto refresh waits while a dialog is open',
  draft: 'Refresh waits while a draft is open',
};

function subscribeVisibility(fn: () => void) {
  document.addEventListener('visibilitychange', fn);
  return () => document.removeEventListener('visibilitychange', fn);
}

/** Why refreshing waits now: a draft is open, a dialog or drawer is open, or the tab is hidden; null when it may run. */
export function usePauseReason(): PauseReason | null {
  const hidden = useSyncExternalStore(subscribeVisibility, () => document.visibilityState === 'hidden');
  const dialogs = useSyncExternalStore(subscribeDialogs, openDialogCount);
  const drafts = useSyncExternalStore(subscribeDrafts, openDraftCount);
  return drafts > 0 ? 'draft' : dialogs > 0 ? 'dialog' : hidden ? 'hidden' : null;
}

/** Calls `refresh` every `ms` (0: never) while nothing pauses it. */
export function useAutoRefresh(ms: number, refresh: () => void) {
  const paused = usePauseReason() !== null;
  const latest = useRef(refresh);
  latest.current = refresh;
  useEffect(() => {
    if (!ms || paused) return;
    const t = setInterval(() => latest.current(), ms);
    return () => clearInterval(t);
  }, [ms, paused]);
}

/** `R` outside a field, with no modifier and no dialog open. */
function useRefreshKey(refresh: () => void, enabled: boolean) {
  const latest = useRef(refresh);
  latest.current = refresh;
  useEffect(() => {
    if (!enabled) return;
    const onKey = (e: KeyboardEvent) => {
      if ((e.key !== 'r' && e.key !== 'R') || e.metaKey || e.ctrlKey || e.altKey || e.shiftKey || e.repeat || e.defaultPrevented) return;
      const t = e.target as HTMLElement | null;
      if (t && (/^(INPUT|TEXTAREA|SELECT)$/.test(t.tagName) || t.isContentEditable)) return;
      if (openDialogCount() > 0) return;
      e.preventDefault();
      latest.current();
    };
    document.addEventListener('keydown', onKey);
    return () => document.removeEventListener('keydown', onKey);
  }, [enabled]);
}

export interface LastUpdated {
  /** ms of the last successful fetch of the main query (0: none yet). */
  updatedAt: number;
  /** The last fetch failed while older data stays on screen. */
  failed: boolean;
}

/** The last successful fetch of the queries under `queryKey` that are on screen, and whether the latest failed. */
export function useLastUpdated(queryKey: QueryKey): LastUpdated {
  const cache = useQueryClient().getQueryCache();
  const keyRef = useRef(queryKey);
  keyRef.current = queryKey;
  const subscribe = useCallback((fn: () => void) => cache.subscribe(fn), [cache]);
  const snap = useSyncExternalStore(subscribe, () => {
    let at = 0;
    let failed = false;
    for (const q of cache.findAll({ queryKey: keyRef.current, type: 'active' })) {
      at = Math.max(at, q.state.dataUpdatedAt);
      // without data the page shows its own error and Retry; here only a refetch that failed over old data counts
      if (q.state.status === 'error' && q.state.fetchStatus === 'idle' && q.state.data !== undefined) failed = true;
    }
    return `${at}|${failed ? 1 : 0}`;
  });
  const [at, failed] = snap.split('|');
  return { updatedAt: Number(at), failed: failed === '1' };
}

export interface RefreshControlProps {
  /** The page's query keys (prefixes); the first is the main query. */
  queryKeys: RefreshKeys;
  /** Names the page's stored auto refresh choice, e.g. "dashboard". */
  pageId: string;
  /** Auto refresh until the user picks: off, except on live pages. */
  autoDefault?: AutoMs;
  /** The auto refresh choices offered (Explore: off, 1 min and 5 min only, SPEC §23.6); all by default. */
  autoChoices?: readonly AutoMs[];
  /** Clock for the age text (tests). */
  now?: number;
}

export function RefreshControl({ queryKeys, pageId, autoDefault = 0, autoChoices = AUTO_CHOICES, now: fixedNow }: RefreshControlProps) {
  const qc = useQueryClient();
  const keys = useRef(queryKeys);
  keys.current = queryKeys;
  const allowed = (ms: AutoMs) => (autoChoices.includes(ms) ? ms : autoDefault);
  const [auto, setAuto] = useState<AutoMs>(() => allowed(readAuto(pageId, autoDefault)));
  // eslint-disable-next-line react-hooks/exhaustive-deps -- autoChoices is a constant of the page
  useEffect(() => setAuto(allowed(readAuto(pageId, autoDefault))), [pageId, autoDefault]);
  const pause = usePauseReason();
  const draft = pause === 'draft';
  const [busy, setBusy] = useState(false);
  const running = useRef(false);
  const mounted = useRef(true);
  useEffect(() => {
    mounted.current = true;
    return () => {
      mounted.current = false;
    };
  }, []);

  const refresh = useCallback(async () => {
    if (running.current) return;
    running.current = true;
    setBusy(true);
    try {
      // one pass over every key, so a query under two of them is fetched once; active queries refetch, and the
      // data they hold stays until the answer replaces it
      await qc.invalidateQueries({ predicate: (q) => keys.current.some((k) => partialMatchKey(q.queryKey, k)) });
    } finally {
      running.current = false;
      if (mounted.current) setBusy(false);
    }
  }, [qc]);
  const run = useCallback(() => void refresh(), [refresh]);

  useAutoRefresh(auto, run);
  useRefreshKey(run, !draft);

  const { updatedAt, failed } = useLastUpdated(queryKeys[0]);
  const live = useNow(fixedNow !== undefined ? 3_600_000 : updatedAt && Date.now() - updatedAt >= 60_000 ? 60_000 : 1_000);
  const now = fixedNow ?? live;

  const status = failed ? 'update failed' : updatedAt ? `updated ${ago(new Date(updatedAt).toISOString(), now)}` : '';
  const title = draft ? PAUSE_TEXT.draft : failed ? 'Read the page again (R)' : 'Refresh (R)';
  return (
    <div className="refresh-control" role="group" aria-label="Refresh">
      {failed ? (
        <span className="refresh-age failed" role="status">
          {status}
        </span>
      ) : (
        <span className="refresh-age">{status}</span>
      )}
      <button type="button" className="btn sm refresh-btn" onClick={run} disabled={busy || draft} aria-busy={busy || undefined} title={title} aria-keyshortcuts="R">
        <IconRefresh className={busy ? 'spin' : undefined} />
        {failed ? 'Retry' : 'Refresh'}
      </button>
      <Select<string>
        inline
        size="sm"
        prefix="Auto:"
        aria-label="Auto refresh"
        value={String(auto)}
        onChange={(v) => {
          const ms = Number(v) as AutoMs;
          setAuto(ms);
          writeAuto(pageId, ms);
        }}
        options={autoChoices.map((ms) => ({ value: String(ms), label: AUTO_LABEL[ms] }))}
      />
      {auto > 0 && pause && (
        <span className="refresh-paused" title={PAUSE_TEXT[pause]}>
          paused
        </span>
      )}
    </div>
  );
}
