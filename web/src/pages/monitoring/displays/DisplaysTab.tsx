// Monitoring › Displays (SPEC §23.8, docs/design/metrics-displays.html): screens on a wall, each paired once, that show
// their playlist read-only without anyone signed in. An operator manages their own, an admin all. New display is the
// header's action; Edit (?display=<id>) holds pairing, renewal and delete; Revoke is in the row.
import { useState } from 'react';
import { useNavigate } from '@tanstack/react-router';
import { useMutation, useQueries, useQuery, useQueryClient } from '@tanstack/react-query';
import { api, request } from '../../../api/client';
import type { ItemList, MetricsDashboard, MetricsDashboardSummary, MetricsDisplay, MetricsDisplayInput, MetricsPlaylistItem } from '../../../api/types';
import { useCan } from '../../../auth/me';
import { age, shortDate } from '../../../lib/format';
import { monitoringRoute } from '../../../router';
import type { RefreshKeys } from '../../../ui/RefreshControl';
import { Badge, EmptyState, ErrorState, Field, FormError, Modal, aria, fieldError, useNow, useToast } from '../../../ui/kit';
import { Select } from '../../../ui/Select';
import { ALL, useMetricsClusters, VariablePicker } from '../metrics/DashboardPage';
import { expiresIn } from '../../display/expiry';

/** What Refresh re-reads on Monitoring › Displays. */
export const DISPLAYS_REFRESH_KEYS = [['metrics', 'displays']] as const satisfies RefreshKeys;

const ROTATIONS = [15, 30, 60, 120, 300];
const RANGES: NonNullable<MetricsPlaylistItem['range']>[] = ['1h', '3h', '6h', '12h', '24h', '7d'];

/** The Displays tab's header action: New display, for operators. */
export function DisplaysActions() {
  const canOperate = useCan('operate');
  const navigate = useNavigate({ from: '/monitoring' });
  if (!canOperate) return null;
  return (
    <button type="button" className="btn pri" onClick={() => void navigate({ search: (s) => ({ ...s, display: 'new' }) })}>
      New display
    </button>
  );
}

function useDisplays(enabled: boolean) {
  return useQuery({ queryKey: ['metrics', 'displays'], queryFn: () => api.get<ItemList<MetricsDisplay>>('/metrics/displays'), enabled });
}

function useDashboards() {
  return useQuery({ queryKey: ['metrics', 'dashboards'], queryFn: () => api.get<ItemList<MetricsDashboardSummary>>('/metrics/dashboards') });
}

/** The playlist in one line: War room → Cluster (prod-aks-weu-01). */
function playlistText(d: MetricsDisplay, titles: Map<string, string>): string {
  return d.playlist.map((it) => `${titles.get(it.dashboard) ?? it.dashboard}${it.cluster ? ` (${d.cluster_names[it.cluster] || 'a cluster'})` : ''}`).join(' → ');
}

function StatusBadge({ d, now }: { d: MetricsDisplay; now: number }) {
  const expires = d.status === 'online' || d.status === 'offline' ? expiresIn(d.token_expires_at, now) : null;
  const expiry = expires ? <span className="muted small"> · {expires}</span> : null;
  switch (d.status) {
    case 'online':
      return (
        <>
          <Badge tone="ok">Online</Badge>
          {expiry}
        </>
      );
    case 'offline':
      return (
        <>
          <Badge tone="warn">{d.offline_since ? `Offline · ${age(d.offline_since, now)}` : 'Offline'}</Badge>
          {expiry}
        </>
      );
    case 'pairing':
      return <Badge tone="info">Waiting for the screen</Badge>;
    case 'not_paired':
      return <Badge tone="mute">Not paired</Badge>;
    case 'expired':
      return <Badge tone="crit">Expired</Badge>;
    case 'revoked':
      return <Badge tone="crit">{d.revoked_reason === 'owner_access' ? 'Suspended' : 'Revoked'}</Badge>;
  }
}

export function DisplaysTab() {
  const canOperate = useCan('operate');
  const search = monitoringRoute.useSearch();
  const navigate = useNavigate({ from: '/monitoring' });
  const list = useDisplays(canOperate);
  const dashboards = useDashboards();
  const now = useNow(10_000);
  const qc = useQueryClient();
  const toast = useToast();
  const [revoking, setRevoking] = useState<MetricsDisplay | null>(null);
  const titles = new Map((dashboards.data?.items ?? []).map((d) => [d.id, d.title]));
  const open = (display: string | undefined) => void navigate({ search: (s) => ({ ...s, display }) });
  const revoke = useMutation({
    mutationFn: (d: MetricsDisplay) => api.post<MetricsDisplay>(`/metrics/displays/${d.id}/revoke`, {}),
    onSuccess: (d) => {
      toast(`Revoked ${d.name}. The screen stops at its next request.`);
      setRevoking(null);
      void qc.invalidateQueries({ queryKey: ['metrics', 'displays'] });
    },
  });

  if (!canOperate) {
    return <EmptyState title="Displays are for operators">A display is paired, edited and revoked by an operator of the clusters it shows. Ask an admin for the operator role to manage displays.</EmptyState>;
  }
  const items = list.data?.items ?? [];
  return (
    <div className="stack">
      <section className="card" aria-labelledby="dp-list">
        <div className="card-head">
          <h2 id="dp-list">Displays</h2>
        </div>
        {list.isError ? (
          <ErrorState what="displays" error={list.error} onRetry={() => void list.refetch()} />
        ) : list.data && items.length === 0 ? (
          <EmptyState title="No displays yet">
            A display shows a playlist of dashboards on a screen in a room, such as a NOC wall or a team’s TV. Create one, open /display on the screen and type the code it shows here.
          </EmptyState>
        ) : (
          <div className="table-wrap">
            <table className="t" aria-label="Displays">
              <thead>
                <tr>
                  <th>Display</th>
                  <th>Playlist</th>
                  <th>Paired</th>
                  <th>Last seen</th>
                  <th>Status</th>
                  <th aria-label="Actions" />
                </tr>
              </thead>
              <tbody>
                {items.map((d) => (
                  <tr key={d.id}>
                    <td>
                      <b>{d.name}</b>
                      <div className="muted small mono">{d.scope}</div>
                    </td>
                    <td className="wrap dp-playlist-cell">
                      {playlistText(d, titles)}
                      <div className="muted small">{d.playlist.length > 1 ? `${d.rotation_seconds} s per screen` : '—'}</div>
                    </td>
                    <td>{d.paired_at ? `${shortDate(d.paired_at)} by ${d.paired_by_name ?? 'someone'}` : '—'}</td>
                    <td className="mono small">{d.last_seen_at ? `${d.last_seen_ip ?? ''} · ${age(d.last_seen_at, now)} ago` : 'never'}</td>
                    <td>
                      <StatusBadge d={d} now={now} />
                    </td>
                    <td className="end">
                      {d.can_manage && (
                        <>
                          <button type="button" className="btn sm" onClick={() => open(d.id)} aria-label={`Edit ${d.name}`}>
                            Edit
                          </button>
                          {d.status !== 'revoked' && d.status !== 'not_paired' && (
                            <button type="button" className="btn sm danger" onClick={() => setRevoking(d)} aria-label={`Revoke ${d.name}`}>
                              Revoke
                            </button>
                          )}
                        </>
                      )}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </section>
      <section className="card" aria-labelledby="dp-safe">
        <div className="card-head">
          <h2 id="dp-safe">How displays are kept safe</h2>
        </div>
        <dl className="dp-safe">
          <div>
            <dt>A token per screen</dt>
            <dd>Kept hashed on the server and bound to its pairing; never a person’s session.</dd>
          </div>
          <div>
            <dt>Read-only and narrow</dt>
            <dd>Only the playlist’s dashboards, on the clusters it may show. No Explore, no Vaults, no settings.</dd>
          </div>
          <div>
            <dt>Visible</dt>
            <dd>Pairing, renewal, revoke and offline for more than 24 h go to the activity log and the channels that get access changes.</dd>
          </div>
          <div>
            <dt>Limited</dt>
            <dd>An optional IP allowlist; 90 days unless renewed; it stops when its owner loses the operator role on its clusters.</dd>
          </div>
        </dl>
      </section>
      {search.display && <DisplayEditor id={search.display} onClose={() => open(undefined)} onCreated={(id) => open(id)} />}
      {revoking && (
        <Modal open onClose={() => setRevoking(null)} title={`Revoke ${revoking.name}?`} description="The screen stops at its next request and shows a pairing code again. Pair it again to show the playlist." danger size="narrow">
          <FormError error={revoke.error} />
          <div className="end">
            <button type="button" className="btn" onClick={() => setRevoking(null)}>
              Cancel
            </button>
            <button type="button" className="btn danger" disabled={revoke.isPending} onClick={() => revoke.mutate(revoking)}>
              Revoke
            </button>
          </div>
        </Modal>
      )}
    </div>
  );
}

function emptyInput(): MetricsDisplayInput {
  return { name: '', rotation_seconds: 30, scope: '', ip_allowlist: [], playlist: [{ dashboard: 'war-room', range: '1h' }] };
}

function toInput(d: MetricsDisplay): MetricsDisplayInput {
  return { name: d.name, rotation_seconds: d.rotation_seconds, scope: d.scope, ip_allowlist: d.ip_allowlist, playlist: d.playlist.map((it) => ({ ...it })) };
}

/** The editor: new (id "new") or an existing display, with its pairing, renewal and delete. */
function DisplayEditor({ id, onClose, onCreated }: { id: string; onClose: () => void; onCreated: (id: string) => void }) {
  const isNew = id === 'new';
  const qc = useQueryClient();
  const toast = useToast();
  const existing = useQuery({ queryKey: ['metrics', 'displays', id], queryFn: () => api.get<MetricsDisplay>(`/metrics/displays/${id}`), enabled: !isNew });
  const d = existing.data;
  if (!isNew && !d) {
    return (
      <Modal open onClose={onClose} title="Display">
        {existing.isError ? <ErrorState what="this display" error={existing.error} /> : <p className="muted">Loading…</p>}
      </Modal>
    );
  }
  const done = (msg: string) => {
    toast(msg);
    void qc.invalidateQueries({ queryKey: ['metrics', 'displays'] });
  };
  return (
    <Modal open onClose={onClose} title={isNew ? 'New display' : d!.name} description={isNew ? 'A screen that shows a playlist of dashboards, read-only, without anyone signed in.' : undefined} size="wide" closeOnBackdrop={false}>
      <EditorForm
        key={id}
        initial={d ? toInput(d) : emptyInput()}
        isNew={isNew}
        onSaved={(saved) => {
          done(isNew ? `Created ${saved.name}. Pair it with the code its screen shows.` : `Saved ${saved.name}.`);
          if (isNew) onCreated(saved.id);
        }}
        id={id}
      />
      {d && <Pairing d={d} onPaired={() => done(`Paired ${d.name}. The screen shows its playlist within a few seconds.`)} />}
      {d && <Lifecycle d={d} onDone={done} onDeleted={onClose} />}
    </Modal>
  );
}

function EditorForm({ initial, isNew, id, onSaved }: { initial: MetricsDisplayInput; isNew: boolean; id: string; onSaved: (d: MetricsDisplay) => void }) {
  const [v, setV] = useState<MetricsDisplayInput>(initial);
  const [allow, setAllow] = useState(initial.ip_allowlist.join('\n'));
  const dashboards = useDashboards();
  const clusters = useMetricsClusters();
  const save = useMutation({
    mutationFn: () => {
      const body: MetricsDisplayInput = {
        ...v,
        ip_allowlist: allow
          .split(/[\s,]+/)
          .map((s) => s.trim())
          .filter(Boolean),
      };
      return isNew ? api.post<MetricsDisplay>('/metrics/displays', body) : api.put<MetricsDisplay>(`/metrics/displays/${id}`, body);
    },
    onSuccess: onSaved,
  });
  const err = (k: string) => fieldError(save.error, k);
  const defs = dashboards.data?.items ?? [];
  const layoutOf = (dash: string) => defs.find((x) => x.id === dash)?.layout;
  const setItem = (i: number, patch: Partial<MetricsPlaylistItem>) => setV({ ...v, playlist: v.playlist.map((it, j) => (j === i ? { ...it, ...patch } : it)) });
  // The playlist's dashboards with their variables, as the dashboard page reads them.
  const full = useQueries({
    queries: [...new Set(v.playlist.map((it) => it.dashboard))].map((dash) => ({
      queryKey: ['metrics', 'dashboard', dash],
      queryFn: () => api.get<MetricsDashboard>(`/metrics/dashboards/${dash}`),
    })),
  });
  const defOf = (dash: string) => full.find((q) => q.data?.id === dash)?.data;
  // A variable without All has no value until one is chosen: every panel of the screen would say so.
  const missingOf = (it: MetricsPlaylistItem) => {
    const d = defOf(it.dashboard);
    return d && d.layout !== 'tv' ? (d.variables ?? []).filter((x) => !x.all && !it.variables?.[x.name]?.length) : [];
  };
  const [tried, setTried] = useState(false);
  return (
    <form
      className="stack-sm"
      style={{ gap: 16 }}
      onSubmit={(e) => {
        e.preventDefault();
        setTried(true);
        if (v.playlist.some((it) => missingOf(it).length > 0)) return;
        save.mutate();
      }}
    >
      <div className="dp-grid2">
        <Field label="Name" htmlFor="dp-name" error={err('name')}>
          <input className="in" {...aria('dp-name', err('name'))} value={v.name} maxLength={80} onChange={(e) => setV({ ...v, name: e.target.value })} placeholder="NOC wall" />
        </Field>
        <Field label="Rotation" htmlFor="dp-rotation" error={err('rotation_seconds')}>
          <Select id="dp-rotation" value={String(v.rotation_seconds)} onChange={(x) => setV({ ...v, rotation_seconds: Number(x) })} options={ROTATIONS.map((s) => ({ value: String(s), label: `Every ${s < 60 ? `${s} s` : `${s / 60} min`}` }))} />
        </Field>
      </div>
      <fieldset className="dp-playlist">
        <legend className="lbl">Playlist</legend>
        {v.playlist.map((it, i) => {
          const tv = layoutOf(it.dashboard) === 'tv';
          const def = defOf(it.dashboard);
          const missing = tried ? missingOf(it) : [];
          const e = err(`playlist.${i}`) ?? (missing.length ? `Choose ${missing.map((x) => (x.label || x.name).toLowerCase()).join(' and ')}.` : undefined);
          // The item's values, with All where a variable offers it and none was chosen.
          const vars: Record<string, string[]> = {};
          for (const x of def?.variables ?? []) {
            if (it.variables?.[x.name]?.length) vars[x.name] = it.variables[x.name];
            else if (x.all) vars[x.name] = [ALL];
          }
          const setVar = (name: string, value: string) => {
            const next = { ...it.variables };
            if (value === ALL) delete next[name];
            else next[name] = [value];
            setItem(i, { variables: Object.keys(next).length ? next : undefined });
          };
          return (
            <div key={i} className="dp-item" role="group" aria-label={`Playlist item ${i + 1}`}>
              <span className="dp-num">{i + 1}</span>
              <Select
                aria-label={`Dashboard ${i + 1}`}
                value={it.dashboard}
                onChange={(x) => setItem(i, { dashboard: x, cluster: layoutOf(x) === 'tv' ? undefined : it.cluster, variables: undefined, range: layoutOf(x) === 'tv' ? '1h' : (it.range ?? '6h') })}
                options={defs.map((x) => ({ value: x.id, label: x.title }))}
                searchable
              />
              {tv ? (
                <span className="muted small">every cluster it may show</span>
              ) : (
                <Select
                  aria-label={`Cluster ${i + 1}`}
                  mono
                  value={it.cluster ?? ''}
                  onChange={(x) => setItem(i, { cluster: x, variables: undefined })}
                  placeholder="Cluster"
                  options={(clusters.data?.items ?? []).map((c) => ({ value: c.cluster_id, label: c.cluster_name, hint: c.usable ? undefined : 'no Prometheus Olympos can read' }))}
                  searchable
                />
              )}
              <Select aria-label={`Range ${i + 1}`} value={it.range ?? '6h'} onChange={(x) => setItem(i, { range: x as MetricsPlaylistItem['range'] })} options={RANGES.map((r) => ({ value: r, label: `Last ${r}` }))} />
              <button type="button" className="btn sm" aria-label={`Remove dashboard ${i + 1}`} disabled={v.playlist.length === 1} onClick={() => setV({ ...v, playlist: v.playlist.filter((_, j) => j !== i) })}>
                Remove
              </button>
              {!tv && def && it.cluster && (def.variables ?? []).length > 0 && (
                <div className="mvars dp-vars">
                  {(def.variables ?? []).map((x) => (
                    <VariablePicker
                      key={x.name}
                      idPrefix={`dp-${i}-var`}
                      d={def}
                      name={x.name}
                      label={x.label}
                      all={x.all}
                      scope={{ cluster: it.cluster!, from: `now-${it.range ?? '6h'}`, to: 'now', vars }}
                      value={vars[x.name]?.[0] ?? ''}
                      onChange={(value) => setVar(x.name, value)}
                    />
                  ))}
                </div>
              )}
              {e && (
                <div className="field-error dp-err" role="alert">
                  {e}
                </div>
              )}
            </div>
          );
        })}
        {err('playlist') && (
          <div className="field-error" role="alert">
            {err('playlist')}
          </div>
        )}
        <button type="button" className="btn sm" disabled={v.playlist.length >= 20} onClick={() => setV({ ...v, playlist: [...v.playlist, { dashboard: 'k8s-cluster', range: '6h' }] })}>
          Add a dashboard
        </button>
      </fieldset>
      <div className="dp-grid2">
        <Field label="Clusters it may show" htmlFor="dp-scope" error={err('scope')} hint="A label selector, as in a grant: all, env=prod. Within your operator grant.">
          <input className="in mono" {...aria('dp-scope', err('scope'), true)} value={v.scope} onChange={(e) => setV({ ...v, scope: e.target.value })} placeholder="env=prod" />
        </Field>
        <Field label="IP allowlist (optional)" htmlFor="dp-allow" error={err('ip_allowlist')} hint="Addresses or CIDR ranges the screen may connect from, one per line. Empty: any.">
          <textarea className="in mono" rows={2} {...aria('dp-allow', err('ip_allowlist'), true)} value={allow} onChange={(e) => setAllow(e.target.value)} placeholder="10.20.30.0/24" />
        </Field>
      </div>
      <FormError error={save.error} />
      <div className="end">
        <button type="submit" className="btn pri" disabled={save.isPending}>
          {isNew ? 'Create display' : 'Save'}
        </button>
      </div>
    </form>
  );
}

/** Pairing: the code the screen at /display shows, typed here within 10 minutes. */
function Pairing({ d, onPaired }: { d: MetricsDisplay; onPaired: () => void }) {
  const [code, setCode] = useState('');
  const qc = useQueryClient();
  const pair = useMutation({
    mutationFn: () => request<MetricsDisplay>(`/metrics/displays/${d.id}/pair`, { method: 'POST', body: { code } }),
    onSuccess: (x) => {
      setCode('');
      qc.setQueryData(['metrics', 'displays', d.id], x);
      onPaired();
    },
  });
  const suspended = d.revoked_reason === 'owner_access';
  return (
    <section className="dp-pair" aria-labelledby="dp-pair-h">
      <h3 id="dp-pair-h">{d.paired_at && d.status !== 'revoked' ? 'Pair a screen again' : 'Pair the screen'}</h3>
      <p className="muted small">
        On the screen, open <span className="mono">{window.location.origin}/display</span>. It shows a code. Type it here within 10 minutes. The screen then gets its own read-only token: it sees only this playlist on these clusters, works without anyone signed in, expires in 90 days unless renewed, and can be revoked here at any time.
        {d.paired_at && d.status !== 'revoked' && ' Pairing again ends the token of the screen paired before.'}
      </p>
      {suspended && <div className="note warn">This display stopped because its owner no longer holds the operator role on its clusters. An admin pairs it again and becomes its owner.</div>}
      <form
        className="dp-pair-row"
        onSubmit={(e) => {
          e.preventDefault();
          pair.mutate();
        }}
      >
        <Field label="Code shown on the screen" htmlFor="dp-code" error={fieldError(pair.error, 'code')}>
          <input className="in mono dp-code" {...aria('dp-code', fieldError(pair.error, 'code'))} value={code} maxLength={8} autoComplete="off" spellCheck={false} placeholder="K7Q-4MX" onChange={(e) => setCode(e.target.value.toUpperCase())} />
        </Field>
        <button type="submit" className="btn" disabled={pair.isPending || code.replace(/[-\s]/g, '').length !== 6}>
          Pair display
        </button>
      </form>
      {pair.error && !fieldError(pair.error, 'code') ? <FormError error={pair.error} /> : null}
    </section>
  );
}

/** Renewal (a paired display, by hand) and delete. */
function Lifecycle({ d, onDone, onDeleted }: { d: MetricsDisplay; onDone: (msg: string) => void; onDeleted: () => void }) {
  const qc = useQueryClient();
  const [deleting, setDeleting] = useState(false);
  const renew = useMutation({
    mutationFn: () => api.post<MetricsDisplay>(`/metrics/displays/${d.id}/renew`, {}),
    onSuccess: (x) => {
      qc.setQueryData(['metrics', 'displays', d.id], x);
      onDone(`Renewed ${d.name} for 90 days.`);
    },
  });
  const del = useMutation({
    mutationFn: () => api.del(`/metrics/displays/${d.id}`),
    onSuccess: () => {
      onDone(`Deleted ${d.name}.`);
      onDeleted();
    },
  });
  const renewable = d.paired_at && (d.status === 'online' || d.status === 'offline' || d.status === 'expired');
  return (
    <section className="dp-life" aria-label="Renewal and delete">
      <p className="muted small">
        {d.token_expires_at && renewable ? `The screen’s token expires on ${shortDate(d.token_expires_at)}; renew it for another 90 days.` : 'Deleting a display ends its screen’s token.'}
      </p>
      <FormError error={renew.error ?? del.error} />
      <div className="end">
        {renewable && (
          <button type="button" className="btn" disabled={renew.isPending} onClick={() => renew.mutate()}>
            Renew for 90 days
          </button>
        )}
        {deleting ? (
          <>
            <span className="small">Delete {d.name}?</span>
            <button type="button" className="btn" onClick={() => setDeleting(false)}>
              Keep it
            </button>
            <button type="button" className="btn danger" disabled={del.isPending} onClick={() => del.mutate()}>
              Delete
            </button>
          </>
        ) : (
          <button type="button" className="btn danger" onClick={() => setDeleting(true)}>
            Delete display
          </button>
        )}
      </div>
    </section>
  );
}
