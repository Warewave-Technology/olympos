// DEV-ONLY fixtures and handlers for Metrics displays (SPEC §23.8, docs/design/metrics-displays.html): the operators'
// list under /metrics/displays and the screens' API (/display/api/v1, answered here under /display). The displays,
// the waiting code and the paired screen live in localStorage, so that /display in one tab pairs with the Displays
// tab in another.
import type { MetricsDisplay, MetricsDisplayInput, MetricsDisplayMe, MetricsDashboard } from '../api/types';
import * as db from './db';
import type { MockReq, MockRes } from './handlers';
import { firingNow, mockDashboard, panelAnswer } from './metrics';

type Handler = (req: MockReq, params: Record<string, string>) => MockRes | Promise<MockRes>;

const KEY = 'olympos.mock.displays';
const CODE = 'olympos.mock.displayCode';
const TOKEN = 'olympos.mock.displayToken';
const ALPHABET = 'ABCDEFGHJKMNPQRSTUVWXYZ23456789';
const RANGES = ['1h', '3h', '6h', '12h', '24h', '7d'];
const ROTATIONS = [15, 30, 60, 120, 300];
const DAY = 86_400_000;
const at = (ms: number) => new Date(Date.now() - ms).toISOString();

function clusterId(name: string): string {
  return db.clusters.find((c) => c.name === name)?.id ?? '';
}

function seed(): MetricsDisplay[] {
  const prod = clusterId('prod-aks-weu-01');
  const me = db.me().principal;
  const base = { created_by: me.id, owner_id: me.id, owner_name: me.display_name, can_manage: true, revoked_at: null, revoked_reason: null, offline_since: null, ip_allowlist: [], created_at: at(30 * DAY), updated_at: at(2 * DAY) };
  return [
    {
      ...base,
      id: 'd-noc-wall',
      name: 'NOC wall',
      rotation_seconds: 30,
      scope: 'env=prod',
      playlist: [
        { dashboard: 'war-room', range: '1h' },
        { dashboard: 'k8s-cluster', cluster: prod, range: '6h' },
      ],
      cluster_names: { [prod]: 'prod-aks-weu-01' },
      status: 'online',
      paired_at: at(DAY),
      paired_by: me.id,
      paired_by_name: me.display_name,
      token_expires_at: new Date(Date.now() + 89 * DAY).toISOString(),
      last_seen_at: at(6_000),
      last_seen_ip: '10.20.30.41',
      ip_allowlist: ['10.20.30.0/24'],
    },
    {
      ...base,
      id: 'd-payments-tv',
      name: 'Payments team TV',
      rotation_seconds: 60,
      scope: 'team=core',
      playlist: [{ dashboard: 'k8s-cluster', cluster: prod, range: '3h' }],
      cluster_names: { [prod]: 'prod-aks-weu-01' },
      status: 'online',
      paired_at: at(80 * DAY),
      paired_by: 'b7d1e0c2-4f3a-4c55-8e21-0a9d6f3c2e11',
      paired_by_name: 'Can Demir',
      created_by: 'b7d1e0c2-4f3a-4c55-8e21-0a9d6f3c2e11',
      owner_id: 'b7d1e0c2-4f3a-4c55-8e21-0a9d6f3c2e11',
      owner_name: 'Can Demir',
      // 10 days and an hour: the list says 10 days however long the page stays open.
      token_expires_at: new Date(Date.now() + 10 * DAY + 3_600_000).toISOString(),
      last_seen_at: at(120_000),
      last_seen_ip: '10.20.31.7',
    },
    {
      ...base,
      id: 'd-office-lobby',
      name: 'Office lobby',
      rotation_seconds: 30,
      scope: 'env=prod',
      playlist: [{ dashboard: 'war-room', range: '1h' }],
      cluster_names: {},
      status: 'offline',
      paired_at: at(19 * DAY),
      paired_by: me.id,
      paired_by_name: me.display_name,
      token_expires_at: new Date(Date.now() + 71 * DAY).toISOString(),
      last_seen_at: at(17 * DAY),
      last_seen_ip: '10.20.40.12',
      offline_since: at(16 * DAY),
    },
  ];
}

function load(): MetricsDisplay[] {
  try {
    const raw = localStorage.getItem(KEY);
    if (raw) return JSON.parse(raw) as MetricsDisplay[];
  } catch {
    /* seed */
  }
  return seed();
}

function save(list: MetricsDisplay[]) {
  localStorage.setItem(KEY, JSON.stringify(list));
}

/** Clears the mock's displays, code and screen (tests). */
export function resetDisplays() {
  for (const k of [KEY, CODE, TOKEN]) localStorage.removeItem(k);
}

const invalid = (fields: Record<string, string>): MockRes => ({ status: 422, body: { error: 'Check the display.', fields } });

function check(input: MetricsDisplayInput): Record<string, string> {
  const errs: Record<string, string> = {};
  if (!input.name?.trim() || input.name.length > 80) errs.name = 'A name of 1 to 80 characters.';
  if (!ROTATIONS.includes(input.rotation_seconds)) errs.rotation_seconds = 'Every 15, 30, 60, 120 or 300 seconds.';
  const scope = (input.scope ?? '').trim();
  if (!scope) errs.scope = 'Not a label selector: empty; use "all".';
  if (!input.playlist?.length) errs.playlist = 'From 1 to 20 dashboards.';
  input.playlist?.forEach((it, i) => {
    const d = mockDashboard(it.dashboard);
    if (!d) errs[`playlist.${i}`] = 'Not a built-in dashboard.';
    else if (it.range && !RANGES.includes(it.range)) errs[`playlist.${i}`] = 'Choose a range: 1h, 3h, 6h, 12h, 24h or 7d.';
    else if (d.layout === 'tv' && it.cluster) errs[`playlist.${i}`] = 'The war room shows every cluster of the display’s scope; it takes no cluster.';
    else if (d.layout !== 'tv' && !it.cluster) errs[`playlist.${i}`] = 'Choose a cluster.';
    else if (it.cluster && scope !== 'all') {
      const c = db.clusters.find((x) => x.id === it.cluster);
      const [k, v] = scope.split('=');
      if (c && v !== undefined && c.labels?.[k.trim()] !== v.trim()) errs[`playlist.${i}`] = 'The cluster is outside the clusters this display may show.';
    }
  });
  for (const a of input.ip_allowlist ?? []) {
    if (!/^[0-9a-f.:]+(\/\d{1,3})?$/i.test(a.trim())) errs.ip_allowlist = `"${a}" is not an address or a CIDR range.`;
  }
  return errs;
}

function names(playlist: MetricsDisplayInput['playlist']): Record<string, string> {
  const out: Record<string, string> = {};
  for (const it of playlist) if (it.cluster) out[it.cluster] = db.clusters.find((c) => c.id === it.cluster)?.name ?? '';
  return out;
}

function find(id: string): [MetricsDisplay[], MetricsDisplay | undefined] {
  const list = load();
  return [list, list.find((d) => d.id === id)];
}

const notFound: MockRes = { status: 404, body: { error: 'not found' } };

interface WaitingCode {
  code: string;
  expires: number;
  display: string | null;
}

function waiting(): WaitingCode | null {
  try {
    return JSON.parse(localStorage.getItem(CODE) ?? 'null') as WaitingCode | null;
  } catch {
    return null;
  }
}

/** The screen's display, when its token is still good. */
function screen(): MetricsDisplay | undefined {
  const id = localStorage.getItem(TOKEN);
  const d = id ? load().find((x) => x.id === id) : undefined;
  if (!d || d.revoked_at || d.status === 'revoked' || (d.token_expires_at && Date.parse(d.token_expires_at) < Date.now())) return undefined;
  return d;
}

const unpaired: MockRes = { status: 401, body: { error: 'This display is not paired, or it was revoked.' } };

export const displayRoutes: [string, string, Handler][] = [
  ['GET', '/metrics/displays', () => ({ status: 200, body: { items: load() } })],
  [
    'POST',
    '/metrics/displays',
    (req) => {
      const input = req.body as MetricsDisplayInput;
      const errs = check(input);
      if (Object.keys(errs).length) return invalid(errs);
      const me = db.me().principal;
      const d: MetricsDisplay = {
        ...input,
        playlist: input.playlist.map((it) => ({ ...it, range: it.range ?? '6h' })),
        id: `d-${Math.random().toString(36).slice(2, 10)}`,
        created_by: me.id,
        owner_id: me.id,
        owner_name: me.display_name,
        can_manage: true,
        status: 'not_paired',
        paired_at: null,
        paired_by: null,
        paired_by_name: null,
        token_expires_at: null,
        last_seen_at: null,
        last_seen_ip: null,
        offline_since: null,
        revoked_at: null,
        revoked_reason: null,
        cluster_names: names(input.playlist),
        created_at: new Date().toISOString(),
        updated_at: new Date().toISOString(),
      };
      save([...load(), d]);
      return { status: 201, body: d };
    },
  ],
  ['GET', '/metrics/displays/:id', (_req, p) => find(p.id)[1] ? { status: 200, body: find(p.id)[1] } : notFound],
  [
    'PUT',
    '/metrics/displays/:id',
    (req, p) => {
      const [list, d] = find(p.id);
      if (!d) return notFound;
      const input = req.body as MetricsDisplayInput;
      const errs = check(input);
      if (Object.keys(errs).length) return invalid(errs);
      Object.assign(d, input, { cluster_names: names(input.playlist), updated_at: new Date().toISOString() });
      save(list);
      return { status: 200, body: d };
    },
  ],
  [
    'DELETE',
    '/metrics/displays/:id',
    (_req, p) => {
      const [list, d] = find(p.id);
      if (!d) return notFound;
      save(list.filter((x) => x.id !== p.id));
      return { status: 204 };
    },
  ],
  [
    'POST',
    '/metrics/displays/:id/pair',
    (req, p) => {
      const [list, d] = find(p.id);
      if (!d) return notFound;
      const typed = String((req.body as { code?: string })?.code ?? '')
        .toUpperCase()
        .replace(/[-\s]/g, '');
      const w = waiting();
      if (!w || w.display || w.expires < Date.now() || w.code !== typed) {
        return { status: 422, body: { error: 'No screen is waiting with this code.', fields: { code: 'No screen is waiting with this code. Check it on the screen; a code lasts 10 minutes.' } } };
      }
      localStorage.setItem(CODE, JSON.stringify({ ...w, display: d.id }));
      const me = db.me().principal;
      Object.assign(d, { status: 'pairing', paired_at: new Date().toISOString(), paired_by: me.id, paired_by_name: me.display_name, owner_id: me.id, owner_name: me.display_name, revoked_at: null, revoked_reason: null, offline_since: null, last_seen_at: null, last_seen_ip: null });
      save(list);
      return { status: 200, body: d };
    },
  ],
  [
    'POST',
    '/metrics/displays/:id/renew',
    (_req, p) => {
      const [list, d] = find(p.id);
      if (!d) return notFound;
      if (d.status === 'revoked' || !d.paired_at) return { status: 409, body: { error: 'Only a paired display is renewed; pair this one instead.' } };
      d.token_expires_at = new Date(Date.now() + 90 * DAY).toISOString();
      if (d.status === 'expired') d.status = 'offline';
      save(list);
      return { status: 200, body: d };
    },
  ],
  [
    'POST',
    '/metrics/displays/:id/revoke',
    (_req, p) => {
      const [list, d] = find(p.id);
      if (!d) return notFound;
      Object.assign(d, { status: 'revoked', revoked_at: new Date().toISOString(), revoked_reason: 'operator' });
      save(list);
      return { status: 200, body: d };
    },
  ],

  // The screens' API.
  [
    'POST',
    '/display/pair',
    () => {
      let code = '';
      for (let i = 0; i < 6; i++) code += ALPHABET[Math.floor(Math.random() * ALPHABET.length)];
      const expires = Date.now() + 10 * 60_000;
      localStorage.setItem(CODE, JSON.stringify({ code, expires, display: null } satisfies WaitingCode));
      return { status: 201, body: { code: `${code.slice(0, 3)}-${code.slice(3)}`, expires_at: new Date(expires).toISOString() } };
    },
  ],
  [
    'GET',
    '/display/pair',
    () => {
      const w = waiting();
      if (!w) return { status: 404, body: { state: 'unknown' } };
      if (w.display) {
        localStorage.removeItem(CODE);
        localStorage.setItem(TOKEN, w.display);
        const [list, d] = find(w.display);
        if (d) {
          Object.assign(d, { status: 'online', token_expires_at: new Date(Date.now() + 90 * DAY).toISOString(), last_seen_at: new Date().toISOString(), last_seen_ip: '10.20.30.99' });
          save(list);
        }
        return { status: 200, body: { state: 'paired' } };
      }
      if (w.expires < Date.now()) return { status: 410, body: { state: 'expired' } };
      return { status: 200, body: { state: 'waiting' } };
    },
  ],
  [
    'GET',
    '/display/me',
    () => {
      const d = screen();
      if (!d) return unpaired;
      const dashboards: Record<string, MetricsDashboard> = {};
      for (const it of d.playlist) {
        const def = mockDashboard(it.dashboard);
        if (def) dashboards[def.id] = def;
      }
      const body: MetricsDisplayMe = {
        id: d.id,
        name: d.name,
        rotation_seconds: d.rotation_seconds,
        expires_at: d.token_expires_at ?? '',
        playlist: d.playlist.map((it) => ({ ...it, cluster_name: it.cluster ? d.cluster_names[it.cluster] : undefined })),
        dashboards,
      };
      return { status: 200, body };
    },
  ],
  [
    'GET',
    '/display/screens/:i/panels/:p',
    (req, p) => {
      const d = screen();
      if (!d) return unpaired;
      const it = d.playlist[Number(p.i)];
      if (!it || [...req.query.keys()].length) return { status: 403, body: { error: 'Not on this display’s playlist.' } };
      return panelAnswer(it.dashboard, p.p, it.cluster ?? '', `now-${it.range ?? '6h'}`);
    },
  ],
  ['GET', '/display/firing', () => (screen() ? { status: 200, body: firingNow() } : unpaired)],
];
