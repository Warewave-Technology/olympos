// DEV-ONLY fixtures and handlers for Settings › Restore runners (docs/design/restore-tests.html).
import type { RestoreRunner, RunnerImage } from '../api/types';
import * as db from './db';
import type { MockReq, MockRes } from './handlers';

type Handler = (req: MockReq, params: Record<string, string>) => MockRes | Promise<MockRes>;
const ok = (body: unknown, status = 200): MockRes => ({ status, body });
const notFound = (): MockRes => ({ status: 404, body: { error: 'not found' } });
const invalid = (error: string, fields: Record<string, string>): MockRes => ({ status: 422, body: { error, fields } });
const forbidden = (): MockRes => ({ status: 403, body: { error: 'your role does not allow this action' } });
const GiB = 1024 ** 3;
const at = (ms: number) => new Date(Date.now() - ms).toISOString();
const ahead = (ms: number) => new Date(Date.now() + ms).toISOString();

function runner(name: string, status: RestoreRunner['status'], o: Partial<RestoreRunner> = {}): RestoreRunner {
  return {
    id: db.stableId('runner-' + name),
    name,
    status,
    source_cidr: null,
    cap_disk_bytes: null,
    cap_memory_bytes: null,
    version: '',
    docker_version: '',
    arch: '',
    docker_userns: false,
    quota_ok: false,
    cpus: null,
    memory_bytes: null,
    free_disk_bytes: null,
    last_seen_at: null,
    last_peer: '',
    cert_expires_at: null,
    token_expires_at: null,
    created_at: at(3 * 86400000),
    running: 0,
    pending_cleanups: [],
    ...o,
  };
}

const connected = { version: '0.7.0', docker_version: '28.3', arch: 'amd64', docker_userns: true, quota_ok: true, cpus: 8, memory_bytes: 32 * GiB };

export const runners: RestoreRunner[] = [
  runner('runner-weu-1', 'online', { ...connected, free_disk_bytes: 412 * GiB, last_seen_at: at(12_000), last_peer: '10.20.4.7', running: 1 }),
  runner('runner-weu-2', 'offline', { ...connected, last_seen_at: at(2 * 3600_000), last_peer: '10.20.4.8', pending_cleanups: [{ run_id: 'c1b2f6a0-6f0e-4c55-9d2a-7a3e1c0f9b11', job_id: '', target_service: 'billing-pg', scheduled_for: at(5 * 3600_000), created_at: at(5 * 3600_000) }] }),
  runner('runner-weu-3', 'pending', { token_expires_at: ahead(40 * 60_000) }),
];

export const images: RunnerImage[] = [
  { engine: 'postgresql', line: '16', image: 'postgres@sha256:' + '4b1c'.repeat(16), label: 'official', source: 'olympos' },
  { engine: 'postgresql', line: '17', image: 'postgres@sha256:' + '8d2a'.repeat(16), label: 'official', source: 'olympos' },
  { engine: 'clickhouse', line: '24.8', image: 'clickhouse/clickhouse-server@sha256:' + 'a6f0'.repeat(16), label: 'official', source: 'olympos' },
  { engine: 'clickhouse', line: '25.8', image: 'clickhouse/clickhouse-server@sha256:' + 'c93e'.repeat(16), label: 'official', source: 'olympos' },
  { id: db.stableId('image-pg16-postgis'), engine: 'postgresql', line: '16', image: 'registry.contoso.com/pg16-postgis@sha256:' + '2e44'.repeat(16), label: 'PostGIS 3.5, tr_TR.UTF-8', source: 'admin' },
];

const NAME_RE = /^[a-z0-9]([-a-z0-9]{0,61}[a-z0-9])?$/;
const DIGEST_RE = /^[a-z0-9./:_-]+@sha256:[0-9a-f]{64}$/;
const command = (token: string) =>
  `apt install ./olympos-runner_0.7.0-1_amd64.deb\nsudo -u olympos-runner olympos-runner enroll --server olympos.contoso.com:8443 \\\n  --ca LS0tLS1CRUdJTiBDRVJUSUZJQ0FURS0tLS0t <<< '${token}'`;
const install = (r: RestoreRunner, status = 201) => ok({ runner: r, command: command('olyr_9F2cX1aQ7mT3vLk0'), expires_at: r.token_expires_at }, status);

const guard = (h: Handler): Handler => (r, p) => (db.me().permissions.admin_global ? h(r, p) : forbidden());

export const restoreRunnerRoutes: [string, string, Handler][] = [
  ['GET', '/restore-runners', guard(() => ok({ items: runners }))],
  [
    'POST',
    '/restore-runners',
    guard((r) => {
      const name = String(r.body?.name ?? '');
      if (!NAME_RE.test(name)) return invalid('invalid runner', { name: 'Use lowercase letters, digits and dashes.' });
      if (runners.some((x) => x.name === name)) return invalid('invalid runner', { name: 'A runner with this name already exists.' });
      const n = runner(name, 'pending', { id: db.uuid(), token_expires_at: ahead(3600_000), created_at: new Date().toISOString() });
      runners.push(n);
      db.record('restore_runner.created', 'restore_runner', n.name, 'runner added');
      return install(n);
    }),
  ],
  [
    'POST',
    '/restore-runners/:id/token',
    guard((_r, p) => {
      const x = runners.find((y) => y.id === p.id);
      if (!x) return notFound();
      if (x.status !== 'pending') return { status: 409, body: { error: 'only a pending runner has an install token' } };
      x.token_expires_at = ahead(3600_000);
      return install(x, 200);
    }),
  ],
  [
    'POST',
    '/restore-runners/:id/revoke',
    guard((_r, p) => {
      const x = runners.find((y) => y.id === p.id);
      if (!x) return notFound();
      x.status = 'revoked';
      db.record('restore_runner.revoked', 'restore_runner', x.name, 'runner revoked');
      return ok(x);
    }),
  ],
  [
    'DELETE',
    '/restore-runners/:id',
    guard((_r, p) => {
      const i = runners.findIndex((y) => y.id === p.id);
      if (i < 0) return notFound();
      if (runners[i].status !== 'revoked') return { status: 409, body: { error: 'revoke the runner before deleting it' } };
      runners.splice(i, 1);
      return { status: 204 };
    }),
  ],
  ['GET', '/restore-runners/images', guard(() => ok({ items: images }))],
  [
    'POST',
    '/restore-runners/images',
    guard((r) => {
      const b = r.body ?? {};
      const fields: Record<string, string> = {};
      if (b.engine !== 'postgresql' && b.engine !== 'clickhouse') fields.engine = 'Use postgresql or clickhouse.';
      else if (b.engine === 'postgresql' && !/^[1-9][0-9]{0,2}$/.test(b.line ?? '')) fields.line = 'Use the major version, for example 16.';
      else if (b.engine === 'clickhouse' && !/^[1-9][0-9]{0,2}\.[0-9]{1,2}$/.test(b.line ?? '')) fields.line = 'Use the release line, for example 25.8.';
      if (!DIGEST_RE.test(b.image ?? '')) fields.image = 'Pin the image by digest: <repository>@sha256:<64 hex digits>.';
      if (Object.keys(fields).length) return invalid('invalid image', fields);
      const im: RunnerImage = { id: db.uuid(), engine: b.engine, line: b.line, image: b.image, label: b.label ?? '', source: 'admin' };
      images.push(im);
      return ok(im, 201);
    }),
  ],
  [
    'DELETE',
    '/restore-runners/images/:id',
    guard((_r, p) => {
      const i = images.findIndex((y) => y.id === p.id);
      if (i < 0) return notFound();
      images.splice(i, 1);
      return { status: 204 };
    }),
  ],
];
