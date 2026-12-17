import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { ApiError, BUSY_RETRIES, api, buildUrl, loginUrl, nav, readCookie, request, serverBusy } from '../api/client';

function jsonResponse(status: number, body?: unknown) {
  return new Response(body === undefined ? null : JSON.stringify(body), { status, headers: { 'Content-Type': 'application/json' } });
}

describe('fetch wrapper', () => {
  let fetchMock: ReturnType<typeof vi.fn>;
  beforeEach(() => {
    fetchMock = vi.fn();
    vi.stubGlobal('fetch', fetchMock);
    document.cookie = 'olympos_csrf=tok-123; path=/';
    nav.reset();
  });
  afterEach(() => {
    vi.unstubAllGlobals();
    vi.restoreAllMocks();
    document.cookie = 'olympos_csrf=; expires=Thu, 01 Jan 1970 00:00:00 GMT; path=/';
  });

  it('reads the CSRF cookie', () => {
    expect(readCookie('olympos_csrf', 'a=1; olympos_csrf=abc%3D; b=2')).toBe('abc=');
    expect(readCookie('missing', 'a=1')).toBe('');
  });

  it('sends X-CSRF-Token on state-changing requests, same-origin credentials', async () => {
    fetchMock.mockResolvedValue(jsonResponse(201, { ok: true }));
    await api.post('/grants', { object_id: 'x' });
    const [url, init] = fetchMock.mock.calls[0];
    expect(url).toBe('/api/v1/grants');
    expect(init.method).toBe('POST');
    expect(init.credentials).toBe('same-origin');
    expect(init.headers['X-CSRF-Token']).toBe('tok-123');
    expect(init.headers['Content-Type']).toBe('application/json');
    expect(JSON.parse(init.body)).toEqual({ object_id: 'x' });
  });

  it.each(['PATCH', 'PUT', 'DELETE'] as const)('sends the CSRF header on %s', async (method) => {
    fetchMock.mockResolvedValue(jsonResponse(204));
    await request('/clusters/1', { method, body: method === 'DELETE' ? undefined : {} });
    expect(fetchMock.mock.calls[0][1].headers['X-CSRF-Token']).toBe('tok-123');
  });

  it('does not send the CSRF header on GET', async () => {
    fetchMock.mockResolvedValue(jsonResponse(200, { items: [] }));
    await api.get('/clusters', { status: 'online', empty: '' });
    const [url, init] = fetchMock.mock.calls[0];
    expect(url).toBe('/api/v1/clusters?status=online');
    expect(init.headers['X-CSRF-Token']).toBeUndefined();
    expect(init.credentials).toBe('same-origin');
  });

  it('redirects to /login with return_to on 401', async () => {
    const spy = vi.spyOn(nav, 'toLogin').mockImplementation(() => {});
    window.history.pushState({}, '', '/vaults?vault=abc');
    fetchMock.mockResolvedValue(jsonResponse(401, { error: 'session expired' }));
    await expect(api.get('/vaults')).rejects.toMatchObject({ status: 401 });
    expect(spy).toHaveBeenCalledWith('/vaults?vault=abc');
    expect(loginUrl('/vaults?vault=abc')).toBe('/login?return_to=%2Fvaults%3Fvault%3Dabc');
  });

  it('does not redirect when noRedirect is set', async () => {
    const spy = vi.spyOn(nav, 'toLogin').mockImplementation(() => {});
    fetchMock.mockResolvedValue(jsonResponse(401, { error: 'not signed in' }));
    await expect(request('/me', { noRedirect: true })).rejects.toBeInstanceOf(ApiError);
    expect(spy).not.toHaveBeenCalled();
  });

  it('never builds an off-site return_to', () => {
    expect(loginUrl('//evil.example/x')).toBe('/login?return_to=%2F');
    expect(loginUrl('https://evil.example')).toBe('/login?return_to=%2F');
    expect(loginUrl('/login?x=1')).toBe('/login?return_to=%2F');
  });

  it('surfaces {error, fields} as ApiError', async () => {
    fetchMock.mockResolvedValue(jsonResponse(422, { error: 'invalid grant', fields: { roles: 'Select at least one role.' } }));
    const err = (await api.post('/grants', {}).catch((e) => e)) as ApiError;
    expect(err).toBeInstanceOf(ApiError);
    expect(err.status).toBe(422);
    expect(err.message).toBe('invalid grant');
    expect(err.fields.roles).toBe('Select at least one role.');
  });

  it('tries a GET again after Retry-After while the server is busy, and says it is waiting', async () => {
    vi.useFakeTimers();
    try {
      const busyResponse = () =>
        new Response(JSON.stringify({ error: 'Olympos is reading other large NATS snapshots; try again in a few seconds.' }), {
          status: 503,
          headers: { 'Content-Type': 'application/json', 'Retry-After': '2' },
        });
      fetchMock.mockResolvedValueOnce(busyResponse()).mockResolvedValueOnce(jsonResponse(200, { items: [1] }));
      const p = api.get<{ items: number[] }>('/queues/clusters');
      await vi.advanceTimersByTimeAsync(0);
      expect(serverBusy.get()).toBe(true);
      await vi.advanceTimersByTimeAsync(1999);
      expect(fetchMock).toHaveBeenCalledTimes(1);
      await vi.advanceTimersByTimeAsync(1);
      await expect(p).resolves.toEqual({ items: [1] });
      expect(fetchMock).toHaveBeenCalledTimes(2);
      expect(serverBusy.get()).toBe(false);

      // Still busy after every retry: a busy ApiError, not a failure.
      fetchMock.mockReset();
      fetchMock.mockImplementation(async () => busyResponse());
      const q = api.get('/queues/clusters').catch((e: unknown) => e);
      await vi.advanceTimersByTimeAsync(2000 * BUSY_RETRIES);
      const err = (await q) as ApiError;
      expect(err).toBeInstanceOf(ApiError);
      expect(err.isBusy).toBe(true);
      expect(err.retryAfter).toBe(2);
      expect(fetchMock).toHaveBeenCalledTimes(BUSY_RETRIES + 1);
      expect(serverBusy.get()).toBe(false);

      // A write is never repeated, and a 503 without Retry-After is a failure.
      fetchMock.mockReset();
      fetchMock.mockImplementation(async () => busyResponse());
      await expect(api.post('/queues/clusters/x/subject-lookup', {})).rejects.toMatchObject({ status: 503 });
      expect(fetchMock).toHaveBeenCalledTimes(1);
      fetchMock.mockReset();
      fetchMock.mockResolvedValue(jsonResponse(503, { error: 'down' }));
      const e = (await api.get('/queues/clusters').catch((x: unknown) => x)) as ApiError;
      expect(e.isBusy).toBe(false);
      expect(fetchMock).toHaveBeenCalledTimes(1);
    } finally {
      vi.useRealTimers();
    }
  });

  it('gives a readable message when the server is unreachable', async () => {
    fetchMock.mockRejectedValue(new TypeError('Failed to fetch'));
    const err = (await api.get('/me').catch((e) => e)) as ApiError;
    expect(err.status).toBe(0);
    expect(err.message).toMatch(/Could not reach the Olympos server/);
  });

  it('keeps absolute /auth paths', () => {
    expect(buildUrl('/auth/logout')).toBe('/auth/logout');
  });
});
