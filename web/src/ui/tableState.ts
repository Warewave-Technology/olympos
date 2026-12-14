import { useCallback } from 'react';
import { useNavigate, useSearch } from '@tanstack/react-router';
import type { SortDir } from './DataTable';

/** Page sizes the server-paged tables offer. */
export const TABLE_SIZES = [10, 25, 50, 100];

type Search = Record<string, unknown>;

/** The search params of the current route; the route must declare the params it uses in `validateSearch`. */
function useRouteSearch(): Search {
  return useSearch({ strict: false }) as Search;
}

/** Writes one or more search params of the current route (undefined removes them), replacing the history entry. */
export function useSetSearch() {
  const navigate = useNavigate();
  return useCallback(
    (patch: Search) => {
      void navigate({
        to: '.',
        search: ((s: Search) => {
          const next: Search = { ...s };
          for (const [k, v] of Object.entries(patch)) {
            if (v === undefined || v === '') delete next[k];
            else next[k] = v;
          }
          return next;
        }) as never,
        replace: true,
      });
    },
    [navigate],
  );
}

const asString = (v: unknown): string | undefined => (typeof v === 'string' && v !== '' ? v : typeof v === 'number' ? String(v) : undefined);
const asInt = (v: unknown): number | undefined => {
  const n = typeof v === 'number' ? v : typeof v === 'string' ? Number(v) : NaN;
  return Number.isInteger(n) ? n : undefined;
};

export interface TableUrlState {
  sort: string;
  dir: SortDir;
  /** 0-based (the URL carries it 1-based). */
  page: number;
  size: number;
  setSort(s: { id: string; dir: SortDir } | null): void;
  setPage(p: number): void;
  setSize(n: number): void;
}

/**
 * Sort, page and page size of one table, kept in the URL search params of the current route as
 * `<prefix>sort`, `<prefix>order`, `<prefix>page` (1-based) and `<prefix>per_page`. A value equal to
 * its default is left out of the URL. Use different prefixes when two tables share a route.
 */
export function useTableUrlState(prefix: string, defaults: { sort: string; dir: SortDir; size: number }): TableUrlState {
  const search = useRouteSearch();
  const set = useSetSearch();
  const sort = asString(search[`${prefix}sort`]) ?? defaults.sort;
  const order = asString(search[`${prefix}order`]);
  const dir: SortDir = order === 'asc' || order === 'desc' ? order : defaults.dir;
  const rawSize = asInt(search[`${prefix}per_page`]);
  const size = rawSize !== undefined && TABLE_SIZES.includes(rawSize) ? rawSize : defaults.size;
  const rawPage = asInt(search[`${prefix}page`]);
  const page = rawPage !== undefined && rawPage >= 1 ? rawPage - 1 : 0;

  return {
    sort,
    dir,
    page,
    size,
    setSort: (s) => {
      const id = s?.id ?? defaults.sort;
      const d = s?.dir ?? defaults.dir;
      set({
        [`${prefix}sort`]: id === defaults.sort ? undefined : id,
        [`${prefix}order`]: d === defaults.dir && id === defaults.sort ? undefined : d,
        [`${prefix}page`]: undefined,
      });
    },
    setPage: (p) => set({ [`${prefix}page`]: p > 0 ? p + 1 : undefined }),
    setSize: (n) => set({ [`${prefix}per_page`]: n === defaults.size ? undefined : n, [`${prefix}page`]: undefined }),
  };
}

/** One filter param of the current route: `[value, set]`; an empty value removes it from the URL. */
export function useUrlParam(name: string): [string, (v: string) => void] {
  const search = useRouteSearch();
  const set = useSetSearch();
  return [asString(search[name]) ?? '', (v) => set({ [name]: v || undefined })];
}
