// While a draft holds a value (docs/design/vaults-v2.md, decision 3 after approval) the browser asks before the tab
// closes or reloads (beforeunload), and the router asks before a route change to another page. A change of the
// search params of the same secret (paging or filtering the draft's keys) does not ask.
import { useCallback, useEffect, useRef, type RefObject } from 'react';
import { useBlocker } from '@tanstack/react-router';
import { holdDraft } from '../../lib/openDrafts';

type Loc = { pathname: string; search: Record<string, unknown> };
/** The same secret: same page, same mount, path and new flag (table params may differ). */
const sameSecret = (a: Loc, b: Loc) => a.pathname === b.pathname && (['mount', 'path', 'new'] as const).every((k) => String(a.search[k] ?? '') === String(b.search[k] ?? ''));

/** `active` while a draft row holds a value; `path` names the secret in the question (kv/app/db). */
export function useDraftGuards(active: boolean, path: string) {
  const text = useRef('');
  text.current = `You have unsent changes to ${path}. Leave and discard them?`;

  // the page's refresh control waits while a draft is open
  useEffect(() => (active ? holdDraft() : undefined), [active]);

  useEffect(() => {
    if (!active) return;
    const onUnload = (e: BeforeUnloadEvent) => {
      e.preventDefault();
      // older browsers ask only when returnValue is set
      e.returnValue = true;
    };
    window.addEventListener('beforeunload', onUnload);
    return () => window.removeEventListener('beforeunload', onUnload);
  }, [active]);

  const shouldBlockFn = useCallback(({ current, next }: { current: Loc; next: Loc }) => !sameSecret(current, next) && !window.confirm(text.current), []);
  // our own beforeunload handler above asks for the tab; the router's would ask a second time
  useBlocker({ shouldBlockFn, enableBeforeUnload: false, disabled: !active });
}

/**
 * A value field is a textarea, which browsers may keep in their saved form state (session restore, a back without the
 * back/forward cache) whatever autocomplete says. So the field is emptied on pagehide, and filled again from the
 * draft's state when the page comes back from the back/forward cache (pageshow with persisted).
 */
export function useScrubOnPageHide(ref: RefObject<HTMLTextAreaElement | null>, value: string) {
  const latest = useRef(value);
  latest.current = value;
  useEffect(() => {
    const hide = () => {
      if (ref.current) ref.current.value = '';
    };
    const show = (e: Event) => {
      if ((e as PageTransitionEvent).persisted && ref.current) ref.current.value = latest.current;
    };
    window.addEventListener('pagehide', hide);
    window.addEventListener('pageshow', show);
    return () => {
      window.removeEventListener('pagehide', hide);
      window.removeEventListener('pageshow', show);
    };
  }, [ref]);
}
