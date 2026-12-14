// While a draft holds a value (docs/design/vaults-v2.md, decision 3 after approval) the browser asks before the tab
// closes or reloads (beforeunload), and the router asks before a route change to another page. A change of the
// search params of the same secret (paging or filtering the draft's keys) does not ask.
import { useCallback, useEffect, useRef } from 'react';
import { useBlocker } from '@tanstack/react-router';

type Loc = { pathname: string; search: Record<string, unknown> };
/** The same secret: same page, same mount, path and new flag (table params may differ). */
const sameSecret = (a: Loc, b: Loc) => a.pathname === b.pathname && (['mount', 'path', 'new'] as const).every((k) => String(a.search[k] ?? '') === String(b.search[k] ?? ''));

/** `active` while a draft row holds a value; `path` names the secret in the question (kv/app/db). */
export function useDraftGuards(active: boolean, path: string) {
  const text = useRef('');
  text.current = `You have unsent changes to ${path}. Leave and discard them?`;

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
