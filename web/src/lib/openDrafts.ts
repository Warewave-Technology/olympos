// Drafts that hold work (a Vaults secret draft with a change or a value). The draft itself stays in React state; this
// only counts the open ones, so auto refresh can wait and Refresh can stay off while one is open
// (docs/design/ui-refresh.md). Nothing is stored.

let count = 0;
const listeners = new Set<() => void>();
const changed = () => listeners.forEach((fn) => fn());

/** Marks one draft as open; the returned function closes it (once). */
export function holdDraft(): () => void {
  count++;
  changed();
  let released = false;
  return () => {
    if (released) return;
    released = true;
    count--;
    changed();
  };
}

/** How many drafts hold work now. */
export const openDraftCount = () => count;

/** Calls `fn` when a draft opens or closes; returns the unsubscribe. */
export function subscribeDrafts(fn: () => void): () => void {
  listeners.add(fn);
  return () => void listeners.delete(fn);
}
