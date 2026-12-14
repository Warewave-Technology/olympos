import type { Writer } from '../api/types';

/** Who wrote a version: "Selin → Mert" (maker → approver), imported, or Outside Olympos. */
export function writerLabel(w: Writer): string {
  switch (w.kind) {
    case 'imported':
      return 'imported';
    case 'outside':
      return 'Outside Olympos';
    default:
      if (w.maker && w.approver) return `${w.maker} → ${w.approver}`;
      return w.maker ?? 'Olympos';
  }
}
