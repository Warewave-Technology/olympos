import type { Environment } from '../api/types';
import { Badge, type Tone } from './kit';

/**
 * The environment of a vault, secret or request: environment.label as a badge.
 * Production and No env are crit, Staging warn, any other value info. No env says it is treated as production.
 */
export function EnvBadge({ environment }: { environment: Environment }) {
  const noEnv = environment.label === 'No env';
  const tone: Tone = environment.label === 'Production' || noEnv ? 'crit' : environment.label === 'Staging' ? 'warn' : 'info';
  return (
    <Badge tone={tone} title={noEnv ? 'No env label: treated as production' : undefined}>
      {environment.label}
    </Badge>
  );
}
