import type { Environment } from '../api/types';
import { Badge, type Tone } from './kit';

/**
 * The environment of a vault, secret or request: environment.label as a badge.
 * Production and No env are crit, Staging warn, any other value info. No env says it is treated as production.
 */
export function EnvBadge({ environment }: { environment: Environment }) {
  const noEnv = environment.label === 'No env';
  return (
    <Badge tone={envTone(environment)} title={noEnv ? 'No env label: treated as production' : undefined}>
      {environment.label}
    </Badge>
  );
}

/** The tone of an environment: crit for Production and No env, warn for Staging, info for any other. */
export function envTone(environment: Environment): Tone {
  const l = environment.label;
  return l === 'Production' || l === 'No env' ? 'crit' : l === 'Staging' ? 'warn' : 'info';
}
