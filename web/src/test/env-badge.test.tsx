import { afterEach, describe, expect, it } from 'vitest';
import { cleanup, render, screen } from '@testing-library/react';
import type { Environment } from '../api/types';
import { EnvBadge } from '../ui/EnvBadge';
import { writerLabel } from '../ui/writer';

afterEach(cleanup);

const env = (label: string, tone: Environment['tone'], treated: boolean): Environment => ({ label, tone, treated_as_production: treated });

describe('EnvBadge', () => {
  it('Production is crit', () => {
    render(<EnvBadge environment={env('Production', 'production', true)} />);
    const b = screen.getByText('Production');
    expect(b).toHaveClass('badge', 'crit');
    expect(b).not.toHaveAttribute('title');
  });

  it('No env is crit and says it is treated as production', () => {
    render(<EnvBadge environment={env('No env', 'production', true)} />);
    const b = screen.getByText('No env');
    expect(b).toHaveClass('badge', 'crit');
    expect(b).toHaveAttribute('title', 'No env label: treated as production');
  });

  it('Staging is warn', () => {
    render(<EnvBadge environment={env('Staging', 'staging', false)} />);
    expect(screen.getByText('Staging')).toHaveClass('badge', 'warn');
  });

  it('any other value is info', () => {
    render(<EnvBadge environment={env('Dev', 'other', false)} />);
    expect(screen.getByText('Dev')).toHaveClass('badge', 'info');
  });
});

describe('writerLabel', () => {
  it('names maker and approver for a version Olympos wrote', () => {
    expect(writerLabel({ kind: 'olympos', maker: 'Selin', approver: 'Mert' })).toBe('Selin → Mert');
    expect(writerLabel({ kind: 'olympos', maker: 'Selin' })).toBe('Selin');
    expect(writerLabel({ kind: 'olympos' })).toBe('Olympos');
  });
  it('says imported and Outside Olympos', () => {
    expect(writerLabel({ kind: 'imported' })).toBe('imported');
    expect(writerLabel({ kind: 'outside' })).toBe('Outside Olympos');
  });
});
