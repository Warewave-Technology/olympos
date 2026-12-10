import { afterEach, describe, expect, it } from 'vitest';
import { cleanup, screen } from '@testing-library/react';
import { renderApp } from './renderApp';

afterEach(cleanup);

describe('login page footer', () => {
  it('shows the build version, not the one in package.json', async () => {
    await renderApp('/login');
    const footer = await screen.findByText(/self-hosted/);
    expect(footer.textContent).toContain(`Olympos ${__APP_VERSION__}`);
    expect(__APP_VERSION__).toBe(process.env.OLYMPOS_VERSION || 'dev');
    expect(__APP_VERSION__).not.toBe('0.1.0');
  });
});
