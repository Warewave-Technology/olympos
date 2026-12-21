// Settings › Clusters & agents › Prometheus (v0.11, SPEC §23.2): which Prometheus Metrics reads, and an admin's choice.
import { afterEach, describe, expect, it } from 'vitest';
import { cleanup, screen, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import * as db from '../mocks/db';
import { renderApp } from './renderApp';
import '../mocks/handlers';
import { problemText } from '../pages/settings/ClusterPrometheus';

const T = { timeout: 4000 };
const id = (name: string) => db.clusters.find((c) => c.name === name)!.id;

afterEach(() => {
  cleanup();
  localStorage.removeItem('olympos.mock.role');
});

describe('Settings › Clusters & agents › Prometheus', () => {
  it('shows the automatic choice and lets an admin choose another instance, or none', async () => {
    const user = userEvent.setup();
    await renderApp(`/settings/clusters?cluster=${id('prod-aks-weu-02')}`);
    const card = await screen.findByRole('region', { name: 'Prometheus' }, T);
    expect((await within(card).findAllByText('monitoring/kube-prometheus-stack-prometheus', {}, T)).length).toBeGreaterThan(0);
    expect(within(card).getByText('Automatically')).toBeTruthy();
    expect(within(card).getByText('Readable')).toBeTruthy();

    await user.click(within(card).getByRole('button', { name: 'Choose Prometheus' }));
    const dialog = await screen.findByRole('dialog', { name: 'Prometheus of prod-aks-weu-02' });
    const save = within(dialog).getByRole('button', { name: 'Save' }) as HTMLButtonElement;
    expect(save.disabled).toBe(true);
    await user.click(within(dialog).getByRole('radio', { name: /payments\/payments/ }));
    await user.click(save);
    expect(await within(card).findByText(/^By /, {}, T)).toBeTruthy();
    expect(within(card).getAllByText('payments/payments').length).toBeGreaterThan(0);

    await user.click(within(card).getByRole('button', { name: 'Choose Prometheus' }));
    const again = await screen.findByRole('dialog', { name: 'Prometheus of prod-aks-weu-02' });
    await user.click(within(again).getByRole('radio', { name: /^None/ }));
    await user.click(within(again).getByRole('button', { name: 'Save' }));
    expect(await within(card).findByText(/an admin turned Metrics off/, {}, T)).toBeTruthy();

    await user.click(within(card).getByRole('button', { name: 'Choose Prometheus' }));
    const back = await screen.findByRole('dialog', { name: 'Prometheus of prod-aks-weu-02' });
    await user.click(within(back).getByRole('radio', { name: /^Automatic/ }));
    await user.click(within(back).getByRole('button', { name: 'Save' }));
    expect(await within(card).findByText('Automatically', {}, T)).toBeTruthy();
  });

  it('says why a cluster is not read, and never offers a TLS instance', async () => {
    const user = userEvent.setup();
    await renderApp(`/settings/clusters?cluster=${id('onprem-ist-lab')}`);
    const card = await screen.findByRole('region', { name: 'Prometheus' }, T);
    expect(await within(card).findByText(/serves only HTTPS/, {}, T)).toBeTruthy();
    await user.click(within(card).getByRole('button', { name: 'Choose Prometheus' }));
    const dialog = await screen.findByRole('dialog', { name: 'Prometheus of onprem-ist-lab' });
    expect((within(dialog).getByRole('radio', { name: /secure\/tls-only/ }) as HTMLInputElement).disabled).toBe(true);
    expect(within(dialog).getByText(/Whoever can annotate this Service decides what the dashboards show/)).toBeTruthy();
  });

  it('is read-only below admin with scope all', async () => {
    localStorage.setItem('olympos.mock.role', 'operator');
    await renderApp(`/settings/clusters?cluster=${id('aks-weu-staging')}`);
    const card = await screen.findByRole('region', { name: 'Prometheus' }, T);
    expect((await within(card).findAllByText('monitoring/kube-prometheus-stack-prometheus', {}, T)).length).toBeGreaterThan(0);
    expect(within(card).queryByRole('button', { name: 'Choose Prometheus' })).toBeNull();
    // One refresh control on the page.
    expect(screen.getAllByRole('button', { name: /^Refresh/ })).toHaveLength(1);
  });

  it('says several instances need a choice whether none or several are kube-prometheus-stack’s', () => {
    expect(problemText('several_instances')).toMatch(/none or more than one of them is kube-prometheus-stack’s/);
  });
});
