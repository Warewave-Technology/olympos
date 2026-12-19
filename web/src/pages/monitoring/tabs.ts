// The tab bar of Monitoring (docs/design/synthetic-monitoring.md §7, docs/design/metrics-home.html): new tabs are added
// here, by config. Each tab has its own header (title, sub, refresh keys); its actions are the tab's component's.
import type { ComponentType } from 'react';
import type { RefreshKeys } from '../../ui/RefreshControl';
import { METRICS_HOME_REFRESH_KEYS, MetricsActions, MetricsHome } from './metrics/MetricsHome';
import { SyntheticOverview } from './SyntheticOverview';
import { DISPLAYS_REFRESH_KEYS, DisplaysActions, DisplaysTab } from './displays/DisplaysTab';

export interface MonitoringTab {
  id: 'metrics' | 'synthetic' | 'displays';
  label: string;
  component: ComponentType;
  sub: string;
  refresh: { queryKeys: RefreshKeys; pageId: string };
  /** The tab's header actions (one button per action, in the header). */
  actions?: ComponentType;
}

/** What Refresh re-reads on Monitoring › Synthetic: the scenario × cluster matrix, then the rest of synthetic monitoring. */
export const MONITORING_REFRESH_KEYS = [['synthetic', 'overview'], ['synthetic']] as const satisfies RefreshKeys;

export const MONITORING_TABS: MonitoringTab[] = [
  {
    id: 'metrics',
    label: 'Metrics',
    component: MetricsHome,
    sub: 'Ready dashboards on each cluster’s own Prometheus, through the agent. A dashboard fills where the metrics exist and stays empty where they don’t.',
    refresh: { queryKeys: METRICS_HOME_REFRESH_KEYS, pageId: 'monitoring-metrics' },
    actions: MetricsActions,
  },
  {
    id: 'synthetic',
    label: 'Synthetic',
    component: SyntheticOverview,
    sub: 'Synthetic scenarios run from inside every cluster, so you see what each cluster sees.',
    refresh: { queryKeys: MONITORING_REFRESH_KEYS, pageId: 'monitoring' },
  },
  {
    id: 'displays',
    label: 'Displays',
    component: DisplaysTab,
    sub: 'Screens on a wall, each paired once, that show a playlist of dashboards read-only without anyone signed in.',
    refresh: { queryKeys: DISPLAYS_REFRESH_KEYS, pageId: 'monitoring-displays' },
    actions: DisplaysActions,
  },
];

/** The tab of a ?tab= value; the first tab when it names none. */
export function monitoringTab(id: string | undefined): MonitoringTab {
  return MONITORING_TABS.find((t) => t.id === id) ?? MONITORING_TABS[0];
}
