// /war-room (SPEC §23.7): the war room full screen in a signed-in user's own browser, with their session and scope.
// No navigation: Exit goes back to Monitoring.
import { Link } from '@tanstack/react-router';
import { useQuery } from '@tanstack/react-query';
import { api } from '../../api/client';
import type { MetricsDashboard } from '../../api/types';
import { MeProvider, useMeQuery } from '../../auth/me';
import { RefreshControl } from '../../ui/RefreshControl';
import { WarRoom, WAR_ROOM_REFRESH_MS, type WarRoomSource } from './WarRoom';

const USER_SOURCE: WarRoomSource = {
  key: 'user',
  panel: (id) => `/metrics/dashboards/war-room/panels/${id}?from=now-6h`,
  firing: '/metrics/firing',
};

export function WarRoomPage() {
  const me = useMeQuery();
  const def = useQuery({ queryKey: ['metrics', 'dashboard', 'war-room'], queryFn: () => api.get<MetricsDashboard>('/metrics/dashboards/war-room'), enabled: !!me.data });
  if (!me.data || !def.data) return <div className="warroom loading" aria-busy="true" />;
  return (
    <MeProvider me={me.data}>
      <WarRoom
        src={USER_SOURCE}
        def={def.data}
        title="War room"
        extra={
          <>
            <RefreshControl queryKeys={[['warroom', 'user']]} pageId="war-room" autoDefault={WAR_ROOM_REFRESH_MS} />
            <Link to="/monitoring" className="wr-exit">
              Exit
            </Link>
          </>
        }
      />
    </MeProvider>
  );
}
