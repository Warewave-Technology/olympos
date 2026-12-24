-- +goose Up
-- The Traefik dashboard (k8s-traefik) takes the place of Ingress NGINX
-- (k8s-ingress-nginx): that project is retired. A display's playlist names
-- its dashboards, and one it names that is gone shows nothing and cannot be
-- saved again, so those items move to Traefik, with every service: an
-- ingress of NGINX names nothing there. Their cluster, range and place stay.
UPDATE displays SET updated_at = now(), playlist = (
  SELECT jsonb_agg(CASE WHEN item->>'dashboard' = 'k8s-ingress-nginx'
      THEN item || '{"dashboard": "k8s-traefik", "variables": {"service": ["$__all"]}}'
      ELSE item END ORDER BY n)
  FROM jsonb_array_elements(playlist) WITH ORDINALITY AS t(item, n))
WHERE playlist @> '[{"dashboard": "k8s-ingress-nginx"}]';
DELETE FROM metrics_dashboard_data WHERE dashboard_id = 'k8s-ingress-nginx';

-- +goose Down
UPDATE displays SET updated_at = now(), playlist = (
  SELECT jsonb_agg(CASE WHEN item->>'dashboard' = 'k8s-traefik'
      THEN item || '{"dashboard": "k8s-ingress-nginx", "variables": {"ingress": ["$__all"]}}'
      ELSE item END ORDER BY n)
  FROM jsonb_array_elements(playlist) WITH ORDINALITY AS t(item, n))
WHERE playlist @> '[{"dashboard": "k8s-traefik"}]';
DELETE FROM metrics_dashboard_data WHERE dashboard_id = 'k8s-traefik';
