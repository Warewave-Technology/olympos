package anomaly

// Signal is something compared with its own past, for each of its objects.
type Signal struct {
	ID   string
	Unit string // a MetricsUnit of the web app
	// Now and Past are the queries. Now may answer 0 where a floor that
	// needs a second value does not hold (fewer than 0.1 errors a second, a
	// volume that is not full within 7 days); Past is always the real value,
	// so that what is shown as usual is true.
	Now, Past string
	// Labels name an object: their values, joined with "/". Without labels
	// the object is the cluster, "".
	Labels []string
	Rule   Rule
	// Vanishes: an object missing now has the value 0, if a Traefik is
	// scraped (FillZeros does the same for the past).
	Vanishes bool
	// Dashboard and Variable are the page that shows it; Variable takes the
	// first label's value.
	Dashboard, Variable string
}

// failed are the statuses the Traefik dashboard counts as 5xx: for gRPC,
// code is the gRPC status (k8s-traefik.yaml).
const failed = `code=~"5..|2|4|12|13|14|15"`

// services is the rate of requests to each Traefik service, whose label is
// exported_service with a ServiceMonitor and service with a PodMonitor.
func services(matcher string) string {
	return `sum by (exported_service) (rate(traefik_service_requests_total{exported_service!=""` + matcher +
		`}[5m]) or label_join(rate(traefik_service_requests_total{exported_service=""` + matcher +
		`}[5m]), "exported_service", "", "service"))`
}

var (
	cpu      = `sum by (namespace) (rate(container_cpu_usage_seconds_total{container!=""}[5m]))`
	memory   = `sum by (namespace) (container_memory_working_set_bytes{container!=""})`
	restarts = `round(sum by (namespace) (increase(kube_pod_container_status_restarts_total[1h])))`

	requests     = services("")
	failures     = `(` + services(", "+failed) + ` or 0 * ` + requests + `)`
	failureShare = failures + ` / ` + requests

	entered       = `sum(rate(traefik_entrypoint_requests_total[5m]))`
	unserved      = `clamp_min((sum(rate(traefik_entrypoint_requests_total{` + failed + `}[5m])) or 0 * ` + entered + `) - (sum(rate(traefik_service_requests_total{` + failed + `}[5m])) or vector(0)), 0)`
	unservedShare = unserved + ` / ` + entered

	// filled is how many bytes a day a claim loses, at the speed of the last
	// 6 hours, as Days left on the Volumes dashboard. The nodes' series are
	// joined first: a pod that moves starts a new one, and the speed of its
	// first minutes says nothing about a day. For the same reason half of
	// the 6 hours must be known.
	available   = `max by (namespace, persistentvolumeclaim) (kubelet_volume_stats_available_bytes)`
	filled      = `clamp_min(-deriv(` + available + `[6h:5m]), 0) * 86400`
	filledShare = filled + ` / max by (namespace, persistentvolumeclaim) (kubelet_volume_stats_capacity_bytes)`
	speedKnown  = ` and count_over_time(` + available + `[6h:5m]) >= 36`
)

// Signals are what is compared, in the order they are read. The numbers are
// first guesses, tuned with the replay tool (docs/design/metrics-anomalies.md).
var Signals = []Signal{
	{ID: "cpu", Unit: "cores", Now: cpu, Past: cpu, Labels: []string{"namespace"},
		Rule: Rule{Floor: 0.5}, Dashboard: "k8s-workloads", Variable: "namespace"},
	{ID: "memory", Unit: "bytes", Now: memory, Past: memory, Labels: []string{"namespace"},
		Rule: Rule{Floor: 1 << 30}, Dashboard: "k8s-workloads", Variable: "namespace"},
	{ID: "restarts", Unit: "count", Now: restarts, Past: restarts, Labels: []string{"namespace"},
		Rule: Rule{Floor: 5}, Dashboard: "k8s-workloads", Variable: "namespace"},
	{ID: "requests", Unit: "reqps", Now: requests, Past: requests, Labels: []string{"exported_service"}, Vanishes: true,
		Rule: Rule{Floor: 10, Drops: true, DropMedian: 1}, Dashboard: "k8s-traefik", Variable: "service"},
	{ID: "errors", Unit: "percentunit", Now: `(` + failureShare + `) * (` + failures + ` >= bool 0.1)`, Past: failureShare,
		Labels: []string{"exported_service"},
		Rule:   Rule{Least: 0.02, RankBy: 0.02}, Dashboard: "k8s-traefik", Variable: "service"},
	{ID: "unserved", Unit: "percentunit", Now: `(` + unservedShare + `) * (` + unserved + ` >= bool 0.1)`, Past: unservedShare,
		Rule: Rule{Least: 0.02, RankBy: 0.02}, Dashboard: "k8s-traefik"},
	{ID: "volumes", Unit: "percentunit",
		Now:    filledShare + ` * (` + available + ` < bool 7 * ` + filled + `)` + speedKnown,
		Past:   filledShare + speedKnown,
		Labels: []string{"namespace", "persistentvolumeclaim"},
		Rule:   Rule{RankBy: 1.0 / 7}, Dashboard: "k8s-volumes", Variable: "namespace"},
}
