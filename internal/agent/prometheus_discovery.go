package agent

// Prometheus discovery (SPEC §23.2): monitoring.coreos.com/v1 Prometheus
// objects, read with list and watch only (the one RBAC rule Metrics adds),
// and Services annotated olympos.io/prometheus: "true" for installs without
// the operator. The informer starts only when the CRD is served, and its
// transform keeps a handful of fields (stripPrometheus): no remote write,
// scrape secrets, alerting or storage spec ever sits in agent memory.

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/url"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"google.golang.org/protobuf/proto"
	corev1 "k8s.io/api/core/v1"
	discoveryv1 "k8s.io/api/discovery/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime/schema"
	kdiscovery "k8s.io/client-go/discovery"
	"k8s.io/client-go/dynamic"
	"k8s.io/client-go/dynamic/dynamicinformer"
	"k8s.io/client-go/tools/cache"

	pb "github.com/Warewave-Technology/olympos/internal/gen/olympos/v1"
	"github.com/Warewave-Technology/olympos/internal/targetid"
)

// Prometheus annotations (SPEC §5), on a Service.
const (
	AnnPrometheus     = "olympos.io/prometheus"
	AnnPrometheusPort = "olympos.io/prometheus-port"
)

// Kinds of instance.
const (
	PromKindOperator   = "operator"
	PromKindAnnotation = "annotation"
)

const (
	// promOperatedService is the governing Service the operator makes in
	// each namespace with a Prometheus.
	promOperatedService = "prometheus-operated"
	// A report keeps every operator instance (at most maxPromOperator,
	// which a cluster never has), then annotation-only ones: at most
	// maxPromAnnotationsPerNS per namespace and maxPromAnnotations in all,
	// so that annotated Services never push the cluster's Prometheus out.
	maxPromOperator         = 1000
	maxPromAnnotations      = 50
	maxPromAnnotationsPerNS = 3
	promRecheck             = 5 * time.Minute
)

var gvrPrometheus = schema.GroupVersionResource{Group: "monitoring.coreos.com", Version: "v1", Resource: "prometheuses"}

// promLabels are the only labels of a Prometheus object the agent keeps:
// enough to tell kube-prometheus-stack's.
var promLabels = []string{"app", "app.kubernetes.io/name", "app.kubernetes.io/instance", "app.kubernetes.io/part-of", "release"}

// stripPrometheus keeps of a Prometheus object its name, namespace, five
// labels and spec.routePrefix, externalUrl (its path only), version,
// retention, portName, listenLocal and whether spec.web.tlsConfig is set.
func stripPrometheus(obj any) (any, error) {
	u, ok := obj.(*unstructured.Unstructured)
	if !ok {
		return obj, nil
	}
	out := &unstructured.Unstructured{Object: map[string]any{}}
	out.SetAPIVersion(u.GetAPIVersion())
	out.SetKind(u.GetKind())
	out.SetName(u.GetName())
	out.SetNamespace(u.GetNamespace())
	out.SetUID(u.GetUID())
	out.SetResourceVersion(u.GetResourceVersion())
	if l := u.GetLabels(); len(l) > 0 {
		keep := map[string]string{}
		for _, k := range promLabels {
			if v, ok := l[k]; ok {
				keep[k] = v
			}
		}
		if len(keep) > 0 {
			out.SetLabels(keep)
		}
	}
	spec := map[string]any{}
	for _, k := range []string{"routePrefix", "version", "retention", "portName"} {
		if v, ok, _ := unstructured.NestedString(u.Object, "spec", k); ok {
			spec[k] = truncate(v, 256)
		}
	}
	if v, ok, _ := unstructured.NestedString(u.Object, "spec", "externalUrl"); ok {
		if pu, err := url.Parse(v); err == nil {
			spec["externalUrlPath"] = truncate(pu.Path, 256)
		}
	}
	if v, ok, _ := unstructured.NestedBool(u.Object, "spec", "listenLocal"); ok {
		spec["listenLocal"] = v
	}
	if v, ok, _ := unstructured.NestedFieldNoCopy(u.Object, "spec", "web", "tlsConfig"); ok && v != nil {
		spec["tls"] = true
	}
	out.Object["spec"] = spec
	return out, nil
}

// promDiscovery finds Prometheus instances and resolves Prometheus tunnels.
type promDiscovery struct {
	disc      kdiscovery.DiscoveryInterface
	dyn       dynamic.Interface
	shared    *kubeInformers
	d         *discovery
	log       *slog.Logger
	clusterID func() string
	changed   signal
	recheck   time.Duration
	debounce  time.Duration
	base      context.Context

	handlers sync.Once

	mu      sync.Mutex
	present bool
	cancel  context.CancelFunc
	lister  cache.GenericLister
}

func newPromDiscovery(disc kdiscovery.DiscoveryInterface, dyn dynamic.Interface, shared *kubeInformers, d *discovery, log *slog.Logger) *promDiscovery {
	return &promDiscovery{disc: disc, dyn: dyn, shared: shared, d: d, log: log, clusterID: d.clusterID, changed: newSignal(),
		recheck: promRecheck, debounce: 5 * time.Second, base: context.Background()}
}

// served reports whether the API server serves prometheuses.
func (p *promDiscovery) served() (bool, error) {
	list, err := p.disc.ServerResourcesForGroupVersion(gvrPrometheus.GroupVersion().String())
	if apierrors.IsNotFound(err) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	for _, r := range list.APIResources {
		if r.Name == gvrPrometheus.Resource {
			return true, nil
		}
	}
	return false, nil
}

// ensure starts the Prometheus informer when the CRD appears and stops it
// when the CRD goes.
func (p *promDiscovery) ensure(ctx context.Context) error {
	present, err := p.served()
	if err != nil {
		return err
	}
	p.mu.Lock()
	if present == p.present {
		p.mu.Unlock()
		return nil
	}
	if p.cancel != nil {
		p.cancel()
	}
	p.present, p.cancel, p.lister = present, nil, nil
	if !present {
		p.mu.Unlock()
		p.log.Info("prometheus operator CRD not served")
		p.changed.poke()
		return nil
	}
	ictx, cancel := context.WithCancel(p.base)
	p.cancel = cancel
	f := dynamicinformer.NewDynamicSharedInformerFactory(p.dyn, informerResync)
	gi := f.ForResource(gvrPrometheus)
	inf := gi.Informer()
	_ = inf.SetTransform(stripPrometheus)
	_, _ = inf.AddEventHandler(p.changed.handler())
	p.lister = gi.Lister()
	p.mu.Unlock()
	f.Start(ictx.Done())
	wctx, wcancel := context.WithTimeout(ctx, cacheSyncTimeout)
	defer wcancel()
	if !cache.WaitForCacheSync(wctx.Done(), inf.HasSynced) {
		return errors.New("prometheus informer cache sync timed out")
	}
	p.log.Info("prometheus informer synced")
	p.changed.poke()
	return nil
}

// promEntry is one instance and how to reach it.
type promEntry struct {
	inst     *pb.PrometheusInstance
	prefix   string
	problem  string // why it cannot be read, or ""
	portName string // the EndpointSlice port name
	// pod, when set, accepts only endpoints of these pods (operator).
	pod func(*corev1.Pod) bool
}

var routePrefix = regexp.MustCompile(`^(/[A-Za-z0-9._~-]+)*$`)

// cleanPrefix validates a route prefix: "" or "/a/b", no dot segments.
func cleanPrefix(s string) (string, bool) {
	s = strings.TrimRight(s, "/")
	if !routePrefix.MatchString(s) {
		return "", false
	}
	for _, seg := range strings.Split(s, "/") {
		if seg == "." || seg == ".." {
			return "", false
		}
	}
	return s, true
}

// all lists every instance from the agent's caches, sorted by ID.
func (p *promDiscovery) all() []promEntry {
	cid := p.clusterID()
	var out []promEntry
	p.mu.Lock()
	lister := p.lister
	p.mu.Unlock()
	if lister != nil {
		objs, _ := lister.List(everything)
		for _, o := range objs {
			u, ok := o.(*unstructured.Unstructured)
			if !ok {
				continue
			}
			out = append(out, operatorEntry(cid, u))
		}
	}
	if p.d != nil && p.d.svcs != nil {
		svcs, _ := p.d.svcs.List(everything)
		for _, s := range svcs {
			if e, ok := annotationEntry(cid, s); ok {
				out = append(out, e)
			}
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].inst.InstanceId < out[j].inst.InstanceId })
	return out
}

// entries is what the agent reports, and how many it leaves out: every
// operator instance first (by ID), then annotation-only ones by namespace
// and ID, at most maxPromAnnotationsPerNS per namespace and
// maxPromAnnotations in all. A name whose ID sorts first cannot push the
// cluster's Prometheus out (security review v0.11, finding 3).
func (p *promDiscovery) entries() ([]promEntry, int) {
	var ops, anns []promEntry
	for _, e := range p.all() {
		if e.inst.Kind == PromKindOperator {
			ops = append(ops, e)
		} else {
			anns = append(anns, e)
		}
	}
	dropped := 0
	if len(ops) > maxPromOperator {
		dropped += len(ops) - maxPromOperator
		ops = ops[:maxPromOperator]
	}
	sort.SliceStable(anns, func(i, j int) bool { return anns[i].inst.Namespace < anns[j].inst.Namespace })
	perNS := map[string]int{}
	out := ops
	kept := 0
	for _, e := range anns {
		if kept >= maxPromAnnotations || perNS[e.inst.Namespace] >= maxPromAnnotationsPerNS {
			dropped++
			continue
		}
		perNS[e.inst.Namespace]++
		kept++
		out = append(out, e)
	}
	return out, dropped
}

func operatorEntry(cid string, u *unstructured.Unstructured) promEntry {
	name, ns := u.GetName(), u.GetNamespace()
	str := func(k string) string { v, _, _ := unstructured.NestedString(u.Object, "spec", k); return v }
	tls, _, _ := unstructured.NestedBool(u.Object, "spec", "tls")
	local, _, _ := unstructured.NestedBool(u.Object, "spec", "listenLocal")
	labels := u.GetLabels()
	inst := &pb.PrometheusInstance{
		InstanceId: targetid.PrometheusID(cid, PromKindOperator, ns, name), Kind: PromKindOperator, Namespace: ns, Name: name,
		Service: promOperatedService, Port: 9090, Version: str("version"), Retention: str("retention"), Tls: tls,
		KubePrometheusStack: labels["app.kubernetes.io/part-of"] == "kube-prometheus-stack" || labels["app"] == "kube-prometheus-stack-prometheus",
	}
	e := promEntry{inst: inst, portName: str("portName")}
	if e.portName == "" {
		e.portName = "web"
	}
	raw := str("routePrefix")
	if raw == "" {
		raw = str("externalUrlPath")
	}
	prefix, ok := cleanPrefix(raw)
	switch {
	case !ok:
		e.problem = "route prefix not usable"
	case local:
		e.problem = "listens on localhost only (spec.listenLocal)"
	case tls:
		e.problem = "TLS is not supported"
	}
	e.prefix, inst.RoutePrefix = prefix, prefix
	e.pod = func(pod *corev1.Pod) bool {
		return pod.Namespace == ns && (pod.Labels["operator.prometheus.io/name"] == name || pod.Labels["prometheus"] == name)
	}
	return e
}

func annotationEntry(cid string, s *corev1.Service) (promEntry, bool) {
	if !strings.EqualFold(strings.TrimSpace(s.Annotations[AnnPrometheus]), "true") {
		return promEntry{}, false
	}
	inst := &pb.PrometheusInstance{
		InstanceId: targetid.PrometheusID(cid, PromKindAnnotation, s.Namespace, s.Name), Kind: PromKindAnnotation,
		Namespace: s.Namespace, Name: s.Name, Service: s.Name,
	}
	e := promEntry{inst: inst}
	sp := promServicePort(s)
	if sp == nil {
		e.problem = "no usable port: set olympos.io/prometheus-port"
		return e, true
	}
	inst.Port, e.portName = sp.Port, sp.Name
	return e, true
}

// promServicePort is the port olympos.io/prometheus-port names (a name or a
// number), else the one named web or http-web, else 9090, else the only one.
func promServicePort(s *corev1.Service) *corev1.ServicePort {
	ports := s.Spec.Ports
	if v := strings.TrimSpace(s.Annotations[AnnPrometheusPort]); v != "" {
		n, err := strconv.Atoi(v)
		for i := range ports {
			if err == nil && ports[i].Port == int32(n) || err != nil && ports[i].Name == v {
				return &ports[i]
			}
		}
		return nil
	}
	for _, want := range []string{"web", "http-web"} {
		for i := range ports {
			if ports[i].Name == want {
				return &ports[i]
			}
		}
	}
	for i := range ports {
		if ports[i].Port == 9090 {
			return &ports[i]
		}
	}
	if len(ports) == 1 {
		return &ports[0]
	}
	return nil
}

// endpoints are the ready addresses of an entry, sorted: endpoints of its
// Service's controller-made EndpointSlices whose pod the agent caches, is
// running, is not on the host network and holds that address; loopback,
// link-local, unspecified and multicast addresses never.
func (p *promDiscovery) endpoints(e promEntry) []string {
	if p.d == nil || p.d.eps == nil || e.problem != "" {
		return nil
	}
	var pods cache.Indexer
	if p.shared != nil {
		pods = p.shared.pods.GetIndexer()
	}
	var out []string
	for _, o := range p.d.eps.List() {
		es, ok := o.(*discoveryv1.EndpointSlice)
		if !ok || es.Namespace != e.inst.Namespace || es.Labels[discoveryv1.LabelServiceName] != e.inst.Service ||
			es.Labels[discoveryv1.LabelManagedBy] != endpointSliceController ||
			es.AddressType != discoveryv1.AddressTypeIPv4 && es.AddressType != discoveryv1.AddressTypeIPv6 {
			continue
		}
		port := int32(0)
		for _, sp := range es.Ports {
			if sp.Port != nil && sp.Name != nil && *sp.Name == e.portName || sp.Port != nil && sp.Name == nil && e.portName == "" {
				port = *sp.Port
			}
		}
		if port == 0 {
			continue
		}
		for _, ep := range es.Endpoints {
			if ep.Conditions.Ready != nil && !*ep.Conditions.Ready || ep.TargetRef == nil || ep.TargetRef.Kind != "Pod" || pods == nil {
				continue
			}
			obj, ok, _ := pods.GetByKey(es.Namespace + "/" + ep.TargetRef.Name)
			if !ok {
				continue
			}
			pod, ok := obj.(*corev1.Pod)
			if !ok || pod.Spec.HostNetwork || podEnded(pod) || e.pod != nil && !e.pod(pod) {
				continue
			}
			for _, a := range ep.Addresses {
				ip, ok := usableIP(a)
				if !ok || pod.Status.PodIP != a {
					continue
				}
				out = append(out, net.JoinHostPort(ip.String(), strconv.Itoa(int(port))))
			}
		}
	}
	sort.Strings(out)
	return out
}

// build is the report: every instance with its count of ready endpoints.
func (p *promDiscovery) build() *pb.PrometheusInstances {
	entries, dropped := p.entries()
	out := &pb.PrometheusInstances{Dropped: int32(dropped)}
	for _, e := range entries {
		inst := proto.Clone(e.inst).(*pb.PrometheusInstance)
		inst.ReadyEndpoints = int32(len(p.endpoints(e)))
		out.Instances = append(out.Instances, inst)
	}
	return out
}

// Reasons a Prometheus tunnel is refused (TunnelRejected.reason).
var (
	errPromUnknown    = errors.New("unknown Prometheus instance")
	errPromNoEndpoint = errors.New("the Prometheus instance has no ready endpoint")
)

// resolve names the endpoint of an instance this agent discovered, also
// one left out of the report: the server keeps the instance in use when the
// report drops it.
func (p *promDiscovery) resolve(id string) (PromTarget, error) {
	for _, e := range p.all() {
		if e.inst.InstanceId != id {
			continue
		}
		if e.problem != "" {
			return PromTarget{}, fmt.Errorf("the Prometheus instance cannot be read: %s", e.problem)
		}
		eps := p.endpoints(e)
		if len(eps) == 0 {
			return PromTarget{}, errPromNoEndpoint
		}
		return PromTarget{Addr: eps[0], Prefix: e.prefix}, nil
	}
	return PromTarget{}, errPromUnknown
}

// run sends the report when the control session starts, again when it
// changes (debounced) and every resendInterval; it re-checks the CRD every
// recheck.
func (p *promDiscovery) run(ctx context.Context, send func(*pb.AgentMessage) error) error {
	if p.shared != nil {
		if err := p.shared.start(ctx); err != nil {
			return err
		}
	}
	p.handlers.Do(func() {
		if p.shared != nil {
			_, _ = p.shared.pods.AddEventHandler(p.changed.handler())
		}
		if p.d != nil && p.d.factory != nil {
			_, _ = p.d.factory.Core().V1().Services().Informer().AddEventHandler(p.changed.handler())
			_, _ = p.d.factory.Discovery().V1().EndpointSlices().Informer().AddEventHandler(p.changed.handler())
		}
	})
	if err := p.ensure(ctx); err != nil {
		p.log.Warn("prometheus discovery", "err", err)
	}
	var last *pb.PrometheusInstances
	emit := func(force bool) {
		r := p.build()
		if force || last == nil || !proto.Equal(last, r) {
			if send(&pb.AgentMessage{Msg: &pb.AgentMessage_PrometheusInstances{PrometheusInstances: r}}) == nil {
				last = r
			}
		}
	}
	emit(true)
	t := time.NewTicker(resendInterval)
	defer t.Stop()
	rc := time.NewTicker(p.recheck)
	defer rc.Stop()
	var debounce <-chan time.Time
	for {
		select {
		case <-ctx.Done():
			return nil
		case <-p.changed:
			if debounce == nil {
				debounce = time.After(p.debounce)
			}
		case <-debounce:
			debounce = nil
			emit(false)
		case <-t.C:
			emit(true)
		case <-rc.C:
			if err := p.ensure(ctx); err != nil {
				p.log.Warn("prometheus discovery", "err", err)
			}
		}
	}
}
