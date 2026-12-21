package agent

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"
	"sync"
	"testing"
	"testing/quick"

	corev1 "k8s.io/api/core/v1"
	discoveryv1 "k8s.io/api/discovery/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/client-go/kubernetes/fake"
	listersv1 "k8s.io/client-go/listers/core/v1"
	"k8s.io/client-go/tools/cache"

	pb "github.com/Warewave-Technology/olympos/internal/gen/olympos/v1"
	"github.com/Warewave-Technology/olympos/internal/targetid"
)

func promObject(ns, name string, labels map[string]string, spec map[string]any) *unstructured.Unstructured {
	u := &unstructured.Unstructured{Object: map[string]any{"apiVersion": "monitoring.coreos.com/v1", "kind": "Prometheus",
		"metadata": map[string]any{"name": name, "namespace": ns}, "spec": spec}}
	if labels != nil {
		u.SetLabels(labels)
	}
	return u
}

func promPod(ns, name, ip string, labels map[string]string, hostNet bool) *corev1.Pod {
	p := &corev1.Pod{ObjectMeta: metav1.ObjectMeta{Namespace: ns, Name: name, Labels: labels}}
	p.Spec.HostNetwork = hostNet
	p.Status.Phase = corev1.PodRunning
	p.Status.PodIP = ip
	return p
}

func promSlice(ns, name, svc, managedBy, portName string, port int32, eps ...discoveryv1.Endpoint) *discoveryv1.EndpointSlice {
	return &discoveryv1.EndpointSlice{
		ObjectMeta:  metav1.ObjectMeta{Name: name, Namespace: ns, Labels: map[string]string{discoveryv1.LabelServiceName: svc, discoveryv1.LabelManagedBy: managedBy}},
		AddressType: discoveryv1.AddressTypeIPv4,
		Ports:       []discoveryv1.EndpointPort{{Name: &portName, Port: &port}},
		Endpoints:   eps,
	}
}

func promEP(addr, pod string, ready bool) discoveryv1.Endpoint {
	return discoveryv1.Endpoint{Addresses: []string{addr}, Conditions: discoveryv1.EndpointConditions{Ready: &ready},
		TargetRef: &corev1.ObjectReference{Kind: "Pod", Name: pod}}
}

// promFixture: kube-prometheus-stack's Prometheus with one good pod and
// several that must never be dialled, a TLS one, an annotated Service and
// a Service without the annotation.
func promFixture(t *testing.T) *promDiscovery {
	t.Helper()
	inf := newKubeInformers(fake.NewClientset())
	pods := inf.pods.GetIndexer()
	k8sLabels := map[string]string{"operator.prometheus.io/name": "k8s"}
	for _, p := range []*corev1.Pod{
		promPod("monitoring", "prometheus-k8s-0", "10.0.0.5", k8sLabels, false),
		promPod("monitoring", "prometheus-k8s-1", "10.0.0.6", k8sLabels, true),                                   // host network
		promPod("monitoring", "prometheus-k8s-2", "10.0.0.7", k8sLabels, false),                                  // not ready below
		promPod("monitoring", "prometheus-other-0", "10.0.0.8", map[string]string{"prometheus": "other"}, false), // another instance
		promPod("monitoring", "prometheus-k8s-3", "127.0.0.1", k8sLabels, false),                                 // loopback
		promPod("obs", "vm-0", "10.1.0.4", nil, false),
	} {
		_ = pods.Add(p)
	}
	ended := promPod("monitoring", "prometheus-k8s-4", "10.0.0.9", k8sLabels, false)
	ended.Status.Phase = corev1.PodSucceeded
	_ = pods.Add(ended)

	eps := cache.NewIndexer(cache.MetaNamespaceKeyFunc, cache.Indexers{})
	_ = eps.Add(promSlice("monitoring", "operated-a", promOperatedService, endpointSliceController, "web", 9090,
		promEP("10.0.0.5", "prometheus-k8s-0", true), promEP("10.0.0.6", "prometheus-k8s-1", true),
		promEP("10.0.0.7", "prometheus-k8s-2", false), promEP("10.0.0.8", "prometheus-other-0", true),
		promEP("127.0.0.1", "prometheus-k8s-3", true), promEP("10.0.0.9", "prometheus-k8s-4", true),
		promEP("10.0.0.99", "prometheus-k8s-0", true))) // not the pod's own address
	_ = eps.Add(promSlice("monitoring", "evil", promOperatedService, "someone", "web", 9090, promEP("10.9.9.9", "prometheus-k8s-0", true)))
	_ = eps.Add(promSlice("obs", "vm-a", "vm", endpointSliceController, "http", 8428, promEP("10.1.0.4", "vm-0", true)))

	svcs := cache.NewIndexer(cache.MetaNamespaceKeyFunc, cache.Indexers{cache.NamespaceIndex: cache.MetaNamespaceIndexFunc})
	_ = svcs.Add(&corev1.Service{ObjectMeta: metav1.ObjectMeta{Namespace: "obs", Name: "vm",
		Annotations: map[string]string{AnnPrometheus: "true", AnnPrometheusPort: "8428"}},
		Spec: corev1.ServiceSpec{Ports: []corev1.ServicePort{{Name: "http", Port: 8428}}}})
	_ = svcs.Add(&corev1.Service{ObjectMeta: metav1.ObjectMeta{Namespace: "obs", Name: "plain"},
		Spec: corev1.ServiceSpec{Ports: []corev1.ServicePort{{Name: "web", Port: 9090}}}})

	proms := cache.NewIndexer(cache.MetaNamespaceKeyFunc, cache.Indexers{})
	for _, u := range []*unstructured.Unstructured{
		promObject("monitoring", "k8s", map[string]string{"app.kubernetes.io/part-of": "kube-prometheus-stack", "secret-label": "x"},
			map[string]any{"version": "v3.5.0", "retention": "15d", "routePrefix": "/",
				"remoteWrite": []any{map[string]any{"url": "https://remote", "basicAuth": map[string]any{"password": map[string]any{"name": "s"}}}}}),
		promObject("monitoring", "other", nil, map[string]any{"web": map[string]any{"tlsConfig": map[string]any{"cert": map[string]any{}}}}),
		promObject("tenants", "prefixed", nil, map[string]any{"externalUrl": "https://prom.example/tenant-a/"}),
		promObject("tenants", "bad-prefix", nil, map[string]any{"routePrefix": "/../admin"}),
	} {
		s, _ := stripPrometheus(u)
		_ = proms.Add(s)
	}
	d := &discovery{svcs: listersv1.NewServiceLister(svcs), eps: eps}
	p := newPromDiscovery(nil, nil, inf, d, quietLog)
	p.clusterID = func() string { return testCluster }
	p.lister = cache.NewGenericLister(proms, gvrPrometheus.GroupResource())
	p.present = true
	return p
}

func TestPrometheusDiscoveryReport(t *testing.T) {
	p := promFixture(t)
	r := p.build()
	byName := map[string]int{}
	for i, in := range r.Instances {
		byName[in.Namespace+"/"+in.Name] = i
	}
	if len(r.Instances) != 5 {
		t.Fatalf("%d instances: %v", len(r.Instances), r.Instances)
	}
	k8s := r.Instances[byName["monitoring/k8s"]]
	if k8s.InstanceId != targetid.PrometheusID(testCluster, PromKindOperator, "monitoring", "k8s") || k8s.Kind != "operator" ||
		k8s.Service != "prometheus-operated" || k8s.Version != "v3.5.0" || k8s.Retention != "15d" || !k8s.KubePrometheusStack ||
		k8s.Tls || k8s.RoutePrefix != "" || k8s.ReadyEndpoints != 1 {
		t.Fatalf("k8s: %+v", k8s)
	}
	if o := r.Instances[byName["monitoring/other"]]; !o.Tls || o.ReadyEndpoints != 0 {
		t.Fatalf("other: %+v", o)
	}
	if pr := r.Instances[byName["tenants/prefixed"]]; pr.RoutePrefix != "/tenant-a" {
		t.Fatalf("externalUrl's path is the route prefix: %+v", pr)
	}
	vm := r.Instances[byName["obs/vm"]]
	if vm.Kind != "annotation" || vm.Port != 8428 || vm.ReadyEndpoints != 1 || vm.InstanceId != targetid.PrometheusID(testCluster, PromKindAnnotation, "obs", "vm") {
		t.Fatalf("vm: %+v", vm)
	}
	if _, ok := byName["obs/plain"]; ok {
		t.Fatal("a Service without the annotation is an instance")
	}
}

// Whatever instance the server names, only one this agent discovered
// resolves, and only to an address it may dial.
func TestPrometheusTunnelResolve(t *testing.T) {
	p := promFixture(t)
	k8s := targetid.PrometheusID(testCluster, PromKindOperator, "monitoring", "k8s")
	got, err := p.resolve(k8s)
	if err != nil || got.Addr != "10.0.0.5:9090" || got.Prefix != "" {
		t.Fatalf("k8s: %+v %v", got, err)
	}
	vm, err := p.resolve(targetid.PrometheusID(testCluster, PromKindAnnotation, "obs", "vm"))
	if err != nil || vm.Addr != "10.1.0.4:8428" {
		t.Fatalf("vm: %+v %v", vm, err)
	}
	for _, id := range []string{
		targetid.PrometheusID(testCluster, PromKindOperator, "monitoring", "other"),   // TLS
		targetid.PrometheusID(testCluster, PromKindOperator, "tenants", "bad-prefix"), // its prefix
		targetid.PrometheusID(testCluster, PromKindOperator, "tenants", "prefixed"),   // no endpoint
		targetid.PrometheusID("c2", PromKindOperator, "monitoring", "k8s"),            // another cluster
		targetid.PrometheusID(testCluster, PromKindAnnotation, "monitoring", "k8s"),   // another kind
		targetid.PrometheusID(testCluster, PromKindAnnotation, "obs", "plain"),        // not annotated
		"", k8s + " ", strings.ToUpper(k8s), "../" + k8s,
	} {
		if r, err := p.resolve(id); err == nil {
			t.Errorf("%q resolved to %+v", id, r)
		}
	}
	if err := quick.Check(func(id string) bool {
		_, err := p.resolve(id)
		return err != nil
	}, &quick.Config{MaxCount: 5000}); err != nil {
		t.Fatal(err)
	}
	// An annotated Service without a usable port is listed, never read.
	svc := &corev1.Service{ObjectMeta: metav1.ObjectMeta{Namespace: "x", Name: "y", Annotations: map[string]string{AnnPrometheus: "TRUE",
		AnnPrometheusPort: "metrics"}}, Spec: corev1.ServiceSpec{Ports: []corev1.ServicePort{{Name: "web", Port: 9090}}}}
	if e, ok := annotationEntry(testCluster, svc); !ok || e.problem == "" {
		t.Fatalf("a missing named port: %+v %v", e, ok)
	}
}

// The transform keeps nothing but the fields Metrics reads: no remote
// write, credentials or other labels enter the cache.
func TestStripPrometheus(t *testing.T) {
	u := promObject("monitoring", "k8s", map[string]string{"app": "kube-prometheus-stack-prometheus", "team": "secret"},
		map[string]any{"version": "v3.5.0", "routePrefix": "/x", "retention": "15d", "portName": "web", "listenLocal": false,
			"externalUrl":             "https://user:pass@prom.example/p?token=abc",
			"remoteWrite":             []any{map[string]any{"url": "https://remote", "bearerToken": "canary-token"}},
			"additionalScrapeConfigs": map[string]any{"name": "scrape-secret", "key": "k"},
			"web":                     map[string]any{"tlsConfig": map[string]any{"keySecret": map[string]any{"name": "tls"}}}})
	u.SetAnnotations(map[string]string{"kubectl.kubernetes.io/last-applied-configuration": "canary-token"})
	out, err := stripPrometheus(u)
	if err != nil {
		t.Fatal(err)
	}
	b, _ := json.Marshal(out)
	for _, bad := range []string{"canary-token", "remote", "scrape-secret", "keySecret", "pass", "token=abc", "secret", "annotations"} {
		if strings.Contains(string(b), bad) {
			t.Fatalf("%q kept: %s", bad, b)
		}
	}
	for _, good := range []string{`"version":"v3.5.0"`, `"routePrefix":"/x"`, `"tls":true`, `"externalUrlPath":"/p"`, `"app":"kube-prometheus-stack-prometheus"`} {
		if !strings.Contains(string(b), good) {
			t.Fatalf("%s not kept: %s", good, b)
		}
	}
}

// openPrometheus refuses an instance it did not discover, a third tunnel
// and one over the agent's limit, and leaks no slot.
func TestOpenPrometheusRefuses(t *testing.T) {
	a := &Agent{cfg: Config{MaxTunnels: 16}}
	if !a.acquirePrometheus() || !a.acquirePrometheus() || a.acquirePrometheus() {
		t.Fatal("want exactly 2 Prometheus tunnels")
	}
	a.prometheusTunnels.Add(-1)
	if !a.acquirePrometheus() {
		t.Fatal("a released slot is free again")
	}

	var rejected []string
	var mu sync.Mutex
	a = &Agent{cfg: Config{MaxTunnels: 0}, prom: promFixture(t), log: quietLog}
	a.sendMu.Lock()
	a.control = &fakeControl{sent: func(m *pb.AgentMessage) {
		if r := m.GetTunnelRejected(); r != nil {
			mu.Lock()
			rejected = append(rejected, r.Reason)
			mu.Unlock()
		}
	}}
	a.sendMu.Unlock()
	a.openPrometheus(context.Background(), &pb.OpenPrometheus{TunnelId: "t1", InstanceId: "nope"})
	a.openPrometheus(context.Background(), &pb.OpenPrometheus{TunnelId: "t2",
		InstanceId: targetid.PrometheusID(testCluster, PromKindOperator, "monitoring", "k8s")})
	a.openPrometheus(context.Background(), &pb.OpenPrometheus{TunnelId: "t3",
		InstanceId: targetid.PrometheusID(testCluster, PromKindOperator, "monitoring", "other")})
	mu.Lock()
	defer mu.Unlock()
	if len(rejected) != 3 || rejected[0] != errPromUnknown.Error() || rejected[1] != "too many tunnels" ||
		!strings.Contains(rejected[2], "TLS") {
		t.Fatalf("rejected: %v", rejected)
	}
	if a.tunnels.Load() != 0 || a.prometheusTunnels.Load() != 0 {
		t.Fatalf("slots leaked: %d %d", a.tunnels.Load(), a.prometheusTunnels.Load())
	}
	// Without discovery, nothing is opened and the capability is off.
	a = &Agent{log: quietLog}
	a.sendMu.Lock()
	a.control = &fakeControl{sent: func(m *pb.AgentMessage) {
		if r := m.GetTunnelRejected(); r != nil {
			mu.Lock()
			rejected = append(rejected, r.Reason)
			mu.Unlock()
		}
	}}
	a.sendMu.Unlock()
	mu.Unlock()
	a.openPrometheus(context.Background(), &pb.OpenPrometheus{TunnelId: "t4", InstanceId: "x"})
	mu.Lock()
	if len(rejected) != 4 {
		t.Fatalf("rejected: %v", rejected)
	}
}

// Annotated Services cannot push the cluster's Prometheus out of the
// report: every operator instance comes first and is kept, annotation
// instances are at most 3 per namespace and 50 in all, and the report says
// how many were dropped (security review v0.11, finding 3).
func TestPrometheusReportKeepsOperatorInstances(t *testing.T) {
	inf := newKubeInformers(fake.NewClientset())
	_ = inf.pods.GetIndexer().Add(promPod("monitoring", "prometheus-main-0", "10.0.0.5", map[string]string{"operator.prometheus.io/name": "main"}, false))
	eps := cache.NewIndexer(cache.MetaNamespaceKeyFunc, cache.Indexers{})
	_ = eps.Add(promSlice("monitoring", "operated-a", promOperatedService, endpointSliceController, "web", 9090,
		promEP("10.0.0.5", "prometheus-main-0", true)))
	mainID := targetid.PrometheusID(testCluster, PromKindOperator, "monitoring", "main")
	svcs := cache.NewIndexer(cache.MetaNamespaceKeyFunc, cache.Indexers{cache.NamespaceIndex: cache.MetaNamespaceIndexFunc})
	annotated := func(ns string, n int, before bool) {
		for i, added := 0, 0; added < n; i++ {
			name := fmt.Sprintf("s%d", i)
			if before && targetid.PrometheusID(testCluster, PromKindAnnotation, ns, name) >= mainID {
				continue
			}
			added++
			_ = svcs.Add(&corev1.Service{ObjectMeta: metav1.ObjectMeta{Namespace: ns, Name: name,
				Annotations: map[string]string{AnnPrometheus: "true"}}, Spec: corev1.ServiceSpec{Ports: []corev1.ServicePort{{Name: "web", Port: 9090}}}})
		}
	}
	annotated("team-a", 50, true) // IDs chosen to sort before the cluster's Prometheus
	for i := 0; i < 15; i++ {
		annotated(fmt.Sprintf("ns-%02d", i), 3, false)
	}
	for i := 0; i < 5; i++ {
		annotated(fmt.Sprintf("zz-%d", i), 3, false) // past the 50 in all
	}
	proms := cache.NewIndexer(cache.MetaNamespaceKeyFunc, cache.Indexers{})
	s, _ := stripPrometheus(promObject("monitoring", "main", nil, map[string]any{"version": "v3.5.0"}))
	_ = proms.Add(s)
	p := newPromDiscovery(nil, nil, inf, &discovery{svcs: listersv1.NewServiceLister(svcs), eps: eps}, quietLog)
	p.clusterID = func() string { return testCluster }
	p.lister = cache.NewGenericLister(proms, gvrPrometheus.GroupResource())
	p.present = true

	r := p.build()
	perNS := map[string]int{}
	ann := 0
	for i, in := range r.Instances {
		if in.Kind == PromKindOperator {
			if i != 0 || in.InstanceId != mainID {
				t.Fatalf("the operator instance is not first: %d %s", i, in.Name)
			}
			continue
		}
		ann++
		perNS[in.Namespace]++
	}
	if len(r.Instances) == 0 || r.Instances[0].InstanceId != mainID {
		t.Fatal("the cluster's Prometheus is not in the report")
	}
	if perNS["team-a"] != 3 || ann != 50 {
		t.Fatalf("annotation instances: %d in all, %d of team-a", ann, perNS["team-a"])
	}
	if want := 50 + 15*3 + 5*3 - 50; int(r.Dropped) != want {
		t.Fatalf("dropped %d, want %d", r.Dropped, want)
	}
	if tgt, err := p.resolve(mainID); err != nil || tgt.Addr != "10.0.0.5:9090" {
		t.Fatalf("resolve: %v %v", tgt, err)
	}
	// An instance left out of the report still resolves: the server keeps
	// the one in use (finding 3), and the agent still dials only what it
	// discovered.
	if _, err := p.resolve(targetid.PrometheusID(testCluster, PromKindAnnotation, "zz-4", "s2")); err == errPromUnknown {
		t.Fatal("a dropped instance is unknown to resolve")
	}
}
