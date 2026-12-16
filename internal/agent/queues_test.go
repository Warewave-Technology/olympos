package agent

import (
	"context"
	"strings"
	"sync"
	"testing"
	"testing/quick"
	"time"

	appsv1 "k8s.io/api/apps/v1"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/client-go/kubernetes/fake"

	pb "github.com/Warewave-Technology/olympos/internal/gen/olympos/v1"
	"github.com/Warewave-Technology/olympos/internal/targetid"
)

const testCluster = "c1"

func i32(n int32) *int32 { return &n }

func ctrlUID(kind, name string, uid types.UID) []metav1.OwnerReference {
	t := true
	return []metav1.OwnerReference{{APIVersion: "apps/v1", Kind: kind, Name: name, UID: uid, Controller: &t}}
}

func natsSTS(ns, name string, uid types.UID, ann map[string]string, image string, ports ...corev1.ContainerPort) *appsv1.StatefulSet {
	return &appsv1.StatefulSet{
		ObjectMeta: metav1.ObjectMeta{Namespace: ns, Name: name, UID: uid, Annotations: ann},
		Spec: appsv1.StatefulSetSpec{Replicas: i32(3), Template: corev1.PodTemplateSpec{Spec: corev1.PodSpec{Containers: []corev1.Container{
			{Name: "nats", Image: image, Ports: ports, Env: []corev1.EnvVar{{Name: "NATS_PASS", Value: "canary-should-not-be-cached"}}},
		}}}},
	}
}

func natsPod(ns, name, ip string, owner []metav1.OwnerReference, ready bool) *corev1.Pod {
	st := corev1.ConditionFalse
	if ready {
		st = corev1.ConditionTrue
	}
	start := metav1.NewTime(time.Unix(1_700_000_000, 0))
	return &corev1.Pod{
		ObjectMeta: metav1.ObjectMeta{Namespace: ns, Name: name, OwnerReferences: owner, Annotations: map[string]string{"note": "dropped"}},
		Spec:       corev1.PodSpec{Containers: []corev1.Container{{Name: "nats", Image: "nats:2.11"}}},
		Status: corev1.PodStatus{Phase: corev1.PodRunning, PodIP: ip, StartTime: &start,
			Conditions: []corev1.PodCondition{{Type: corev1.PodReady, Status: st}, {Type: corev1.PodScheduled, Status: corev1.ConditionTrue}}},
	}
}

var monitorPort = corev1.ContainerPort{Name: "monitor", ContainerPort: 8222}

// queueFixture is a cluster with:
//   - msg/nats: an annotated StatefulSet, pods nats-0 (ready) and nats-1;
//   - msg/web: a Deployment annotated with a queue name and port 8223, pod via a ReplicaSet;
//   - sandbox/nats-test: a candidate (image nats, monitor port, no annotation);
//   - other pods: a pod claiming msg/nats with a wrong UID, a host-network pod of msg/nats,
//     a pod with a loopback IP, an unrelated pod, a finished pod.
func queueFixture() []runtime.Object {
	ann := map[string]string{AnnQueue: "nats", "kubectl.kubernetes.io/last-applied-configuration": "{\"canary\":1}"}
	sts := natsSTS("msg", "nats", "sts-uid", ann, "docker.io/library/nats:2.11.4-alpine", monitorPort, corev1.ContainerPort{Name: "client", ContainerPort: 4222})
	dep := &appsv1.Deployment{
		ObjectMeta: metav1.ObjectMeta{Namespace: "msg", Name: "web", UID: "dep-uid",
			Annotations: map[string]string{AnnQueue: "NATS", AnnQueueMonitorPort: "8223", AnnQueueName: "Orders bus"}},
		Spec: appsv1.DeploymentSpec{Replicas: i32(1), Template: corev1.PodTemplateSpec{Spec: corev1.PodSpec{Containers: []corev1.Container{
			{Name: "sidecar", Image: "busybox"}, {Name: "nats", Image: "registry.local:5000/mirror/nats:2.10.29@sha256:abc"},
		}}}},
	}
	rs := &appsv1.ReplicaSet{ObjectMeta: metav1.ObjectMeta{Namespace: "msg", Name: "web-5c6b8", UID: "rs-uid", OwnerReferences: ctrlUID("Deployment", "web", "dep-uid")}}
	cand := &appsv1.Deployment{
		ObjectMeta: metav1.ObjectMeta{Namespace: "sandbox", Name: "nats-test", UID: "cand-uid"},
		Spec: appsv1.DeploymentSpec{Template: corev1.PodTemplateSpec{Spec: corev1.PodSpec{Containers: []corev1.Container{
			{Name: "nats", Image: "nats:2.11.0", Ports: []corev1.ContainerPort{{Name: "mon", ContainerPort: 8222}}},
		}}}},
	}
	notNATS := natsSTS("msg", "redis", "redis-uid", nil, "redis:7", corev1.ContainerPort{Name: "monitor", ContainerPort: 8222})
	natsNoPort := natsSTS("msg", "nats-noport", "np-uid", nil, "nats:2.11", corev1.ContainerPort{Name: "client", ContainerPort: 4222})
	lookalike := natsSTS("msg", "nats-server", "ns-uid", nil, "synadia/nats-server:2.11", monitorPort)
	finished := natsPod("msg", "done", "10.0.0.9", nil, false)
	finished.Status.Phase = corev1.PodSucceeded
	hostNet := natsPod("msg", "nats-host", "192.168.1.10", ctrlUID("StatefulSet", "nats", "sts-uid"), true)
	hostNet.Spec.HostNetwork = true
	loop := natsPod("msg", "nats-loop", "127.0.0.1", ctrlUID("StatefulSet", "nats", "sts-uid"), true)
	link := natsPod("msg", "nats-meta", "169.254.169.254", ctrlUID("StatefulSet", "nats", "sts-uid"), true)
	return []runtime.Object{sts, dep, rs, cand, notNATS, natsNoPort, lookalike,
		natsPod("msg", "nats-0", "10.0.0.10", ctrlUID("StatefulSet", "nats", "sts-uid"), true),
		natsPod("msg", "nats-1", "10.0.0.11", ctrlUID("StatefulSet", "nats", "sts-uid"), false),
		natsPod("msg", "web-5c6b8-x1", "10.0.0.20", ctrlUID("ReplicaSet", "web-5c6b8", "rs-uid"), true),
		natsPod("msg", "forged", "10.0.0.30", ctrlUID("StatefulSet", "nats", "other-uid"), true),
		natsPod("sandbox", "nats-test-abc", "10.0.1.5", nil, true),
		natsPod("shop", "api-1", "10.0.2.1", nil, true),
		finished, hostNet, loop, link,
	}
}

func startQueues(t testing.TB, objs ...runtime.Object) (*queueDiscovery, *fake.Clientset) {
	t.Helper()
	kube := fake.NewClientset(objs...)
	inf := newKubeInformers(kube)
	q := newQueueDiscovery(inf, quietLog, func() string { return testCluster })
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	inf.base = ctx
	if err := inf.start(ctx); err != nil {
		t.Fatal(err)
	}
	return q, kube
}

func TestImageName(t *testing.T) {
	for in, want := range map[string][2]string{
		"nats":                                 {"nats", "nats"},
		"nats:2.11.4-alpine":                   {"nats", "nats:2.11.4-alpine"},
		"docker.io/library/nats:2.11":          {"nats", "nats:2.11"},
		"registry.local:5000/mirror/nats:2.10": {"nats", "nats:2.10"},
		"registry.local:5000/nats":             {"nats", "nats"},
		"nats@sha256:abc":                      {"nats", "nats"},
		"nats:2.11@sha256:abc":                 {"nats", "nats:2.11"},
		"synadia/nats-server:2.11":             {"nats-server", "nats-server:2.11"},
		"natsio/prometheus-nats-exporter":      {"prometheus-nats-exporter", "prometheus-nats-exporter"},
		"":                                     {"", ""},
	} {
		n, nt := ImageName(in)
		if n != want[0] || nt != want[1] {
			t.Errorf("ImageName(%q) = %q, %q; want %q, %q", in, n, nt, want[0], want[1])
		}
	}
}

// The workload transform keeps the queue annotations, replicas, images and
// ports and nothing else; the pod transform keeps the IP, host network,
// start time and Ready, and drops annotations and env.
func TestQueueStripTransforms(t *testing.T) {
	sts := natsSTS("msg", "nats", "u", map[string]string{AnnQueue: "nats", AnnQueueName: "bus", AnnQueueMonitorPort: "8222",
		"olympos.io/queuex": "no", "kubectl.kubernetes.io/last-applied-configuration": "canary"}, "nats:2.11", monitorPort)
	o, _ := stripWorkload(sts)
	o, _ = stripWorkload(o) // idempotent
	s := o.(*appsv1.StatefulSet)
	if len(s.Annotations) != 3 || s.Annotations[AnnQueueName] != "bus" || s.Annotations["olympos.io/queuex"] != "" {
		t.Fatalf("annotations: %v", s.Annotations)
	}
	c := s.Spec.Template.Spec.Containers[0]
	if *s.Spec.Replicas != 3 || c.Image != "nats:2.11" || c.Ports[0].Name != "monitor" || len(c.Env) != 0 {
		t.Fatalf("workload: %+v", s.Spec)
	}
	ds, _ := stripWorkload(&appsv1.DaemonSet{ObjectMeta: metav1.ObjectMeta{Name: "d", Annotations: map[string]string{AnnQueue: "nats"}}})
	if len(ds.(*appsv1.DaemonSet).Annotations) != 0 {
		t.Fatal("a DaemonSet keeps no annotation")
	}
	p := natsPod("msg", "nats-0", "10.0.0.10", nil, true)
	p.Spec.HostNetwork = true
	p.Spec.Containers[0].Env = []corev1.EnvVar{{Name: "X", Value: "canary"}}
	po, _ := stripPod(p)
	po, _ = stripPod(po)
	sp := po.(*corev1.Pod)
	if sp.Status.PodIP != "10.0.0.10" || !sp.Spec.HostNetwork || sp.Status.StartTime == nil || !podReady(sp) || len(sp.Status.Conditions) != 1 ||
		len(sp.Annotations) != 0 || len(sp.Spec.Containers[0].Env) != 0 {
		t.Fatalf("pod: %+v", sp)
	}
}

func TestQueueWorkloadsReport(t *testing.T) {
	q, _ := startQueues(t, queueFixture()...)
	rep, addrs := q.build()
	byName := map[string]*pb.QueueWorkload{}
	for _, w := range rep.Workloads {
		byName[w.Namespace+"/"+w.Name] = w
	}
	if len(byName) != 3 {
		t.Fatalf("want nats, web and the candidate, got %v", rep.Workloads)
	}
	nats := byName["msg/nats"]
	if !nats.Annotated || nats.Kind != "StatefulSet" || nats.QueueId != targetid.QueueID(testCluster, "msg", "StatefulSet", "nats") ||
		nats.MonitorPort != 8222 || nats.Image != "nats:2.11.4-alpine" || nats.Replicas != 3 || nats.DisplayName != "nats" {
		t.Fatalf("nats: %v", nats)
	}
	var pods []string
	for _, p := range nats.Pods {
		pods = append(pods, p.Name)
		if p.StartedUnix != 1_700_000_000 {
			t.Fatalf("started: %v", p)
		}
	}
	// The forged pod (wrong UID) is not the workload's; host-network and
	// loopback pods are listed (they are its pods) but never dialled.
	if strings.Join(pods, ",") != "nats-0,nats-1,nats-host,nats-loop,nats-meta" || !nats.Pods[0].Ready || nats.Pods[1].Ready {
		t.Fatalf("pods: %v", nats.Pods)
	}
	web := byName["msg/web"]
	if !web.Annotated || web.MonitorPort != 8223 || web.DisplayName != "Orders bus" || web.Image != "nats:2.10.29" ||
		len(web.Pods) != 1 || web.Pods[0].Name != "web-5c6b8-x1" {
		t.Fatalf("web: %v", web)
	}
	cand := byName["sandbox/nats-test"]
	if cand.Annotated || cand.QueueId != "" || cand.MonitorPort != 8222 || len(cand.Pods) != 0 || cand.Image != "nats:2.11.0" {
		t.Fatalf("candidate: %v", cand)
	}
	// The index: no host-network, finished, loopback or link-local pod.
	got := map[string]string{}
	for _, a := range addrs.Addresses {
		got[a.Ip] = a.Namespace + "/" + a.Pod + " " + a.OwnerKind + "/" + a.OwnerName
	}
	want := map[string]string{
		"10.0.0.10": "msg/nats-0 StatefulSet/nats", "10.0.0.11": "msg/nats-1 StatefulSet/nats",
		"10.0.0.20": "msg/web-5c6b8-x1 Deployment/web", "10.0.0.30": "msg/forged StatefulSet/nats",
		"10.0.1.5": "sandbox/nats-test-abc Pod/nats-test-abc", "10.0.2.1": "shop/api-1 Pod/api-1",
	}
	if len(got) != len(want) {
		t.Fatalf("index: %v", got)
	}
	for ip, w := range want {
		if got[ip] != w {
			t.Fatalf("index %s = %q, want %q", ip, got[ip], w)
		}
	}
}

// Without an annotated workload the index is empty, candidates or not.
func TestPodAddressesOnlyWithAnnotatedWorkload(t *testing.T) {
	var objs []runtime.Object
	for _, o := range queueFixture() {
		if w, ok := o.(*appsv1.StatefulSet); ok && w.Name == "nats" {
			continue
		}
		if w, ok := o.(*appsv1.Deployment); ok && w.Name == "web" {
			continue
		}
		objs = append(objs, o)
	}
	q, _ := startQueues(t, objs...)
	rep, addrs := q.build()
	if len(rep.Workloads) != 1 || rep.Workloads[0].Annotated || len(addrs.Addresses) != 0 {
		t.Fatalf("workloads %v, addresses %v", rep.Workloads, addrs.Addresses)
	}
}

func TestQueueWorkloadPorts(t *testing.T) {
	for ann, want := range map[string]int32{"": 8222, "8222": 8222, " 9222 ": 9222, "4222": 4222, "monitor": 0, "0": 0, "70000": 0, "-1": 0} {
		w := queueWorkload{kind: "StatefulSet", namespace: "n", name: "x", annotations: map[string]string{AnnQueue: "nats"}}
		if ann != "" {
			w.annotations[AnnQueueMonitorPort] = ann
		}
		if got := w.monitorPort(); got != want {
			t.Errorf("port %q = %d, want %d", ann, got, want)
		}
	}
	for port, ok := range map[int32]bool{8222: true, 9222: true, 4222: false, 6222: false, 7422: false, 7222: false, 1883: false, 8883: false,
		0: false, -1: false, 65536: false} {
		if MonitorPortAllowed(port) != ok {
			t.Errorf("MonitorPortAllowed(%d) != %v", port, ok)
		}
	}
	// A display name with control characters or too long falls back to the name.
	w := queueWorkload{kind: "StatefulSet", namespace: "n", name: "x", annotations: map[string]string{AnnQueue: "nats", AnnQueueName: "a\nb"}}
	if qw, _ := queueWorkloadFor(testCluster, w); qw.DisplayName != "x" {
		t.Fatal(qw.DisplayName)
	}
	w.annotations[AnnQueue] = "kafka"
	if _, ok := queueWorkloadFor(testCluster, w); ok {
		t.Fatal("olympos.io/queue: kafka is not a NATS workload")
	}
}

func TestResolveMonitor(t *testing.T) {
	q, _ := startQueues(t, queueFixture()...)
	natsID := targetid.QueueID(testCluster, "msg", "StatefulSet", "nats")
	webID := targetid.QueueID(testCluster, "msg", "Deployment", "web")
	candID := targetid.QueueID(testCluster, "sandbox", "Deployment", "nats-test")
	cases := []struct {
		id, pod, addr string
		err           error
	}{
		{natsID, "nats-0", "10.0.0.10:8222", nil},
		{natsID, "nats-1", "10.0.0.11:8222", nil}, // not ready: still read, the answer says so
		{webID, "web-5c6b8-x1", "10.0.0.20:8223", nil},
		{natsID, "forged", "", errQueuePod},
		{natsID, "web-5c6b8-x1", "", errQueuePod},
		{natsID, "api-1", "", errQueuePod},
		{natsID, "../shop/api-1", "", errQueuePod},
		{natsID, "", "", errQueuePod},
		{natsID, "nats-host", "", errQueueHostNet},
		{natsID, "nats-loop", "", errQueuePodNoAddr},
		{natsID, "nats-meta", "", errQueuePodNoAddr},
		{candID, "nats-test-abc", "", errQueueUnknown},
		{targetid.QueueID("c2", "msg", "StatefulSet", "nats"), "nats-0", "", errQueueUnknown},
		{"", "nats-0", "", errQueueUnknown},
		{targetid.Compute(testCluster, "msg", "nats", 8222), "nats-0", "", errQueueUnknown},
	}
	for _, c := range cases {
		addr, err := q.resolveMonitor(c.id, c.pod)
		if addr != c.addr || err != c.err {
			t.Errorf("resolveMonitor(%s, %q) = %q, %v; want %q, %v", c.id[:min(8, len(c.id))], c.pod, addr, err, c.addr, c.err)
		}
	}
}

// NATS's default client, route, leafnode and gateway ports and the
// default MQTT ports are refused even when the annotation names one.
func TestResolveMonitorRefusesNATSPorts(t *testing.T) {
	for _, port := range []string{"4222", "6222", "7422", "7222", "1883", "8883", "not-a-port", "0"} {
		sts := natsSTS("msg", "nats", "sts-uid", map[string]string{AnnQueue: "nats", AnnQueueMonitorPort: port}, "nats:2.11")
		q, _ := startQueues(t, sts, natsPod("msg", "nats-0", "10.0.0.10", ctrlUID("StatefulSet", "nats", "sts-uid"), true))
		if addr, err := q.resolveMonitor(targetid.QueueID(testCluster, "msg", "StatefulSet", "nats"), "nats-0"); err != errQueuePort {
			t.Errorf("port %s: %q, %v", port, addr, err)
		}
	}
}

// A pod that has not started or has ended is refused, and so is a pod whose
// IP another live pod holds: an ended pod keeps its last IP in its status
// after its sandbox is gone, and the network may give that IP to any pod
// (docs/security-review-v0.9.md finding 2). The workload's pods leave out
// the ended ones.
func TestResolveMonitorPodLifecycle(t *testing.T) {
	// The review's case: an evicted pod of msg/web whose IP 10.0.2.1 is now
	// shop/api-1's.
	evicted := natsPod("msg", "web-5c6b8-old", "10.0.2.1", ctrlUID("ReplicaSet", "web-5c6b8", "rs-uid"), false)
	evicted.Status.Phase = corev1.PodFailed
	succeeded := natsPod("msg", "nats-5", "10.0.0.15", ctrlUID("StatefulSet", "nats", "sts-uid"), false)
	succeeded.Status.Phase = corev1.PodSucceeded
	pending := natsPod("msg", "nats-2", "10.0.0.12", ctrlUID("StatefulSet", "nats", "sts-uid"), false)
	pending.Status.Phase = corev1.PodPending
	// A running pod of msg/nats whose cached IP is now forged's (the cache
	// is behind).
	stale := natsPod("msg", "nats-3", "10.0.0.30", ctrlUID("StatefulSet", "nats", "sts-uid"), true)
	// A pod that ended with nats-0's IP does not make nats-0's IP stale.
	gone := natsPod("other", "batch-1", "10.0.0.10", nil, false)
	gone.Status.Phase = corev1.PodSucceeded
	q, _ := startQueues(t, append(queueFixture(), evicted, succeeded, pending, stale, gone)...)
	natsID := targetid.QueueID(testCluster, "msg", "StatefulSet", "nats")
	webID := targetid.QueueID(testCluster, "msg", "Deployment", "web")
	for _, c := range []struct {
		id, pod, addr string
		err           error
	}{
		{webID, "web-5c6b8-old", "", errQueuePodPhase},
		{natsID, "nats-5", "", errQueuePodPhase},
		{natsID, "nats-2", "", errQueuePodPhase},
		{natsID, "nats-3", "", errQueuePodIP},
		{natsID, "nats-0", "10.0.0.10:8222", nil},
		{natsID, "nats-1", "10.0.0.11:8222", nil},
		{webID, "web-5c6b8-x1", "10.0.0.20:8223", nil},
	} {
		addr, err := q.resolveMonitor(c.id, c.pod)
		if addr != c.addr || err != c.err {
			t.Errorf("resolveMonitor(%s) = %q, %v; want %q, %v", c.pod, addr, err, c.addr, c.err)
		}
	}
	rep, _ := q.build()
	pods := map[string][]string{}
	for _, w := range rep.Workloads {
		for _, p := range w.Pods {
			pods[w.Name] = append(pods[w.Name], p.Name)
		}
	}
	if got := strings.Join(pods["web"], ","); got != "web-5c6b8-x1" {
		t.Errorf("web pods %q: an ended pod is reported", got)
	}
	if got := strings.Join(pods["nats"], ","); got != "nats-0,nats-1,nats-2,nats-3,nats-host,nats-loop,nats-meta" { // not nats-5, which ended
		t.Errorf("nats pods %q", got)
	}
}

// Like TestTunnelAllowlist: whatever the server names, only a pod of an
// annotated workload of this agent resolves (property), also while the
// annotation comes and goes (run with -race).
func TestQueueMonitorAllowlist(t *testing.T) {
	q, kube := startQueues(t, queueFixture()...)
	natsID := targetid.QueueID(testCluster, "msg", "StatefulSet", "nats")
	webID := targetid.QueueID(testCluster, "msg", "Deployment", "web")
	allowed := map[[2]string]bool{{natsID, "nats-0"}: true, {natsID, "nats-1"}: true, {webID, "web-5c6b8-x1"}: true}
	prop := func(id, pod string) bool {
		_, err := q.resolveMonitor(id, pod)
		return err != nil || allowed[[2]string{id, pod}]
	}
	if err := quick.Check(prop, &quick.Config{MaxCount: 20000}); err != nil {
		t.Fatal(err)
	}
	podNames := []string{"nats-0", "nats-1", "nats-host", "nats-loop", "nats-meta", "forged", "web-5c6b8-x1", "nats-test-abc", "api-1", "done"}
	ids := []string{natsID, webID, targetid.QueueID(testCluster, "sandbox", "Deployment", "nats-test"), targetid.QueueID(testCluster, "msg", "StatefulSet", "redis")}
	for _, id := range ids {
		for _, p := range podNames {
			if !prop(id, p) {
				t.Fatalf("%s/%s resolved", id[:8], p)
			}
		}
	}

	// The annotation goes: the workload's pods are refused from then on.
	var wg sync.WaitGroup
	stop := make(chan struct{})
	for i := 0; i < 4; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for {
				select {
				case <-stop:
					return
				default:
					_, _ = q.resolveMonitor(natsID, "nats-0")
				}
			}
		}()
	}
	ctx := context.Background()
	sts, err := kube.AppsV1().StatefulSets("msg").Get(ctx, "nats", metav1.GetOptions{})
	if err != nil {
		t.Fatal(err)
	}
	sts.Annotations = nil
	if _, err := kube.AppsV1().StatefulSets("msg").Update(ctx, sts, metav1.UpdateOptions{}); err != nil {
		t.Fatal(err)
	}
	deadline := time.Now().Add(5 * time.Second)
	for {
		if _, err := q.resolveMonitor(natsID, "nats-0"); err == errQueueUnknown {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("unannotated workload still resolves")
		}
		time.Sleep(10 * time.Millisecond)
	}
	close(stop)
	wg.Wait()
}

// The reports go out when the session starts and again on a change; the
// index empties when the last annotation goes.
func TestQueueDiscoveryRun(t *testing.T) {
	q, kube := startQueues(t, queueFixture()...)
	q.debounce = 10 * time.Millisecond
	msgs := make(chan *pb.AgentMessage, 16)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go func() { _ = q.run(ctx, func(m *pb.AgentMessage) error { msgs <- m; return nil }) }()
	next := func() *pb.AgentMessage {
		select {
		case m := <-msgs:
			return m
		case <-time.After(5 * time.Second):
			t.Fatal("no message")
		}
		return nil
	}
	if w := next().GetQueueWorkloads(); len(w.GetWorkloads()) != 3 {
		t.Fatalf("first: %v", w)
	}
	if a := next().GetPodAddresses(); len(a.GetAddresses()) == 0 {
		t.Fatal("no index")
	}
	for _, x := range []struct{ kind, name string }{{"sts", "nats"}, {"dep", "web"}} {
		if x.kind == "sts" {
			o, _ := kube.AppsV1().StatefulSets("msg").Get(ctx, x.name, metav1.GetOptions{})
			o.Annotations = nil
			_, _ = kube.AppsV1().StatefulSets("msg").Update(ctx, o, metav1.UpdateOptions{})
		} else {
			o, _ := kube.AppsV1().Deployments("msg").Get(ctx, x.name, metav1.GetOptions{})
			o.Annotations = nil
			_, _ = kube.AppsV1().Deployments("msg").Update(ctx, o, metav1.UpdateOptions{})
		}
	}
	deadline := time.After(5 * time.Second)
	for {
		select {
		case m := <-msgs:
			if a := m.GetPodAddresses(); a != nil && len(a.Addresses) == 0 {
				return
			}
		case <-deadline:
			t.Fatal("the index was not emptied")
		}
	}
}
