package agent

// Queues discovery (SPEC §21.2, docs/design/queues-nats.md): StatefulSets
// and Deployments annotated olympos.io/queue: nats, candidates (an image
// named nats and a monitor port, no annotation; never read) and, while an
// annotated workload exists, the pod address index. The workloads and pods
// come from the shared informers, stripped first (stripWorkload, stripPod):
// the only annotations they keep are the three below.

import (
	"context"
	"errors"
	"log/slog"
	"net"
	"sort"
	"strconv"
	"strings"
	"time"

	"google.golang.org/protobuf/proto"
	appsv1 "k8s.io/api/apps/v1"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/client-go/tools/cache"

	pb "github.com/Warewave-Technology/olympos/internal/gen/olympos/v1"
	"github.com/Warewave-Technology/olympos/internal/targetid"
)

// Queue annotations (SPEC §5). They go on the workload, not on a Service.
const (
	AnnQueue            = "olympos.io/queue"
	AnnQueueMonitorPort = "olympos.io/queue-monitor-port"
	AnnQueueName        = "olympos.io/queue-name"
	// DefaultQueueMonitorPort is NATS's monitoring port by convention.
	DefaultQueueMonitorPort = 8222
)

// Bounds on what one report carries.
const (
	maxQueueWorkloads = 500
	maxQueuePods      = 256
	maxPodAddresses   = 50000
	maxQueueNameLen   = 253
)

// forbiddenMonitorPorts are NATS's default client (4222), route (6222),
// leafnode (7422) and gateway (7222) ports and the default MQTT ports (1883,
// 8883): the monitor tunnel never dials them, whatever an annotation says.
var forbiddenMonitorPorts = map[int32]bool{4222: true, 6222: true, 7422: true, 7222: true, 1883: true, 8883: true}

// MonitorPortAllowed reports whether the monitor tunnel may dial port.
func MonitorPortAllowed(port int32) bool {
	return port > 0 && port <= 65535 && !forbiddenMonitorPorts[port]
}

// queueAnnotations keeps exactly the queue annotations of a workload.
func queueAnnotations(in map[string]string) map[string]string {
	var out map[string]string
	for _, k := range []string{AnnQueue, AnnQueueMonitorPort, AnnQueueName} {
		if v, ok := in[k]; ok {
			if out == nil {
				out = map[string]string{}
			}
			out[k] = v
		}
	}
	return out
}

// ImageName returns the name of an image reference without registry, path,
// tag or digest ("docker.io/library/nats:2.11-alpine" → "nats"), and its
// name and tag ("nats:2.11-alpine").
func ImageName(ref string) (name, nameTag string) {
	ref = strings.TrimSpace(ref)
	if at := strings.Index(ref, "@"); at >= 0 {
		ref = ref[:at]
	}
	if i := strings.LastIndex(ref, "/"); i >= 0 {
		ref = ref[i+1:]
	}
	name = ref
	if i := strings.Index(name, ":"); i >= 0 {
		name = name[:i]
	}
	return name, ref
}

// queueWorkload is a Deployment or StatefulSet as Queues sees it.
type queueWorkload struct {
	kind, namespace, name string
	uid                   types.UID
	replicas              int32
	annotations           map[string]string
	containers            []corev1.Container
}

func toQueueWorkload(o any) (queueWorkload, bool) {
	replicas := func(r *int32) int32 {
		if r == nil {
			return 1
		}
		return *r
	}
	switch w := o.(type) {
	case *appsv1.StatefulSet:
		return queueWorkload{"StatefulSet", w.Namespace, w.Name, w.UID, replicas(w.Spec.Replicas), w.Annotations, w.Spec.Template.Spec.Containers}, true
	case *appsv1.Deployment:
		return queueWorkload{"Deployment", w.Namespace, w.Name, w.UID, replicas(w.Spec.Replicas), w.Annotations, w.Spec.Template.Spec.Containers}, true
	}
	return queueWorkload{}, false
}

func (w queueWorkload) annotated() bool {
	return strings.EqualFold(strings.TrimSpace(w.annotations[AnnQueue]), "nats")
}

// monitorPort is the annotated port (default 8222); 0 when the annotation
// is not a port number.
func (w queueWorkload) monitorPort() int32 {
	v := strings.TrimSpace(w.annotations[AnnQueueMonitorPort])
	if v == "" {
		return DefaultQueueMonitorPort
	}
	n, err := strconv.Atoi(v)
	if err != nil || n < 1 || n > 65535 {
		return 0
	}
	return int32(n)
}

// natsContainer is the first container with an image named nats.
func (w queueWorkload) natsContainer() (corev1.Container, bool) {
	for _, c := range w.containers {
		if n, _ := ImageName(c.Image); n == "nats" {
			return c, true
		}
	}
	return corev1.Container{}, false
}

// candidatePort is the port of a nats container named monitor, or 8222 if
// it declares that number; ok is false when it declares neither.
func candidatePort(c corev1.Container) (int32, bool) {
	found := false
	for _, p := range c.Ports {
		if p.Name == "monitor" && p.ContainerPort > 0 {
			return p.ContainerPort, true
		}
		if p.ContainerPort == DefaultQueueMonitorPort {
			found = true
		}
	}
	return DefaultQueueMonitorPort, found
}

// QueueWorkloadFor describes a workload for the QueueWorkloads report: an
// annotated one (pods filled in by the caller) or a candidate. ok is false
// for every other workload.
func queueWorkloadFor(clusterID string, w queueWorkload) (*pb.QueueWorkload, bool) {
	out := &pb.QueueWorkload{Namespace: w.namespace, Kind: w.kind, Name: w.name, Replicas: w.replicas}
	nc, isNATS := w.natsContainer()
	if w.annotated() {
		out.Annotated = true
		out.QueueId = targetid.QueueID(clusterID, w.namespace, w.kind, w.name)
		out.MonitorPort = w.monitorPort()
		out.DisplayName = w.name
		if n := strings.TrimSpace(w.annotations[AnnQueueName]); n != "" && len(n) <= maxQueueNameLen && printable(n) {
			out.DisplayName = n
		}
		if !isNATS && len(w.containers) > 0 {
			nc = w.containers[0]
		}
		_, out.Image = ImageName(nc.Image)
		return out, true
	}
	if !isNATS {
		return nil, false
	}
	port, ok := candidatePort(nc)
	if !ok {
		return nil, false
	}
	out.MonitorPort, out.DisplayName = port, w.name
	_, out.Image = ImageName(nc.Image)
	return out, true
}

func printable(s string) bool {
	for _, r := range s {
		if r < 0x20 || r == 0x7f {
			return false
		}
	}
	return true
}

// ownedBy reports whether a pod belongs to the workload: its controller is
// the StatefulSet itself, or a cached ReplicaSet whose controller is the
// Deployment, each matched by name and UID. The pod-template-hash guess of
// ResolveOwner is not enough here: this check decides what the agent dials.
func ownedBy(p *corev1.Pod, w queueWorkload, rs cache.Indexer) bool {
	if p.Namespace != w.namespace || w.uid == "" {
		return false
	}
	ref := metav1.GetControllerOf(p)
	if ref == nil || ref.UID == "" {
		return false
	}
	switch w.kind {
	case "StatefulSet":
		return ref.Kind == "StatefulSet" && ref.Name == w.name && ref.UID == w.uid
	case "Deployment":
		if ref.Kind != "ReplicaSet" || rs == nil {
			return false
		}
		o, exists, err := rs.GetByKey(p.Namespace + "/" + ref.Name)
		if err != nil || !exists {
			return false
		}
		r, ok := o.(*appsv1.ReplicaSet)
		if !ok || r.UID != ref.UID {
			return false
		}
		owner := metav1.GetControllerOf(r)
		return owner != nil && owner.Kind == "Deployment" && owner.Name == w.name && owner.UID == w.uid
	}
	return false
}

func podReady(p *corev1.Pod) bool {
	for _, c := range p.Status.Conditions {
		if c.Type == corev1.PodReady {
			return c.Status == corev1.ConditionTrue
		}
	}
	return false
}

// usableIP is a pod IP the agent may dial or index: an IP literal that is
// not loopback, link-local (cloud metadata), unspecified or multicast.
func usableIP(s string) (net.IP, bool) {
	ip := net.ParseIP(s)
	if ip == nil || ip.IsLoopback() || ip.IsLinkLocalUnicast() || ip.IsLinkLocalMulticast() || ip.IsInterfaceLocalMulticast() ||
		ip.IsUnspecified() || ip.IsMulticast() {
		return nil, false
	}
	return ip, true
}

// queueDiscovery builds the Queues reports and resolves monitor tunnels.
type queueDiscovery struct {
	inf       *kubeInformers
	log       *slog.Logger
	changed   signal
	clusterID func() string
	debounce  time.Duration
}

func newQueueDiscovery(inf *kubeInformers, log *slog.Logger, clusterID func() string) *queueDiscovery {
	q := &queueDiscovery{inf: inf, log: log, changed: newSignal(), clusterID: clusterID, debounce: 10 * time.Second}
	_, _ = inf.deploys.AddEventHandler(q.changed.handler())
	_, _ = inf.sts.AddEventHandler(q.changed.handler())
	_, _ = inf.rs.AddEventHandler(q.changed.handler())
	_, _ = inf.pods.AddEventHandler(cache.ResourceEventHandlerFuncs{
		AddFunc: func(any) { q.changed.poke() },
		UpdateFunc: func(o, n any) {
			op, ok1 := o.(*corev1.Pod)
			np, ok2 := n.(*corev1.Pod)
			if !ok1 || !ok2 || podQueueSignature(op) != podQueueSignature(np) {
				q.changed.poke()
			}
		},
		DeleteFunc: func(any) { q.changed.poke() },
	})
	return q
}

// podQueueSignature changes when anything the Queues reports read changes.
func podQueueSignature(p *corev1.Pod) string {
	var b strings.Builder
	for _, r := range p.OwnerReferences {
		b.WriteString(r.Kind + "/" + r.Name + "/" + string(r.UID) + ";")
	}
	b.WriteString(p.Status.PodIP + ";" + string(p.Status.Phase) + ";" + strconv.FormatBool(p.Spec.HostNetwork) + ";" + strconv.FormatBool(podReady(p)))
	if p.Status.StartTime != nil {
		b.WriteString(";" + strconv.FormatInt(p.Status.StartTime.Unix(), 10))
	}
	return b.String()
}

func (q *queueDiscovery) workloads() []queueWorkload {
	var out []queueWorkload
	for _, inf := range []cache.SharedIndexInformer{q.inf.sts, q.inf.deploys} {
		for _, o := range inf.GetStore().List() {
			if w, ok := toQueueWorkload(o); ok {
				out = append(out, w)
			}
		}
	}
	sort.Slice(out, func(i, j int) bool {
		a, b := out[i], out[j]
		if a.namespace != b.namespace {
			return a.namespace < b.namespace
		}
		if a.kind != b.kind {
			return a.kind < b.kind
		}
		return a.name < b.name
	})
	return out
}

// podsOf lists the workload's pods that have not ended: a pod in phase
// Succeeded or Failed keeps its last IP after its sandbox is gone, and the
// network may have given that IP to another pod.
func (q *queueDiscovery) podsOf(w queueWorkload) []*corev1.Pod {
	objs, _ := q.inf.pods.GetIndexer().ByIndex(cache.NamespaceIndex, w.namespace)
	var out []*corev1.Pod
	for _, o := range objs {
		if p, ok := o.(*corev1.Pod); ok && !podEnded(p) && ownedBy(p, w, q.inf.rs.GetIndexer()) {
			out = append(out, p)
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Name < out[j].Name })
	return out
}

// build returns the full QueueWorkloads report and the pod address index,
// which is empty while no workload is annotated.
func (q *queueDiscovery) build() (*pb.QueueWorkloads, *pb.PodAddresses) {
	cid := q.clusterID()
	rep := &pb.QueueWorkloads{}
	annotated := false
	for _, w := range q.workloads() {
		if len(rep.Workloads) == maxQueueWorkloads {
			q.log.Warn("queue workloads capped", "max", maxQueueWorkloads)
			break
		}
		qw, ok := queueWorkloadFor(cid, w)
		if !ok {
			continue
		}
		if qw.Annotated {
			annotated = true
			for _, p := range q.podsOf(w) {
				if len(qw.Pods) == maxQueuePods {
					break
				}
				qp := &pb.QueuePod{Name: p.Name, Ready: podReady(p)}
				if p.Status.StartTime != nil {
					qp.StartedUnix = p.Status.StartTime.Unix()
				}
				qw.Pods = append(qw.Pods, qp)
			}
		}
		rep.Workloads = append(rep.Workloads, qw)
	}
	addrs := &pb.PodAddresses{}
	if annotated {
		addrs.Addresses = q.podAddresses()
	}
	return rep, addrs
}

// podAddresses indexes the IPs of pods that are not on the host network and
// have not ended, one pod per IP (a running pod wins over a pending one).
func (q *queueDiscovery) podAddresses() []*pb.PodAddress {
	type entry struct {
		a       *pb.PodAddress
		running bool
	}
	byIP := map[string]entry{}
	rs := q.inf.rs.GetIndexer()
	for _, o := range q.inf.pods.GetStore().List() {
		p, ok := o.(*corev1.Pod)
		if !ok || p.Spec.HostNetwork || podEnded(p) {
			continue
		}
		ip, ok := usableIP(p.Status.PodIP)
		if !ok {
			continue
		}
		kind, name := ResolveOwner(p, rs)
		e := entry{&pb.PodAddress{Ip: ip.String(), Namespace: p.Namespace, Pod: p.Name, OwnerKind: kind, OwnerName: name}, p.Status.Phase == corev1.PodRunning}
		if old, dup := byIP[e.a.Ip]; dup && (old.running && !e.running ||
			old.running == e.running && old.a.Namespace+"/"+old.a.Pod < e.a.Namespace+"/"+e.a.Pod) {
			continue
		}
		byIP[e.a.Ip] = e
	}
	out := make([]*pb.PodAddress, 0, len(byIP))
	for _, e := range byIP {
		out = append(out, e.a)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Ip < out[j].Ip })
	if len(out) > maxPodAddresses {
		q.log.Warn("pod address index capped", "pods", len(out), "max", maxPodAddresses)
		out = out[:maxPodAddresses]
	}
	return out
}

// run sends both reports when the control session starts, again when they
// change (debounced) and every resendInterval.
func (q *queueDiscovery) run(ctx context.Context, send func(*pb.AgentMessage) error) error {
	if err := q.inf.start(ctx); err != nil {
		return err
	}
	var lastW *pb.QueueWorkloads
	var lastA *pb.PodAddresses
	emit := func(force bool) {
		w, a := q.build()
		if force || lastW == nil || !proto.Equal(lastW, w) {
			if send(&pb.AgentMessage{Msg: &pb.AgentMessage_QueueWorkloads{QueueWorkloads: w}}) == nil {
				lastW = w
			}
		}
		if force || lastA == nil || !proto.Equal(lastA, a) {
			if send(&pb.AgentMessage{Msg: &pb.AgentMessage_PodAddresses{PodAddresses: a}}) == nil {
				lastA = a
			}
		}
	}
	emit(true)
	t := time.NewTicker(resendInterval)
	defer t.Stop()
	var debounce <-chan time.Time
	for {
		select {
		case <-ctx.Done():
			return nil
		case <-q.changed:
			if debounce == nil {
				debounce = time.After(q.debounce)
			}
		case <-debounce:
			debounce = nil
			emit(false)
		case <-t.C:
			emit(true)
		}
	}
}

// Reasons a monitor tunnel is refused (TunnelRejected.reason).
var (
	errQueueUnknown   = errors.New("unknown or unannotated queue workload")
	errQueuePort      = errors.New("monitor port refused")
	errQueuePod       = errors.New("pod is not a pod of this workload")
	errQueueHostNet   = errors.New("pod runs on the host network")
	errQueuePodNoAddr = errors.New("pod has no usable address")
	errQueuePodPhase  = errors.New("pod is not running")
	errQueuePodIP     = errors.New("pod address is held by another pod")
)

// podEnded: the pod's containers have all stopped for good.
func podEnded(p *corev1.Pod) bool {
	return p.Status.Phase == corev1.PodSucceeded || p.Status.Phase == corev1.PodFailed
}

// ipHeldByOther reports whether a pod other than p, not ended and not on
// the host network, has ip as its status.podIP (the one IP the informer
// keeps): then p's IP is stale (p ended, or the cache is behind) and was
// given to that pod.
func (q *queueDiscovery) ipHeldByOther(p *corev1.Pod, ip net.IP) bool {
	for _, o := range q.inf.pods.GetStore().List() {
		x, ok := o.(*corev1.Pod)
		if !ok || x.Namespace == p.Namespace && x.Name == p.Name || x.Spec.HostNetwork || podEnded(x) {
			continue
		}
		if y := net.ParseIP(x.Status.PodIP); y != nil && y.Equal(ip) {
			return true
		}
	}
	return false
}

// resolveMonitor returns the address to read for OpenQueueMonitor, from
// the agent's own cache only: the queue id must name a workload annotated
// olympos.io/queue: nats, the pod must be owned by it, be running (not
// pending, not ended), run off the host network and have a usable IP that
// no other live pod holds, and the port must be allowed. Readiness is not
// required: a NATS server that is running but not ready is what Queues
// shows (its /healthz says why), and its IP is its own.
func (q *queueDiscovery) resolveMonitor(queueID, pod string) (string, error) {
	cid := q.clusterID()
	var w queueWorkload
	found := false
	for _, x := range q.workloads() {
		if x.annotated() && targetid.QueueID(cid, x.namespace, x.kind, x.name) == queueID {
			w, found = x, true
			break
		}
	}
	if !found || queueID == "" {
		return "", errQueueUnknown
	}
	port := w.monitorPort()
	if !MonitorPortAllowed(port) {
		return "", errQueuePort
	}
	o, exists, err := q.inf.pods.GetIndexer().GetByKey(w.namespace + "/" + pod)
	if err != nil || !exists || pod == "" {
		return "", errQueuePod
	}
	p, ok := o.(*corev1.Pod)
	if !ok || p.Name != pod || !ownedBy(p, w, q.inf.rs.GetIndexer()) {
		return "", errQueuePod
	}
	if p.Spec.HostNetwork {
		return "", errQueueHostNet
	}
	if p.Status.Phase != corev1.PodRunning {
		return "", errQueuePodPhase
	}
	ip, ok := usableIP(p.Status.PodIP)
	if !ok {
		return "", errQueuePodNoAddr
	}
	if q.ipHeldByOther(p, ip) {
		return "", errQueuePodIP
	}
	return net.JoinHostPort(ip.String(), strconv.Itoa(int(port))), nil
}
