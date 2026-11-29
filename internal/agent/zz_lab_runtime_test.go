//go:build lab

package agent

// Not committed: runs the runtime collector against a real cluster
// (LAB_KUBECONFIG) for LAB_SECONDS and prints what it would send.

import (
	"context"
	"io"
	"log/slog"
	"os"
	"strconv"
	"testing"
	"time"

	"google.golang.org/protobuf/encoding/protojson"
	"k8s.io/client-go/kubernetes"
	"k8s.io/client-go/tools/clientcmd"

	pb "github.com/Warewave-Technology/olympos/internal/gen/olympos/v1"
	"github.com/Warewave-Technology/olympos/internal/sensitive"
)

func TestLabRuntimeCollector(t *testing.T) {
	rc, err := clientcmd.BuildConfigFromFlags("", os.Getenv("LAB_KUBECONFIG"))
	if err != nil {
		t.Fatal(err)
	}
	kube, err := kubernetes.NewForConfig(rc)
	if err != nil {
		t.Fatal(err)
	}
	secs, _ := strconv.Atoi(os.Getenv("LAB_SECONDS"))
	ctx, cancel := context.WithTimeout(context.Background(), time.Duration(secs)*time.Second)
	defer cancel()
	log := slog.New(slog.NewTextHandler(os.Stderr, &slog.HandlerOptions{Level: slog.LevelDebug}))
	a := &Agent{kube: kube, log: log}
	a.shared = newKubeInformers(kube)
	d, err := sensitive.NewDetector()
	if err != nil {
		t.Fatal(err)
	}
	c := newRuntimeCollector(a, Config{RuntimeNamespace: "olympos-runtime", RuntimeMaxPerMinute: 600}, &sensitive.Redactor{D: d})
	out, _ := os.Create(os.Getenv("LAB_OUT"))
	defer out.Close()
	send := func(m *pb.AgentMessage) error {
		b, _ := protojson.Marshal(m)
		_, _ = out.Write(append(b, '\n'))
		return nil
	}
	c.sendState = send
	c.out.connected(1, send)
	go func() {
		time.Sleep(20 * time.Second)
		c.sensorTick(ctx, true)
	}()
	c.run(ctx)
	_ = io.Discard
}
