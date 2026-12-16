// Command qclient sets up and drives the Olympos Q0 NATS spike.
// Roles: setup-cluster, setup-single, producer, pull-waiting, push-acker,
// push-noack, unnamed, ops, slow-reader, flood.
package main

import (
	"bufio"
	"context"
	"fmt"
	"log"
	"net"
	"os"
	"strings"
	"time"

	"github.com/nats-io/nats.go"
	"github.com/nats-io/nats.go/jetstream"
)

func must(err error) {
	if err != nil {
		log.Fatal(err)
	}
}

func connect(url, user, pass, name string) *nats.Conn {
	opts := []nats.Option{nats.UserInfo(user, pass), nats.MaxReconnects(-1)}
	if name != "" {
		opts = append(opts, nats.Name(name))
	}
	nc, err := nats.Connect(url, opts...)
	must(err)
	return nc
}

func main() {
	role, url := os.Args[1], os.Args[2]
	ctx := context.Background()
	switch role {
	case "setup-cluster", "setup-single":
		replicas := 3
		if role == "setup-single" {
			replicas = 1
		}
		nc := connect(url, "app", "CANARY-app-pass-3d4e", "olq0-setup")
		js, err := jetstream.New(nc)
		must(err)
		_, err = js.CreateOrUpdateStream(ctx, jetstream.StreamConfig{
			Name: "ORDERS", Subjects: []string{"orders.>"}, Replicas: replicas,
			Storage: jetstream.FileStorage, MaxAge: 24 * time.Hour, MaxMsgs: 1000, Discard: jetstream.DiscardOld,
			Duplicates: 2 * time.Minute,
		})
		must(err)
		_, err = js.CreateOrUpdateStream(ctx, jetstream.StreamConfig{
			Name: "EVENTS", Subjects: []string{"events.>"}, Replicas: 1,
			Storage: jetstream.MemoryStorage, MaxMsgs: 100, Discard: jetstream.DiscardOld,
		})
		must(err)
		kv, err := js.CreateKeyValue(ctx, jetstream.KeyValueConfig{Bucket: "config", Replicas: replicas})
		must(err)
		_, err = kv.Put(ctx, "feature.checkout", []byte("on"))
		must(err)
		obs, err := js.CreateObjectStore(ctx, jetstream.ObjectStoreConfig{Bucket: "artifacts"})
		must(err)
		_, err = obs.PutBytes(ctx, "build-1.txt", []byte("spike artifact"))
		must(err)
		// Pull consumer with waiting pull requests (billing-worker).
		_, err = js.CreateOrUpdateConsumer(ctx, "ORDERS", jetstream.ConsumerConfig{
			Durable: "billing", AckPolicy: jetstream.AckExplicitPolicy, AckWait: 30 * time.Second,
			FilterSubject: "orders.created",
		})
		must(err)
		// Push consumer bound by a queue group (shipping-worker-1/2).
		_, err = js.CreateOrUpdatePushConsumer(ctx, "ORDERS", jetstream.ConsumerConfig{
			Durable: "shipping", AckPolicy: jetstream.AckExplicitPolicy, AckWait: 30 * time.Second,
			DeliverSubject: "deliver.shipping", DeliverGroup: "shipping-workers",
		})
		must(err)
		// Push consumer that is stuck on acks (audit-worker never acks).
		_, err = js.CreateOrUpdatePushConsumer(ctx, "ORDERS", jetstream.ConsumerConfig{
			Durable: "audit", AckPolicy: jetstream.AckExplicitPolicy, AckWait: 20 * time.Second,
			MaxAckPending: 20, DeliverSubject: "deliver.audit",
		})
		must(err)
		// Push consumer with no subscriber at all (push_bound false).
		_, err = js.CreateOrUpdatePushConsumer(ctx, "ORDERS", jetstream.ConsumerConfig{
			Durable: "reports", AckPolicy: jetstream.AckExplicitPolicy, DeliverSubject: "deliver.reports",
		})
		must(err)
		// Ephemeral pull consumer left behind, with an inactive threshold.
		_, err = js.CreateConsumer(ctx, "ORDERS", jetstream.ConsumerConfig{
			AckPolicy: jetstream.AckExplicitPolicy, InactiveThreshold: time.Hour, FilterSubject: "orders.cancelled",
		})
		must(err)
		// A stream in the second account.
		ncOps := connect(url, "ops", "CANARY-ops-pass-5f6a", "olq0-setup-ops")
		jsOps, err := jetstream.New(ncOps)
		must(err)
		_, err = jsOps.CreateOrUpdateStream(ctx, jetstream.StreamConfig{
			Name: "AUDITLOG", Subjects: []string{"auditlog.>"}, Replicas: replicas, Storage: jetstream.FileStorage,
		})
		must(err)
		for i := 0; i < 25; i++ {
			_, err = jsOps.Publish(ctx, "auditlog.login", []byte(fmt.Sprintf("entry %d", i)))
			must(err)
		}
		_, err = jsOps.CreateOrUpdateConsumer(ctx, "AUDITLOG", jetstream.ConsumerConfig{
			Durable: "archiver", AckPolicy: jetstream.AckExplicitPolicy,
		})
		must(err)
		for i := 0; i < 250; i++ {
			_, err = js.Publish(ctx, "events.click", []byte("x"))
			must(err)
		}
		fmt.Println("setup done")
	case "producer":
		nc := connect(url, "app", "CANARY-app-pass-3d4e", "orders-producer")
		js, err := jetstream.New(nc)
		must(err)
		subjects := []string{"orders.created", "orders.paid", "orders.cancelled"}
		for i := 0; ; i++ {
			_, err := js.Publish(ctx, subjects[i%3], []byte(fmt.Sprintf(`{"n":%d}`, i)))
			if err != nil {
				log.Print(err)
			}
			if i < 400 {
				time.Sleep(5 * time.Millisecond)
			} else {
				time.Sleep(time.Second)
			}
		}
	case "pull-waiting":
		// Keeps pull requests waiting: fetches with a long expiry and acks what it gets.
		nc := connect(url, "app", "CANARY-app-pass-3d4e", "billing-worker")
		js, err := jetstream.New(nc)
		must(err)
		c, err := js.Consumer(ctx, "ORDERS", "billing")
		must(err)
		for {
			batch, err := c.Fetch(1, jetstream.FetchMaxWait(10*time.Minute))
			if err != nil {
				log.Print(err)
				time.Sleep(time.Second)
				continue
			}
			for m := range batch.Messages() {
				_ = m.Ack()
			}
		}
	case "push-acker":
		nc := connect(url, "app", "CANARY-app-pass-3d4e", os.Args[3])
		_, err := nc.QueueSubscribe("deliver.shipping", "shipping-workers", func(m *nats.Msg) { _ = m.Ack() })
		must(err)
		select {}
	case "push-noack":
		nc := connect(url, "app", "CANARY-app-pass-3d4e", "audit-worker")
		_, err := nc.Subscribe("deliver.audit", func(m *nats.Msg) {})
		must(err)
		select {}
	case "unnamed":
		nc := connect(url, "app", "CANARY-app-pass-3d4e", "")
		_, err := nc.Subscribe("orders.*", func(m *nats.Msg) {})
		must(err)
		_, err = nc.Subscribe("orders.created", func(m *nats.Msg) {})
		must(err)
		select {}
	case "ops":
		nc := connect(url, "ops", "CANARY-ops-pass-5f6a", "ops-tool")
		_, err := nc.QueueSubscribe("ops.>", "ops-handlers", func(m *nats.Msg) {})
		must(err)
		_, err = nc.Subscribe("ops.health", func(m *nats.Msg) {})
		must(err)
		select {}
	case "slow-reader":
		// A raw client that subscribes and never reads its socket.
		host := strings.TrimPrefix(url, "nats://")
		conn, err := net.Dial("tcp", host)
		must(err)
		r := bufio.NewReader(conn)
		_, _ = r.ReadString('\n') // INFO
		fmt.Fprintf(conn, "CONNECT {\"verbose\":false,\"pedantic\":false,\"name\":\"slow-reader\",\"user\":\"app\",\"pass\":\"CANARY-app-pass-3d4e\",\"lang\":\"raw\",\"version\":\"0\",\"protocol\":1}\r\nSUB bulk.> 1\r\nPING\r\n")
		log.Print("subscribed, not reading")
		for {
			time.Sleep(time.Hour)
		}
	case "flood":
		nc := connect(url, "app", "CANARY-app-pass-3d4e", "bulk-publisher")
		payload := make([]byte, 64*1024)
		deadline := time.Now().Add(40 * time.Second)
		for time.Now().Before(deadline) {
			_ = nc.Publish("bulk.data", payload)
		}
		must(nc.Flush())
		fmt.Println("flood done")
	}
}
