# Golden NATS monitoring responses

Real responses of the NATS monitoring port for the Queues parsers (#245, milestone Q2). They were
captured on 2026-12-16 for milestone Q0 from servers run locally with Docker, not from a customer
or a shared cluster. Each directory holds one server's answers. Its `requests.tsv` lists the
server, the path and query, the HTTP status and the file (`.json` for 200, `.txt` for any other
status).

| Directory | Servers | What it shows |
|---|---|---|
| `nats-2.11-cluster/n1`, `n2`, `n3` | NATS 2.11.17, a 3-node JetStream cluster `olq0` | Accounts `SYS` (system), `APP` and `OPS`; route pooling; a gateway and a leafnode remote that never connect; a slow consumer on `n1` |
| `nats-2.11-cluster-n1-down/n2`, `n3` | The same cluster with `n1`, the meta leader, stopped | A meta leader change (`n2` took over), `n1` offline in `meta_cluster.replicas`, `/jsz?leader-only=true` answering 200 on `n2` and 400 on `n3` |
| `nats-2.10-single/s1` | NATS 2.10.29, one server with JetStream | Accounts `APP` and `OPS`, **no system account configured**; non-clustered `/jsz` (no `meta_cluster`, consumers without `cluster`) |
| `nats-2.10-nojs/p1` | NATS 2.10.29, one server without JetStream or accounts | `/jsz` with `"disabled": true`; route, gateway and leafnode settings that never connect |

Images: `nats:2.11-alpine` (`sha256:e4bf19f15fd3218814a4e3c9e0064e1334bd8aa20d5984b9f1a0afd084f8cc00`)
and `nats:2.10-alpine` (`sha256:b83efabe3e7def1e0a4a31ec6e078999bb17c80363f881df35edc70fcb6bb927`).

## What runs on the servers

`spike/qclient/main.go` set up and drove the servers. Every client ran in a container of its own,
so client IPs look like pod IPs. In account `APP`:

- **Streams.** `ORDERS` is R3 on the cluster and R1 on `s1`: file storage, `orders.>`,
  `max_msgs` 1000, `discard old`, a 24 h `max_age` and a 2 min dedup window. `EVENTS` is R1 in
  memory: `events.>`, `max_msgs` 100, `discard old`, with 250 messages published, so its first
  sequence has moved. There is also a KV bucket `config` (stream `KV_config`) and an object store
  `artifacts` (stream `OBJ_artifacts`, R1).
- **Consumers on `ORDERS`:**
  - `billing`: a durable pull consumer. `billing-worker` keeps one pull request waiting, so
    `num_waiting` is 1 on the consumer's leader.
  - `shipping`: a durable push consumer with the deliver group `shipping-workers`, bound by
    `shipping-worker-1` and `shipping-worker-2`, which ack.
  - `audit`: a durable push consumer with `max_ack_pending` 20 and `ack_wait` 20 s, bound by
    `audit-worker`, **which never acks**. Ack pending equals the maximum, messages are redelivered,
    `delivered.last_active` moves and `ack_floor` has no `last_active`. This is the "stuck on acks"
    case.
  - `reports`: a durable push consumer that nobody subscribes to. On its leader `push_bound` is
    absent.
  - One ephemeral pull consumer with `inactive_threshold` 1 h that nobody reads.
- **Clients:** `orders-producer` publishes; one connection has no name and subscribes to
  `orders.*` and `orders.created`.

In account `OPS`, the stream `AUDITLOG` (R3 on the cluster) has the pull consumer `archiver`, and
`ops-tool` subscribes to `ops.>` in the queue group `ops-handlers` and to `ops.health`.

On `n1`, a raw client (`slow-reader`) subscribed to `bulk.>` and never read its socket while
`bulk-publisher` sent 64 KiB messages. The server cut it off twice as a slow consumer: see
`slow_consumers` in `n1/varz.json` and the reasons in `n1/connz_closed.json`.

## Fake canary credentials

The configurations are in `spike/conf/`. They give every account user, the route, gateway and
leafnode settings, and on `p1` the server itself, a password. The route, gateway and leafnode URLs
carry user info, so that the capture shows which fields would leak a credential. All of these
values are fake canaries of the form `CANARY-<kind>-pass-<4 hex>`, and their lines carry
`gitleaks:allow`.

**No canary value appears in any captured response.** NATS 2.10.29 and 2.11.17 drop the user
info from `cluster.urls`, `gateway.gateways[].urls` and `leaf.remotes[].urls` in `/varz`, and no
other endpoint shows the passwords. The Q2 parsers still keep only a positive list of fields, and
their canary test uses a hand-made response with user info in those URLs
(`docs/design/queues-nats.md` › *Field check*).

Before committing, the capture was checked with
`grep -rIl -i canary internal/queues/nats/testdata --exclude-dir=spike`, which found nothing, and
with gitleaks.

## Reproducing

1. On a Docker network of its own, start `n1`, `n2` and `n3` from `nats:2.11-alpine` with
   `spike/conf/n1.conf` to `n3.conf`, using the container names as network aliases. Start `s1`
   and `p1` from `nats:2.10-alpine` in the same way.
2. Build the client: `GOOS=linux CGO_ENABLED=0 go build` in a copy of `spike/qclient` with its own
   `go.mod` (`github.com/nats-io/nats.go` v1.56.0). Run `setup-cluster` and `setup-single`, then one
   container per role: `producer`, `pull-waiting`, `push-acker shipping-worker-1`,
   `push-acker shipping-worker-2`, `push-noack`, `unnamed` and `ops`. On `n1`, run `slow-reader`
   and then `flood`.
3. Build `spike/capture` in the same way. Run it on the same network once per server, with the
   names and paths in that server's `requests.tsv`.
4. To get the `n1-down` set, stop `n1`, wait 15 s, and capture `n2` and `n3`.

Timestamps, server IDs, sequence numbers and counters differ on every run. Tests should check
structure and relations (for example, that `reports` has no `push_bound` on its leader), not exact
counts.
