package nats

import (
	"context"
	"net/url"
	"sort"

	"github.com/Warewave-Technology/olympos/internal/queues"
)

// subsz is /subsz?subs=true&test=…: the subscriptions of that server that
// match the subject (docs/design/queues-nats.md › Field check, item 6). With
// no match there is no list. NATS lists at most 1024 by default; no more
// are decoded.
type subsz struct {
	Total int                          `json:"total"`
	List  capped[subszEntry, upTo1024] `json:"subscriptions_list"`
}

type subszEntry struct {
	Account string `json:"account"`
	Subject string `json:"subject"`
	Queue   string `json:"qgroup"`
	Msgs    int64  `json:"msgs"`
	CID     uint64 `json:"cid"`
}

// LookupSubject asks every pod which of its subscriptions in account
// receive subject (a literal subject; the caller checks it). Each server
// knows only its own subscriptions, so every pod is asked; a pod that does
// not answer is counted, not fatal.
func (p *Provider) LookupSubject(ctx context.Context, t queues.Target, m queues.Monitor, account, subject string) (*queues.SubjectAnswer, error) {
	if len(t.Pods) == 0 {
		return nil, queues.ErrNoPods
	}
	q := url.Values{"subs": {"true"}, "test": {subject}, "acc": {account}}
	path := "/subsz?" + q.Encode()
	type result struct {
		ok   bool
		subs []queues.SubjectSubscription
	}
	results := make([]result, len(t.Pods))
	var g group
	for i, pod := range t.Pods {
		g.Go(func() {
			pm, err := m.Pod(ctx, pod)
			if err != nil {
				return
			}
			defer pm.Close()
			var s subsz
			if getJSON(ctx, pm, path, &s) != nil {
				return
			}
			results[i].ok = true
			for _, e := range s.List.Items {
				if clean(e.Account, maxName) != account {
					continue
				}
				results[i].subs = append(results[i].subs, queues.SubjectSubscription{Node: pod, Subject: clean(e.Subject, maxSubject),
					Queue: clean(e.Queue, maxName), CID: e.CID, Msgs: e.Msgs})
			}
		})
	}
	g.Wait()
	out := &queues.SubjectAnswer{Asked: len(t.Pods), Subscriptions: []queues.SubjectSubscription{}}
	for _, r := range results {
		if r.ok {
			out.Answered++
			out.Subscriptions = append(out.Subscriptions, r.subs...)
		}
	}
	sort.SliceStable(out.Subscriptions, func(i, j int) bool {
		a, b := out.Subscriptions[i], out.Subscriptions[j]
		if a.Subject != b.Subject {
			return a.Subject < b.Subject
		}
		if a.Node != b.Node {
			return a.Node < b.Node
		}
		return a.CID < b.CID
	})
	return out, nil
}
