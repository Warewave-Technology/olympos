package app

import (
	"github.com/Warewave-Technology/olympos/internal/email"
	"github.com/Warewave-Technology/olympos/internal/notify"
)

// What several modules share, made at first use: the order of the module
// factories does not matter, and workers start only after all of them ran.

// slack is the one Slack sink: notifications and report deliveries.
func (d *Deps) slack() *notify.SlackSink {
	if d.slackSink == nil {
		d.slackSink = &notify.SlackSink{KV: d.KV, TokenRef: d.Cfg.Slack.BotTokenRef, APIURL: d.Cfg.Slack.APIURL,
			Log: d.Log.With("component", "notify")}
	}
	return d.slackSink
}

// outboxHandlers are the outbox's event handlers (notify.Handler): modules
// add theirs, and the dispatcher reads the same map.
func (d *Deps) outboxHandlers() map[string]notify.Handler {
	if d.handlers == nil {
		d.handlers = map[string]notify.Handler{}
	}
	return d.handlers
}

// email is outgoing email: the config file's email block, or Settings ›
// Email. A wrong email block stops the start (check-config says why).
func (d *Deps) email() (*email.Service, error) {
	if d.mail == nil {
		st, err := email.FromConfig(d.Cfg.Email)
		if err != nil {
			return nil, err
		}
		d.mail = &email.Service{DB: d.DB, Env: d.Envelope, KV: d.KV, Config: st, Log: d.Log.With("component", "email")}
	}
	return d.mail, nil
}
