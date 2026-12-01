package app

import (
	"github.com/Warewave-Technology/olympos/internal/notify"
	"github.com/Warewave-Technology/olympos/internal/server"
)

// Notifications (SPEC §14): outbox dispatcher on every replica (rows are
// claimed with SKIP LOCKED), with the event handlers other modules add
// (report deliveries), and the channels/routes API.
func init() {
	Register(func(d *Deps) (Wiring, error) {
		log := d.Log.With("component", "notify")
		sinks := map[string]notify.Sink{"slack": d.slack()}
		disp := &notify.Dispatcher{DB: d.DB, Sinks: sinks, Handlers: d.outboxHandlers(), Link: d.PublicLink, Log: log}
		api := &notify.API{DB: d.DB, Log: log, Sinks: sinks, Link: d.PublicLink, SlackConfigured: d.Cfg.Slack.BotTokenRef != ""}
		return Wiring{Modules: []server.Module{api}, Workers: []Worker{disp.Run}}, nil
	})
}
