package app

import (
	"github.com/Warewave-Technology/olympos/internal/blob"
	"github.com/Warewave-Technology/olympos/internal/reports"
	"github.com/Warewave-Technology/olympos/internal/server"
)

// Scheduled reports (docs/design/scheduled-reports.md): the nightly metrics
// rollup into metrics_daily and the scheduler that makes the report runs,
// their snapshots, their signed archives and their delivery (through the
// notification outbox), each on the leader of its lock; and the Reports
// endpoints (definitions, runs, the archived view, delivery) for
// report-admin.
func init() {
	Register(func(d *Deps) (Wiring, error) {
		log := d.Log.With("component", "reports")
		storage, err := storageOptions(d.Cfg)
		if err != nil {
			return Wiring{}, err
		}
		mail, err := d.email()
		if err != nil {
			return Wiring{}, err
		}
		pdf := (&reports.PDF{Typst: d.Cfg.Reports.TypstBin}).RenderPDF
		archive := &reports.Archiver{DB: d.DB, KV: d.KV, KeyName: d.Cfg.KeyVault.ReportSigningKeyName,
			Blob:           &blob.DestResolver{DB: d.DB, KV: d.KV, Env: d.Envelope, Cred: d.Cred, Storage: storage},
			RetentionYears: d.Cfg.Reports.ArchiveRetentionYears, Log: log, PDF: pdf}
		deliver := &reports.Deliverer{DB: d.DB, Archive: archive, Email: mail, Slack: d.slack(), Link: d.PublicLink, Log: log}
		for t, h := range deliver.Handlers() {
			d.outboxHandlers()[t] = h
		}
		svc := &reports.Service{DB: d.DB, Log: log, SyntheticAggregateRetention: d.Cfg.Synthetic.AggregateRetention}
		sched := &reports.Scheduler{DB: d.DB, Log: log, Archive: archive, Deliver: deliver, Issuer: issuerOf(d.Cfg)}
		return Wiring{
			Modules: []server.Module{&reports.API{DB: d.DB, Archive: archive, Log: log, Email: mail, PDF: pdf, Link: d.PublicLink,
				Issuer: issuerOf(d.Cfg), MaxDefinitions: d.Cfg.Reports.MaxDefinitions,
				MaxDefinitionsPerOwner: d.Cfg.Reports.MaxDefinitionsPerOwner}},
			Workers: []Worker{svc.Run, sched.Run},
		}, nil
	})
}
