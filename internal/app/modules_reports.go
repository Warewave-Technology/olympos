package app

import (
	"github.com/Warewave-Technology/olympos/internal/blob"
	"github.com/Warewave-Technology/olympos/internal/reports"
	"github.com/Warewave-Technology/olympos/internal/server"
)

// Scheduled reports (docs/design/scheduled-reports.md): the nightly metrics
// rollup into metrics_daily and the scheduler that makes the report runs,
// their snapshots and their signed archives, each on the leader of its lock;
// and the Reports endpoints (definitions, runs, the archived view) for
// report-admin.
func init() {
	Register(func(d *Deps) (Wiring, error) {
		log := d.Log.With("component", "reports")
		storage, err := storageOptions(d.Cfg)
		if err != nil {
			return Wiring{}, err
		}
		archive := &reports.Archiver{DB: d.DB, KV: d.KV, KeyName: d.Cfg.KeyVault.ReportSigningKeyName,
			Blob:           &blob.DestResolver{DB: d.DB, KV: d.KV, Env: d.Envelope, Cred: d.Cred, Storage: storage},
			RetentionYears: d.Cfg.Reports.ArchiveRetentionYears, Log: log,
			PDF: (&reports.PDF{Typst: d.Cfg.Reports.TypstBin}).RenderPDF}
		svc := &reports.Service{DB: d.DB, Log: log, SyntheticAggregateRetention: d.Cfg.Synthetic.AggregateRetention}
		sched := &reports.Scheduler{DB: d.DB, Log: log, Archive: archive, Issuer: issuerOf(d.Cfg)}
		return Wiring{
			Modules: []server.Module{&reports.API{DB: d.DB, Archive: archive, Log: log}},
			Workers: []Worker{svc.Run, sched.Run},
		}, nil
	})
}
