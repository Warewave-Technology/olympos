package app

import (
	"fmt"
	"os/exec"

	"github.com/Warewave-Technology/olympos/internal/backup"
	"github.com/Warewave-Technology/olympos/internal/backup/engines/clickhouse"
	"github.com/Warewave-Technology/olympos/internal/backup/engines/postgres"
	"github.com/Warewave-Technology/olympos/internal/blob"
	"github.com/Warewave-Technology/olympos/internal/restore"
	"github.com/Warewave-Technology/olympos/internal/server"
)

// Backups (M2): API, scheduler and workers (SPEC §10).
func init() {
	Register(func(d *Deps) (Wiring, error) {
		postgres.SetDumpDir(d.Cfg.Backup.PgDumpDir)
		clickhouse.SetClientBin(d.Cfg.Backup.ClickHouseClient)
		// Not fatal: without the client the server still runs, and restores
		// of ClickHouse backups fail with a clear message.
		if p, err := exec.LookPath(clickhouse.ClientBin()); err != nil {
			d.Log.Warn("clickhouse client not found: restores of ClickHouse backups will fail",
				"backup.clickhouseClient", clickhouse.ClientBin(), "err", err)
		} else {
			d.Log.Info("clickhouse client", "path", p)
		}
		storage, err := storageOptions(d.Cfg)
		if err != nil {
			return Wiring{}, err
		}
		creds := &backup.Credentials{KV: d.KV, Envelope: d.Envelope}
		log := d.Log.With("component", "backup")

		d.Inventory.OnTargetGone = append(d.Inventory.OnTargetGone, backup.OnTargetGone)
		d.Inventory.OnTargetUpsert = append(d.Inventory.OnTargetUpsert, backup.OnTargetUpsert)

		api := &backup.API{DB: d.DB, Log: log, Dialer: d.Gateway, Creds: creds,
			IngestEnabled: d.Cfg.IngestEnabled(), IngestMaxRunDuration: d.Cfg.Ingest.MaxRunDuration}
		sched := &backup.Scheduler{DB: d.DB, Log: log.With("loop", "scheduler"), DeadMansSwitchURL: d.Cfg.DeadMansSwitch.URL}
		blobs := blob.NewResolver(d.DB, d.KV, d.Envelope, d.Cred, blob.WithStorage(storage))
		worker := &backup.Worker{
			DB: d.DB, Log: log.With("loop", "worker"), Dialer: d.Gateway, Creds: creds,
			Blobs:  blobs,
			Global: d.Cfg.Backup.GlobalConcurrency, PerCluster: d.Cfg.Backup.PerClusterConcurrency,
		}
		// Native ClickHouse backups, while the ingest endpoint is on (R14).
		if d.Ingest != nil {
			worker.Native = &backup.NativeConfig{Registry: d.Ingest, URL: d.Cfg.Ingest.URL, MaxRunDuration: d.Cfg.Ingest.MaxRunDuration,
				MaxRunBytes: d.Cfg.Ingest.MaxRunBytes, KV: d.KV, ManifestKeyName: d.Cfg.KeyVault.ManifestKeyName}
		}
		// olympos-self: Olympos' own database (F17).
		self := &backup.SelfBackup{DB: d.DB, Log: log.With("loop", "olympos-self"), Blobs: blobs,
			DSN: d.SelfDB.DSN, Password: d.SelfDB.Password}
		// Restore requests (docs/design/ui-restore.md) read backups through
		// the same destinations and reach targets through the same tunnels.
		readers, ok := blobs.(blob.ReaderResolver)
		if !ok {
			return Wiring{}, fmt.Errorf("blob resolver %T cannot read backups", blobs)
		}
		rlog := d.Log.With("component", "restore")
		restores := &restore.API{DB: d.DB, Log: rlog, Envelope: d.Envelope, Creds: creds,
			Dialer: d.Gateway, Blobs: readers, TTL: d.Cfg.ChangeRequests.TTL}
		// Native ClickHouse backups are restored through the ingest endpoint:
		// checked by the API, run by the executor with a credential of its
		// registry.
		var native *backup.NativeRestoreConfig
		if d.Ingest != nil {
			native = &backup.NativeRestoreConfig{KV: d.KV, ManifestKeyName: d.Cfg.KeyVault.ManifestKeyName, URL: d.Cfg.Ingest.URL,
				Registry: d.Ingest, MaxRunDuration: d.Cfg.Ingest.MaxRunDuration}
			restores.Native = native
		}
		// Approved restores run next to the backup worker: the same tunnels
		// and the same per-cluster limit (backup runs and restores together).
		executor := &restore.Executor{DB: d.DB, Log: rlog.With("loop", "executor"), Dialer: d.Gateway, Blobs: readers,
			Creds: creds, Envelope: d.Envelope, PerCluster: d.Cfg.Backup.PerClusterConcurrency, Native: native}
		return Wiring{
			Modules: []server.Module{api, restores},
			// Restore expiry runs on its own leader lock, next to the module
			// that owns restores (the vaults maintenance loop is Vault's).
			Workers: []Worker{sched.Run, worker.Run, self.Run, restores.RunExpiry, executor.Run},
		}, nil
	})
}
