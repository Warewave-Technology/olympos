package app

import (
	"context"
	"errors"
	"time"

	"github.com/google/uuid"

	"github.com/Warewave-Technology/olympos/internal/approvals"
	_ "github.com/Warewave-Technology/olympos/internal/backup/engines/vault" // registers the "vault" snapshot engine
	"github.com/Warewave-Technology/olympos/internal/server"
	"github.com/Warewave-Technology/olympos/internal/vaults"
)

// M3: Vaults (HashiCorp Vault & OpenBao), change requests with maker/checker,
// drift detection, raft snapshot backups (SPEC §10.2, §11).
func init() {
	Register(func(d *Deps) (Wiring, error) {
		log := d.Log.With("component", "vaults")
		svc := &vaults.Service{DB: d.DB, Log: log, KV: d.KV, KeyVaultName: d.Cfg.KeyVault.Name, Dial: vaults.GatewayDial(d.Gateway)}
		svc.RegisterBackup()
		cr := &approvals.API{DB: d.DB, Log: d.Log.With("component", "approvals"), Envelope: d.Envelope, HMAC: d.HMAC,
			Applier: svc, Inspector: svc, TTL: d.Cfg.ChangeRequests.TTL,
			OnApplied: func(id uuid.UUID) {
				go func() {
					ctx, cancel := context.WithTimeout(context.Background(), 5*time.Minute)
					defer cancel()
					if err := svc.Refresh(ctx, id); err != nil {
						log.Error("vault index refresh after apply", "vault_id", id, "err", err)
					}
				}()
			}}
		api := &vaults.API{Svc: svc, Log: log, RequireTLS: !d.Cfg.DevMode}
		maint := func(ctx context.Context) error {
			return runAll(ctx,
				func(ctx context.Context) error { _, err := cr.ExpireDue(ctx); return err },
				func(ctx context.Context) error { _, err := cr.NotifyExpiring(ctx); return err },
				func(ctx context.Context) error { _, err := cr.ReconcileApplying(ctx); return err })
		}
		return Wiring{
			Modules: []server.Module{api, cr},
			Workers: []Worker{svc.Maintenance(maint)},
		}, nil
	})
}

// runAll runs every step, also after one fails (a failing expiry must not
// stop the reconciler), and returns their errors joined.
func runAll(ctx context.Context, steps ...func(context.Context) error) error {
	var errs []error
	for _, step := range steps {
		errs = append(errs, step(ctx))
	}
	return errors.Join(errs...)
}
