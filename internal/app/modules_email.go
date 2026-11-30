package app

import (
	"github.com/Warewave-Technology/olympos/internal/email"
	"github.com/Warewave-Technology/olympos/internal/server"
)

// Outgoing email (docs/design/scheduled-reports.md, decision 15): Settings ›
// Email, for global admins.
func init() {
	Register(func(d *Deps) (Wiring, error) {
		svc, err := d.email()
		if err != nil {
			return Wiring{}, err
		}
		return Wiring{Modules: []server.Module{&email.API{Svc: svc}}}, nil
	})
}
