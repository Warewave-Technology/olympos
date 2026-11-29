// Command olympos-server is the central Olympos server.
//
//	olympos-server [-config FILE]               run the server
//	olympos-server migrate [-config FILE]       apply migrations and exit
//	olympos-server check-config [-config FILE] [-db]
//	olympos-server user create|reset|unlock|list [-config FILE] ...   local accounts
//	olympos-server auth set-mode local|entra [--yes] [-config FILE]
//	olympos-server version
package main

import (
	"flag"
	"fmt"
	"os"
	"runtime"
	// Schedules take IANA zones; hosts without (readable) zoneinfo must not
	// reject them.
	_ "time/tzdata"

	"github.com/Warewave-Technology/olympos/internal/app"
	"github.com/Warewave-Technology/olympos/internal/devbuild"
	"github.com/Warewave-Technology/olympos/internal/version"
)

func main() {
	args := os.Args[1:]
	cmd := "serve"
	if len(args) > 0 && len(args[0]) > 0 && args[0][0] != '-' {
		cmd, args = args[0], args[1:]
	}
	// Commands with subcommands parse their own flags.
	if cmd == "user" || cmd == "auth" {
		run := app.UserCommand
		if cmd == "auth" {
			run = app.AuthCommand
		}
		if err := run(args, os.Stdout, os.Stderr); err != nil {
			fmt.Fprintln(os.Stderr, "olympos-server:", err)
			os.Exit(1)
		}
		return
	}
	fs := flag.NewFlagSet("olympos-server "+cmd, flag.ExitOnError)
	cfg := fs.String("config", app.DefaultConfigPath(), "path to config file (YAML)")
	db := fs.Bool("db", false, "check-config: also connect to the database")
	_ = fs.Parse(args)

	var err error
	switch cmd {
	case "serve":
		err = app.Run(*cfg)
	case "migrate":
		err = app.Migrate(*cfg)
	case "check-config":
		err = app.CheckConfig(*cfg, *db)
	case "version":
		build := "release"
		if devbuild.Enabled {
			build = "dev"
		}
		fmt.Printf("olympos-server %s (%s build, %s, %s/%s)\n", version.Version, build, runtime.Version(), runtime.GOOS, runtime.GOARCH)
	default:
		fmt.Fprintf(os.Stderr, "olympos-server: unknown command %q (serve, migrate, check-config, user, auth, version)\n", cmd)
		os.Exit(2)
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, "olympos-server:", err)
		os.Exit(1)
	}
}
