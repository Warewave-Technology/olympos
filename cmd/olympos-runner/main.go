// Command olympos-runner is a restore runner: a Linux VM with Docker that
// starts throwaway databases for restore tests. It only dials out, to the
// Olympos gateway.
//
//	olympos-runner [run]     connect to Olympos and serve (the default)
//	olympos-runner enroll    exchange an install token for the identity
//	olympos-runner status    show the identity and the last connection
//	olympos-runner relay     the relay inside a restore container
package main

import (
	"bufio"
	"context"
	"encoding/base64"
	"errors"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"syscall"

	"github.com/Warewave-Technology/olympos/internal/runner"
	"github.com/Warewave-Technology/olympos/internal/runner/docker"
)

func main() {
	args := os.Args[1:]
	cmd := "run"
	if filepath.Base(os.Args[0]) == "olympos-relay" {
		// The restore container runs this binary as /olympos-relay.
		cmd = "relay"
	} else if len(args) > 0 && !strings.HasPrefix(args[0], "-") {
		cmd, args = args[0], args[1:]
	}
	var err error
	switch cmd {
	case "run":
		err = runCmd(args)
	case "enroll":
		err = enrollCmd(args)
	case "status":
		err = statusCmd(args)
	case "relay":
		err = relayCmd(args)
	case "help":
		usage(os.Stdout)
		return
	default:
		fmt.Fprintf(os.Stderr, "olympos-runner: unknown command %q\n", cmd)
		usage(os.Stderr)
		os.Exit(2)
	}
	if err != nil {
		code := exitCode(err)
		if code != 2 {
			fmt.Fprintln(os.Stderr, "olympos-runner:", err)
		}
		os.Exit(code)
	}
}

// exConfig is EX_CONFIG of sysexits.h: an identity that is expired or
// damaged, which only enrolling again fixes. The unit does not restart the
// runner for it (RestartPreventExitStatus=78).
const exConfig = 78

// exitCode is the process's exit code for err: 2 for a flag error (already
// printed), exConfig for an expired or damaged identity, else 1.
func exitCode(err error) int {
	var u usageError
	switch {
	case errors.As(err, &u):
		return 2
	case errors.Is(err, runner.ErrCertExpired), errors.Is(err, runner.ErrIdentityDamaged):
		return exConfig
	}
	return 1
}

func usage(w io.Writer) {
	fmt.Fprintln(w, "usage: olympos-runner [run|enroll|status] [flags]")
	fmt.Fprintln(w, "       olympos-runner enroll --server host:port --ca <base64 PEM> <<< '<install token>'")
}

// usageError is a flag error that was already printed.
type usageError struct{ error }

func newFlags(name string, args []string) (*flag.FlagSet, *string, *bool) {
	fs := flag.NewFlagSet("olympos-runner "+name, flag.ContinueOnError)
	cfgPath := fs.String("config", runner.DefaultConfigPath, "path of runner.yaml")
	version := fs.Bool("version", false, "print the version and exit")
	return fs, cfgPath, version
}

func parse(fs *flag.FlagSet, args []string, version *bool) (stop bool, err error) {
	if err := fs.Parse(args); err != nil {
		return true, usageError{err}
	}
	if *version {
		fmt.Println("olympos-runner", runner.Version)
		return true, nil
	}
	if fs.NArg() > 0 {
		return true, fmt.Errorf("unexpected argument %q", fs.Arg(0))
	}
	return false, nil
}

func runCmd(args []string) error {
	fs, cfgPath, version := newFlags("run", args)
	if stop, err := parse(fs, args, version); stop {
		return err
	}
	cfg, err := runner.LoadConfig(*cfgPath)
	if err != nil {
		return err
	}
	if cfg.Server == "" {
		return fmt.Errorf("no server in %s: enroll first (the install command is in Olympos)", *cfgPath)
	}
	ident, err := runner.LoadIdentity(cfg.IdentityDir)
	switch {
	case errors.Is(err, runner.ErrNotEnrolled):
		return fmt.Errorf("%w: run the install command from Olympos (olympos-runner enroll)", err)
	case err != nil:
		// An expired certificate says to enroll again.
		return err
	}
	log := slog.New(slog.NewJSONHandler(os.Stdout, nil))
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()
	log.Info("olympos runner starting", "version", runner.Version, "server", cfg.Server, "runner_id", ident.RunnerID())

	runs := runner.NewRuns(cfg, docker.New(cfg.DockerSocket), ident.RunnerID(), log)
	// The restore servers stay when the process stops: the next one takes
	// them over or removes them when the server's list says so.
	defer runs.Close()
	// In the background: the hello never waits for it, and a capacity
	// report carries its result.
	runs.StartQuotaTest()
	c := runner.NewClient(cfg, ident, runs, log)
	rctx, cancel := context.WithCancel(ctx)
	defer cancel()
	renewErr := make(chan error, 1)
	go func() { renewErr <- ident.RenewLoop(rctx, cfg, log) }()
	runErr := make(chan error, 1)
	go func() { runErr <- c.Run(rctx) }()
	select {
	case err := <-runErr:
		cancel()
		<-renewErr
		return err
	case err := <-renewErr:
		// The certificate expired, or the process is stopping.
		cancel()
		<-runErr
		return err
	}
}

// relayCmd is the relay inside a restore container:
// olympos-relay --socket-dir /run/olympos --db-port 5432 [--ingest-port 9444]
func relayCmd(args []string) error {
	fs := flag.NewFlagSet("olympos-relay", flag.ContinueOnError)
	dir := fs.String("socket-dir", "", "directory of db.sock and ingest.sock")
	dbPort := fs.Int("db-port", 0, "the database's loopback port")
	ingestPort := fs.Int("ingest-port", 0, "loopback port that reaches ingest.sock (0 = none)")
	if err := fs.Parse(args); err != nil {
		return usageError{err}
	}
	if fs.NArg() > 0 {
		return fmt.Errorf("unexpected argument %q", fs.Arg(0))
	}
	if *dir == "" || *dbPort <= 0 {
		return errors.New("relay: --socket-dir and --db-port are required")
	}
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()
	return runner.Relay(ctx, *dir, *dbPort, *ingestPort)
}

func enrollCmd(args []string) error {
	fs, cfgPath, version := newFlags("enroll", args)
	server := fs.String("server", "", "gateway address, host:port (agentGatewayURL)")
	ca := fs.String("ca", "", "the Olympos CA, base64 of its PEM")
	if stop, err := parse(fs, args, version); stop {
		return err
	}
	if *server == "" || *ca == "" {
		return usageErr(fs, "--server and --ca are required")
	}
	if err := refuseRoot(geteuid()); err != nil {
		return err
	}
	caPEM, err := base64.StdEncoding.DecodeString(strings.TrimSpace(*ca))
	if err != nil {
		return fmt.Errorf("--ca is not base64: %w", err)
	}
	token, err := readToken(os.Stdin)
	if err != nil {
		return err
	}
	cfg, err := runner.LoadConfig(*cfgPath)
	if err != nil {
		return err
	}
	cfg.Server = *server
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()
	ident, err := runner.Enroll(ctx, cfg, caPEM, token, runner.Version)
	if err != nil {
		return err
	}
	if err := runner.SaveServer(*cfgPath, *server); err != nil {
		return fmt.Errorf("enrolled, but cannot write server to %s: %w", *cfgPath, err)
	}
	fmt.Printf("enrolled as runner %s; the certificate expires %s\n", ident.RunnerID(), ident.NotAfter().UTC().Format("2006-01-02"))
	fmt.Println("start it with: systemctl enable --now olympos-runner")
	return nil
}

func usageErr(fs *flag.FlagSet, msg string) error {
	fmt.Fprintln(os.Stderr, "olympos-runner enroll:", msg)
	fs.SetOutput(os.Stderr)
	fs.PrintDefaults()
	return usageError{errors.New(msg)}
}

func statusCmd(args []string) error {
	fs, cfgPath, version := newFlags("status", args)
	if stop, err := parse(fs, args, version); stop {
		return err
	}
	cfg, err := runner.LoadConfig(*cfgPath)
	if err != nil {
		return err
	}
	err = runner.WriteStatus(os.Stdout, cfg)
	if errors.Is(err, runner.ErrNotEnrolled) || errors.Is(err, runner.ErrCertExpired) || errors.Is(err, runner.ErrIdentityDamaged) {
		// Already said; the exit code is for scripts.
		os.Exit(1)
	}
	return err
}

const tokenHelp = "pass the token with <<<: sudo -u olympos-runner olympos-runner enroll --server ... --ca ... <<< '<token>'"

// readToken reads the install token from stdin: one line, trimmed. A
// terminal or an empty input is an error that says how to pass it.
func readToken(f *os.File) (string, error) {
	if fi, err := f.Stat(); err == nil && fi.Mode()&os.ModeCharDevice != 0 {
		return "", errors.New("standard input is a terminal or a device; " + tokenHelp)
	}
	return parseToken(f)
}

func parseToken(r io.Reader) (string, error) {
	line, err := bufio.NewReaderSize(r, 4096).ReadString('\n')
	if err != nil && !errors.Is(err, io.EOF) {
		return "", err
	}
	token := strings.TrimSpace(line)
	if token == "" {
		return "", errors.New("no install token on standard input; " + tokenHelp)
	}
	return token, nil
}

// geteuid is a seam for the root check in tests.
var geteuid = os.Geteuid

// refuseRoot stops an enrollment as root: the identity and runner.yaml
// would be root-owned and the service (User=olympos-runner) could not read
// them.
func refuseRoot(euid int) error {
	if euid == 0 {
		return errors.New("run it as the runner's user: sudo -u olympos-runner olympos-runner enroll ...")
	}
	return nil
}
