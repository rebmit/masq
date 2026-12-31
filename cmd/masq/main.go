// Command masq is a MASQUE CONNECT-IP (RFC 9484) endpoint daemon.
package main

import (
	"context"
	"fmt"
	"log/slog"
	"net/http"
	_ "net/http/pprof"
	"os"
	"os/signal"
	"path/filepath"
	"runtime/debug"
	"syscall"

	"github.com/alecthomas/kong"

	"github.com/rebmit/masq/internal/identity"
	"github.com/rebmit/masq/internal/masq"
)

// version is optionally set at build time via -ldflags "-X main.version=...".
var version = ""

func buildVersion() string {
	if version != "" {
		return version
	}
	info, ok := debug.ReadBuildInfo()
	if !ok {
		return "dev"
	}
	if info.Main.Version != "" && info.Main.Version != "(devel)" {
		return info.Main.Version
	}
	var rev string
	var dirty bool
	for _, s := range info.Settings {
		switch s.Key {
		case "vcs.revision":
			rev = s.Value
		case "vcs.modified":
			dirty = s.Value == "true"
		}
	}
	if rev != "" {
		if len(rev) > 12 {
			rev = rev[:12]
		}
		if dirty {
			return rev + "-dirty"
		}
		return rev
	}
	return "dev"
}

type cli struct {
	Version kong.VersionFlag `short:"V" help:"Print version and exit."`
	Serve   serveCmd         `cmd:"" help:"Run the CONNECT-IP endpoint daemon."`
	Keygen  keygenCmd        `cmd:"" help:"Generate a new RFC 10073 composite private key."`
	Pubkey  pubkeyCmd        `cmd:"" help:"Derive the SPKI public key from a composite private key."`
}

type serveCmd struct {
	Config   string `name:"config" required:"" type:"existingfile" help:"Path to the local JSON configuration file."`
	Registry string `name:"registry" type:"existingfile" help:"Optional override for the shared registry JSON file."`
	Debug    bool   `help:"Enable debug logging."`
	Pprof    string `name:"pprof" help:"Optional HTTP address to serve net/http/pprof (e.g. 127.0.0.1:6060)."`
}

func (c *serveCmd) Run() error {
	level := slog.LevelInfo
	if c.Debug {
		level = slog.LevelDebug
	}
	log := slog.New(slog.NewTextHandler(os.Stderr, &slog.HandlerOptions{Level: level}))
	slog.SetDefault(log)
	log.Info("starting masq", "version", buildVersion())

	if c.Pprof != "" {
		go func() {
			log.Info("serving pprof", "address", c.Pprof)
			if err := http.ListenAndServe(c.Pprof, nil); err != nil {
				log.Warn("pprof server stopped", "error", err)
			}
		}()
	}

	cfg, err := masq.LoadConfig(c.Config)
	if err != nil {
		return err
	}
	if c.Registry != "" {
		cfg.RegistryPath = c.Registry
	}
	node, err := masq.NewNode(cfg, masq.WithLogger(log))
	if err != nil {
		return err
	}

	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()

	hupCh := make(chan os.Signal, 1)
	signal.Notify(hupCh, syscall.SIGHUP)
	defer signal.Stop(hupCh)
	go func() {
		for {
			select {
			case <-ctx.Done():
				return
			case <-hupCh:
				if err := node.ReloadRegistry(); err != nil {
					log.Warn("SIGHUP registry reload failed", "error", err)
				}
			}
		}
	}()

	return node.Run(ctx)
}

type keygenCmd struct {
	Alg   string `name:"alg" default:"mldsa87+ecdsa384" enum:"mldsa87+ecdsa384,mldsa65+ecdsa384,mldsa87+rsa4096,mldsa65+rsa4096" help:"Composite algorithm (mldsa87+ecdsa384, mldsa65+ecdsa384, mldsa87+rsa4096, mldsa65+rsa4096)."`
	Out   string `name:"out" default:"-" help:"Output file path ('-' for stdout)."`
	Force bool   `help:"Overwrite output file if it already exists."`
}

func (c *keygenCmd) Run() error {
	pemData, err := identity.GenerateKeyPEMWithAlg(c.Alg)
	if err != nil {
		return err
	}
	if c.Out == "-" {
		_, err = os.Stdout.Write(pemData)
		return err
	}
	if err := os.MkdirAll(filepath.Dir(c.Out), 0o700); err != nil {
		return fmt.Errorf("keygen: create directory: %w", err)
	}
	flags := os.O_WRONLY | os.O_CREATE
	if c.Force {
		flags |= os.O_TRUNC
	} else {
		flags |= os.O_EXCL
	}
	f, err := os.OpenFile(c.Out, flags, 0o600)
	if err != nil {
		return fmt.Errorf("keygen: open %s: %w", c.Out, err)
	}
	if err := f.Chmod(0o600); err != nil {
		_ = f.Close()
		return fmt.Errorf("keygen: chmod %s: %w", c.Out, err)
	}
	if _, err := f.Write(pemData); err != nil {
		_ = f.Close()
		return fmt.Errorf("keygen: write key: %w", err)
	}
	if err := f.Close(); err != nil {
		return fmt.Errorf("keygen: close %s: %w", c.Out, err)
	}
	return nil
}

type pubkeyCmd struct {
	In string `name:"in" required:"" type:"existingfile" help:"Path to the composite private key."`
}

func (c *pubkeyCmd) Run() error {
	key, err := identity.Load(c.In)
	if err != nil {
		return err
	}
	pemData, err := identity.EncodePublicKeyPEM(key.Public)
	if err != nil {
		return err
	}
	_, err = os.Stdout.Write(pemData)
	return err
}

func main() {
	var args cli
	ctx := kong.Parse(&args,
		kong.Name("masq"),
		kong.Description("A MASQUE CONNECT-IP (RFC 9484) endpoint daemon."),
		kong.Vars{"version": buildVersion()},
	)
	if err := ctx.Run(); err != nil {
		fmt.Fprintf(os.Stderr, "masq: %v\n", err)
		os.Exit(1)
	}
}
