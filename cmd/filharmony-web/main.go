// Command filharmony-web serves a page that shows and controls a filharmony
// miner assembly. Without token_file it serves this machine only.
//
//	filharmony-web [-config web.toml]
package main

import (
	"context"
	"errors"
	"flag"
	"log"
	"os"
	"os/signal"
	"syscall"

	"github.com/dire-states/filharmony-common/assembly"
	"github.com/dire-states/filharmony-common/config"
	"github.com/dire-states/filharmony-web/internal/web"
)

func main() {
	configPath := flag.String("config", "", "path to the config file (default web.toml next to the executable, in its parent dir, or in ../run)")
	flag.Parse()
	log.SetOutput(os.Stderr)
	log.SetPrefix("filharmony-web: ")

	log.Print(web.Experimental)

	path := *configPath
	if path == "" {
		p, err := config.DefaultPath("web.toml")
		if err != nil {
			log.Fatal(err)
		}
		path = p
	}
	cfg, err := assembly.LoadFrontend(path, "127.0.0.1:8642")
	if err != nil {
		log.Fatal(err)
	}
	token := ""
	if cfg.TokenFile != "" {
		if token, err = config.ReadToken(cfg.TokenFile); err != nil {
			log.Fatal(err)
		}
	}
	// Before anything else: a page open to the network needs the token.
	if err := web.Check(cfg.Listen, token); err != nil {
		log.Fatal(err)
	}
	a, err := assembly.New(&cfg.Assembly, cfg.StateDir)
	if err != nil {
		log.Fatal(err)
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	if err := web.Run(ctx, a, web.Options{Listen: cfg.Listen, Hosts: cfg.Hosts, Token: token}); err != nil && !errors.Is(err, context.Canceled) {
		log.Fatal(err)
	}
}
