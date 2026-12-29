// Command flame-node runs the Flame node agent: it reconciles sing-box,
// WireGuard, SSTP, local speed shapers and certificates with the panel and
// reports traffic usage back.
package main

import (
	"context"
	"flag"
	"fmt"
	"log"
	"os"
	"os/signal"
	"syscall"

	"flame/internal/config"
	"flame/internal/node"
	"flame/internal/version"
)

func main() {
	showVersion := flag.Bool("version", false, "print version and exit")
	flag.Parse()
	if *showVersion {
		fmt.Printf("flame-node %s (%s)\n", version.Version, version.Commit)
		return
	}
	log.SetFlags(log.LstdFlags)
	cfg := config.NodeFromEnv()
	agent, err := node.New(cfg)
	if err != nil {
		log.Fatalf("flame-node: %v", err)
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	if err := agent.Run(ctx); err != nil {
		log.Fatalf("flame-node: %v", err)
	}
}
