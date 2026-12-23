package cmd

import (
	"context"
	"log"
	"net"
	"strconv"
	"time"

	"github.com/luishfonseca/network-unlock/lib"
	"github.com/urfave/cli/v3"
)

func Serve(ctx context.Context, cmd *cli.Command) error {
	srv := lib.NewServer(lib.DetectGlobalIPv6)

	// Two listeners on different networks and ports: register (internal mesh,
	// plain HTTP) and unlock (wildcard IPv6, mTLS). If either fails, tear down both.
	errCh := make(chan error, 2)
	childCtx, cancel := context.WithCancel(ctx)
	defer cancel()

	go func() {
		bind := cmdIP(cmd, "bind")
		addr := net.JoinHostPort(bind.String(), strconv.Itoa(int(cmd.Uint16("register-port"))))
		log.Printf("serve: register server starting on %s", addr)
		errCh <- srv.ServeRegister(childCtx, addr)
	}()

	ttl := cmd.Duration("ttl")
	go func() {
		addr := net.JoinHostPort("::", strconv.Itoa(int(cmd.Uint16("unlock-port"))))
		log.Printf("serve: unlock server starting on %s", addr)
		errCh <- srv.ServeUnlock(childCtx, ttl, addr)
	}()

	ticker := time.NewTicker(ttl)
	go func() {
		for {
			select {
			case <-ticker.C:
				count := srv.CleanupEntries(ttl)
				if count > 0 {
					log.Printf("serve: removed %d expired entries", count)
				}
			case <-childCtx.Done():
				ticker.Stop()
				return
			}
		}
	}()

	return <-errCh
}
