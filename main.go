package main

import (
	"context"
	"log"
	"os"
	"time"

	"github.com/luishfonseca/network-unlock/cmd"
	"github.com/urfave/cli/v3"
)

var Version = "dev"

func main() {
	app := &cli.Command{
		Commands: []*cli.Command{
			{
				Name:    "serve",
				Aliases: []string{"s"},
				Action:  cmd.Serve,
				Flags: []cli.Flag{
					&cmd.IPFlag{
						Required: true,
						Name:     "bind",
						Aliases:  []string{"b"},
					},
					&cli.Uint16Flag{
						Name:  "register-port",
						Value: 9744,
					},
					&cli.Uint16Flag{
						Name:  "unlock-port",
						Value: 9745,
					},
					&cli.DurationFlag{
						Name:  "ttl",
						Value: 5 * time.Minute,
					},
				},
			},
			{
				Name:    "prepare",
				Aliases: []string{"p"},
				Action:  cmd.Prepare,
				Flags: []cli.Flag{
					&cli.StringFlag{
						Required: true,
						Name:     "server",
						Aliases:  []string{"s"},
					},
					&cli.Uint16Flag{
						Name:  "register-port",
						Value: 9744,
					},
					&cli.StringFlag{
						Name:  "luks-crypt",
						Value: "/dev/mapper/root_crypt",
					},
					&cli.StringFlag{
						Name:  "luks-key",
						Value: "/recovery/root.key",
					},
					&cli.IntFlag{
						Name:  "luks-slot",
						Value: 7,
					},
					&cli.IntFlag{
						Name:    "random-bytes",
						Aliases: []string{"B"},
						Value:   64,
					},
					&cli.StringFlag{
						Name:  "dir",
						Value: "/boot/unlock",
					},
					&cli.DurationFlag{
						Name:  "timeout",
						Value: 10 * time.Second,
					},
				},
			},
			{
				Name:    "unlock",
				Aliases: []string{"u"},
				Action:  cmd.Unlock,
				Flags: []cli.Flag{
					&cli.StringFlag{
						Required: true,
						Name:     "fifo",
					},
					&cli.Uint16Flag{
						Name:  "unlock-port",
						Value: 9745,
					},
					&cli.StringFlag{
						Name:  "dir",
						Value: "/sysroot/boot/unlock",
					},
					&cli.DurationFlag{
						Name:  "timeout",
						Value: 10 * time.Second,
					},
				},
			},
			{
				Name:    "cleanup",
				Aliases: []string{"c"},
				Action:  cmd.Cleanup,
				Flags: []cli.Flag{
					&cli.StringFlag{
						Name:  "luks-crypt",
						Value: "/dev/mapper/root_crypt",
					},
					&cli.StringFlag{
						Name:  "luks-key",
						Value: "/recovery/root.key",
					},
					&cli.IntFlag{
						Name:  "luks-slot",
						Value: 7,
					},
				},
			},
		},
		Version: Version,
	}

	if err := app.Run(context.Background(), os.Args); err != nil {
		log.Fatal(err)
	}
}
