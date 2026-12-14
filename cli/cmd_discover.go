//go:build windows

package main

import (
	"flag"
	"fmt"
	"time"
)

func runDiscoverCommand(args []string) error {
	fs := flag.NewFlagSet("discover", flag.ContinueOnError)
	discPort := fs.Int("discovery-port", defaultDiscPort, "UDP discovery port")
	token := fs.String("token", defaultToken, "Shared auth token")
	timeoutMs := fs.Int("timeout", 1500, "Discovery timeout in milliseconds")
	if err := fs.Parse(args); err != nil {
		return err
	}

	// If token not explicitly passed, inherit from VM client.ini if present
	explicitToken := false
	fs.Visit(func(f *flag.Flag) {
		if f.Name == "token" {
			explicitToken = true
		}
	})
	if !explicitToken {
		cfg := parseSimpleINI(defaultClientConfig)
		if t := cfg["token"]; t != "" {
			*token = t
		}
	}

	fmt.Printf("Scanning subnet on UDP:%d ...\n", *discPort)
	hosts, err := discoverSubnetHosts(*discPort, *token, time.Duration(*timeoutMs)*time.Millisecond)
	if err != nil {
		return err
	}
	if len(hosts) == 0 {
		fmt.Println("No xhsm hosts found on this subnet.")
		return nil
	}
	fmt.Printf("Found %d xhsm host(s):\n", len(hosts))
	for _, h := range hosts {
		fmt.Printf("  %-20s  %s:%d  (rtt=%v)\n", h.HostName, h.IP, h.TCPPort, h.RTT.Round(time.Millisecond))
	}
	return nil
}
