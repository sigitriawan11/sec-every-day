package main

import (
	"flag"
	"fmt"
	"io"
	"strings"

	"github.com/sigitriawan11/sec-every-day/pkg/config"
	"github.com/sigitriawan11/sec-every-day/pkg/halt"
)

// cmdHalt engages or reports the kill switch.
//
// It writes the same file `touch` would. The command exists for the reason
// and the timestamp, not because the file needs a program to create it —
// anybody who cannot run this binary can still stop scanning with a shell.
func cmdHalt(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("halt", flag.ContinueOnError)
	fs.SetOutput(stderr)
	cfgPath := fs.String("config", config.DefaultPath, "project config file")
	status := fs.Bool("status", false, "report whether scanning is halted and exit")
	fs.Usage = func() {
		fmt.Fprint(stderr, "Usage: secday halt [flags] [reason...]\n\nFlags:\n")
		fs.PrintDefaults()
	}
	if err := fs.Parse(args); err != nil {
		return exitUsage
	}

	cfg, err := config.Load(*cfgPath)
	if err != nil {
		fmt.Fprintf(stderr, "secday: %v\n", err)
		return exitUsage
	}
	path := cfg.Resolve(cfg.Halt)

	if *status {
		st := halt.Check(path)
		fmt.Fprintln(stdout, st.Describe())
		if st.Engaged {
			return 1
		}
		return 0
	}

	if err := halt.Engage(path, strings.Join(fs.Args(), " ")); err != nil {
		fmt.Fprintf(stderr, "secday: %v\n", err)
		return exitInternal
	}
	fmt.Fprintf(stdout, "scanning halted (%s)\n", path)
	fmt.Fprintf(stdout, "resume with: secday resume\n")
	return 0
}

// cmdResume releases the kill switch.
func cmdResume(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("resume", flag.ContinueOnError)
	fs.SetOutput(stderr)
	cfgPath := fs.String("config", config.DefaultPath, "project config file")
	if err := fs.Parse(args); err != nil {
		return exitUsage
	}

	cfg, err := config.Load(*cfgPath)
	if err != nil {
		fmt.Fprintf(stderr, "secday: %v\n", err)
		return exitUsage
	}

	if err := halt.Release(cfg.Resolve(cfg.Halt)); err != nil {
		fmt.Fprintf(stderr, "secday: %v\n", err)
		return exitInternal
	}
	fmt.Fprintln(stdout, "scanning resumed")
	return 0
}
