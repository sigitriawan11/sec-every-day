// Command secday scans repositories, hosts, images, and sites, remembers what
// it found, and fails a build only on what a change introduced.
//
// The CLI works with no server. That is deliberate: running `secday scan` on a
// laptop is the cheapest way to find out whether this is useful, and requiring
// a server first would lose most people at step one.
package main

import (
	"fmt"
	"io"
	"os"
)

// version is overridden at build time with -ldflags "-X main.version=...".
var version = "dev"

func main() {
	os.Exit(run(os.Args[1:], os.Stdout, os.Stderr))
}

func run(args []string, stdout, stderr io.Writer) int {
	if len(args) == 0 {
		usage(stderr)
		return 64 // EX_USAGE
	}

	switch args[0] {
	case "scan":
		return cmdScan(args[1:], stdout, stderr)
	case "notify-test":
		return cmdNotifyTest(args[1:], stdout, stderr)
	case "serve":
		return cmdServe(args[1:], stdout, stderr)
	case "halt":
		return cmdHalt(args[1:], stdout, stderr)
	case "resume":
		return cmdResume(args[1:], stdout, stderr)
	case "version", "--version", "-v":
		fmt.Fprintf(stdout, "secday %s\n", version)
		return 0
	case "help", "--help", "-h":
		usage(stdout)
		return 0
	default:
		fmt.Fprintf(stderr, "secday: unknown command %q\n\n", args[0])
		usage(stderr)
		return 64
	}
}

func usage(w io.Writer) {
	fmt.Fprint(w, `secday — a security control plane for a handful of servers and repos

USAGE
  secday <command> [flags]

COMMANDS
  scan         Scan the configured targets and apply the gate policy
  serve        Run scheduled scans and serve the API
  notify-test  Send a synthetic message to every configured notifier
  halt         Stop all scanning (same effect as: touch .secday/HALT)
  resume       Permit scanning again
  version      Print the version
  help         Print this message

EXIT CODES
  0   no new findings above the threshold
  1   new findings above the threshold
  2   a scan did not complete — the result is unknown, not clean
  64  usage error
  70  internal error

Run "secday scan -h" for the scan flags.
`)
}
