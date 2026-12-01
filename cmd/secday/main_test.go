package main

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// End-to-end tests drive the real command against a project built in a temp
// directory, using `cat` and `sh` as stand-in scanners so nothing external is
// required.

type project struct {
	dir string
}

func newProject(t *testing.T) *project {
	t.Helper()
	p := &project{dir: t.TempDir()}
	write(t, filepath.Join(p.dir, "findings.json"), `[
  {"RuleID":"aws-access-token","Description":"AWS key committed","File":"config/app.yaml","StartLine":12,"Secret":"EXAMPLEKEYVALUE0001","Match":"aws_key: EXAMPLEKEYVALUE0001"},
  {"RuleID":"generic-api-key","Description":"API key in source","File":"src/client.go","StartLine":44,"Secret":"EXAMPLEKEYVALUE0002","Match":"apiKey = EXAMPLEKEYVALUE0002"}
]`)
	p.scanner(t, "secrets.yaml", "cat", `["{{.Ref}}/findings.json"]`)
	p.config(t, "")
	return p
}

func (p *project) scanner(t *testing.T, name, command, args string) {
	t.Helper()
	write(t, filepath.Join(p.dir, name), `
id: `+strings.TrimSuffix(name, ".yaml")+`
command: `+command+`
args: `+args+`
format: json
class: secret
kinds: [repo]
tier: 0
success_exit_codes: [0, 1]
default_severity: critical
mapping:
  rule_id: RuleID
  title: Description
  file: File
  line: StartLine
  match: Match
  secret: Secret
`)
}

func (p *project) config(t *testing.T, extra string) {
	t.Helper()
	write(t, filepath.Join(p.dir, "secday.yaml"), `
version: 1
targets:
  - id: repo:demo
    kind: repo
    ref: .
scanners:
  - secrets.yaml
gate:
  fail_on: high
baseline: .secday/baseline.json
waivers: .secday/waivers.yaml
`+extra)
}

func (p *project) cfgPath() string { return filepath.Join(p.dir, "secday.yaml") }

func (p *project) run(args ...string) (code int, stdout, stderr string) {
	var out, errb bytes.Buffer
	full := append([]string{"scan", "-config", p.cfgPath(), "-no-color"}, args...)
	code = run(full, &out, &errb)
	return code, out.String(), errb.String()
}

func write(t *testing.T, path, body string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
}

func TestFirstScanBlocks(t *testing.T) {
	p := newProject(t)
	code, out, _ := p.run()

	if code != 1 {
		t.Fatalf("exit = %d, want 1\n%s", code, out)
	}
	if !strings.Contains(out, "BLOCKING (2)") {
		t.Fatalf("report does not list the findings:\n%s", out)
	}
	if !strings.Contains(out, "FAIL:") {
		t.Fatalf("report does not say it failed:\n%s", out)
	}
}

// The raw credential must not reach the terminal any more than it reaches the
// database.
func TestReportNeverPrintsASecret(t *testing.T) {
	p := newProject(t)
	_, out, _ := p.run("-verbose")
	for _, secret := range []string{"EXAMPLEKEYVALUE0001", "EXAMPLEKEYVALUE0002"} {
		if strings.Contains(out, secret) {
			t.Fatalf("the report printed a raw secret:\n%s", out)
		}
	}
	if !strings.Contains(out, "sha256:") {
		t.Fatalf("the redacted form is missing, so the finding is unidentifiable:\n%s", out)
	}
}

// The property the whole gate design rests on.
func TestInheritedFindingsStopBlockingOnceBaselined(t *testing.T) {
	p := newProject(t)

	if code, _, _ := p.run("-update-baseline"); code != 1 {
		t.Fatalf("first run exit = %d, want 1", code)
	}
	if _, err := os.Stat(filepath.Join(p.dir, ".secday", "baseline.json")); err != nil {
		t.Fatalf("baseline was not written: %v", err)
	}

	code, out, _ := p.run()
	if code != 0 {
		t.Fatalf("second run exit = %d, want 0 — inherited findings must not block\n%s", code, out)
	}
	if !strings.Contains(out, "PASS:") {
		t.Fatalf("second run did not pass:\n%s", out)
	}
}

func TestNewFindingAfterBaselineBlocks(t *testing.T) {
	p := newProject(t)
	p.run("-update-baseline")

	// A third secret appears.
	write(t, filepath.Join(p.dir, "findings.json"), `[
  {"RuleID":"aws-access-token","Description":"AWS key committed","File":"config/app.yaml","StartLine":12,"Secret":"EXAMPLEKEYVALUE0001","Match":"x"},
  {"RuleID":"generic-api-key","Description":"API key in source","File":"src/client.go","StartLine":44,"Secret":"EXAMPLEKEYVALUE0002","Match":"y"},
  {"RuleID":"private-key","Description":"Private key material","File":"deploy/key.pem","StartLine":1,"Secret":"EXAMPLEKEYVALUE0003","Match":"z"}
]`)

	code, out, _ := p.run()
	if code != 1 {
		t.Fatalf("exit = %d, want 1 for a newly introduced finding\n%s", code, out)
	}
	if !strings.Contains(out, "BLOCKING (1)") {
		t.Fatalf("want exactly the new finding blocking:\n%s", out)
	}
}

func TestWaiverSuppressesAtTheGate(t *testing.T) {
	p := newProject(t)
	write(t, filepath.Join(p.dir, ".secday", "waivers.yaml"), `
version: 1
waivers:
  - rule: aws-access-token
    reason: rotated already; removal from history is scheduled
    until: 2099-01-01T00:00:00Z
    by: sigit
  - rule: generic-api-key
    reason: test fixture, not a live credential
    until: 2099-01-01T00:00:00Z
    by: sigit
`)
	code, out, _ := p.run()
	if code != 0 {
		t.Fatalf("exit = %d, want 0 with both findings waived\n%s", code, out)
	}
	if !strings.Contains(out, "WAIVED (2)") {
		t.Fatalf("waived findings were hidden rather than listed:\n%s", out)
	}
}

func TestWaiverWithoutExpiryIsRejected(t *testing.T) {
	p := newProject(t)
	write(t, filepath.Join(p.dir, ".secday", "waivers.yaml"), `
version: 1
waivers:
  - rule: aws-access-token
    reason: forever please
`)
	code, _, errOut := p.run()
	if code != exitUsage {
		t.Fatalf("exit = %d, want a usage error", code)
	}
	if !strings.Contains(errOut, "expiry") {
		t.Fatalf("the error does not explain what is wrong: %q", errOut)
	}
}

// A build must never go green because the check did not run.
func TestFailedScanExitsTwo(t *testing.T) {
	p := newProject(t)
	p.scanner(t, "secrets.yaml", "sh", `["-c", "echo 'cannot reach target' >&2; exit 3"]`)

	code, out, _ := p.run()
	if code != 2 {
		t.Fatalf("exit = %d, want 2\n%s", code, out)
	}
	if !strings.Contains(out, "SCANS THAT DID NOT COMPLETE") {
		t.Fatalf("the failure was not reported first:\n%s", out)
	}
	if !strings.Contains(out, "unknown, not clean") {
		t.Fatalf("the report does not say the result is unknown:\n%s", out)
	}
}

// Recording a broken run as the accepted state would make every real finding
// look resolved on the next scan.
func TestBaselineIsNotWrittenFromAFailedScan(t *testing.T) {
	p := newProject(t)
	p.scanner(t, "secrets.yaml", "sh", `["-c", "exit 3"]`)

	code, _, errOut := p.run("-update-baseline")
	if code != 2 {
		t.Fatalf("exit = %d, want 2", code)
	}
	if !strings.Contains(errOut, "refusing to update the baseline") {
		t.Fatalf("no refusal was reported: %q", errOut)
	}
	if _, err := os.Stat(filepath.Join(p.dir, ".secday", "baseline.json")); err == nil {
		t.Fatal("a baseline was written from a failed scan")
	}
}

func TestJSONOutputIsValid(t *testing.T) {
	p := newProject(t)
	code, out, _ := p.run("-format", "json")
	if code != 1 {
		t.Fatalf("exit = %d, want 1", code)
	}

	var doc struct {
		Passed   bool `json:"passed"`
		ExitCode int  `json:"exit_code"`
		Blocking []struct {
			Fingerprint string `json:"fingerprint"`
			GroupKey    string `json:"group_key"`
		} `json:"blocking"`
		FailedScans []any `json:"failed_scans"`
	}
	if err := json.Unmarshal([]byte(out), &doc); err != nil {
		t.Fatalf("output is not valid json: %v\n%s", err, out)
	}
	if doc.Passed || doc.ExitCode != 1 || len(doc.Blocking) != 2 {
		t.Fatalf("unexpected document: %+v", doc)
	}
	if doc.FailedScans == nil {
		t.Fatal("empty lists must serialise as [] rather than null")
	}
	if doc.Blocking[0].GroupKey == "" {
		t.Fatal("group key missing from the json report")
	}
}

func TestFailOnFlagOverridesConfig(t *testing.T) {
	p := newProject(t)
	// Nothing is above critical+1, so raising the bar leaves them advisory.
	code, out, _ := p.run("-fail-on", "critical")
	if code != 1 {
		t.Fatalf("exit = %d, want 1 — the findings are critical", code)
	}

	p2 := newProject(t)
	p2.scanner(t, "secrets.yaml", "cat", `["{{.Ref}}/findings.json"]`)
	write(t, filepath.Join(p2.dir, "secrets.yaml"),
		strings.Replace(read(t, filepath.Join(p2.dir, "secrets.yaml")),
			"default_severity: critical", "default_severity: low", 1))

	code, out, _ = p2.run("-fail-on", "high")
	if code != 0 {
		t.Fatalf("exit = %d, want 0 for low findings under a high bar\n%s", code, out)
	}
	if !strings.Contains(out, "ADVISORY (2)") {
		t.Fatalf("low findings were dropped rather than reported:\n%s", out)
	}
}

func TestBadFlagsAndCommands(t *testing.T) {
	p := newProject(t)

	if code, _, _ := p.run("-format", "xml"); code != exitUsage {
		t.Fatalf("unknown format exit = %d", code)
	}
	if code, _, _ := p.run("-fail-on", "catastrophic"); code != exitUsage {
		t.Fatalf("unknown severity exit = %d", code)
	}

	var out, errb bytes.Buffer
	if code := run([]string{"nonsense"}, &out, &errb); code != exitUsage {
		t.Fatalf("unknown command exit = %d", code)
	}
	if code := run(nil, &out, &errb); code != exitUsage {
		t.Fatalf("no arguments exit = %d", code)
	}
	out.Reset()
	if code := run([]string{"version"}, &out, &errb); code != 0 || !strings.Contains(out.String(), "secday") {
		t.Fatalf("version exit = %d out = %q", code, out.String())
	}
}

func TestMissingConfigIsAUsageError(t *testing.T) {
	var out, errb bytes.Buffer
	code := run([]string{"scan", "-config", filepath.Join(t.TempDir(), "absent.yaml")}, &out, &errb)
	if code != exitUsage {
		t.Fatalf("exit = %d, want a usage error", code)
	}
}

func read(t *testing.T, path string) string {
	t.Helper()
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}
