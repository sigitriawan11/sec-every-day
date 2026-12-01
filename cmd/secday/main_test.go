package main

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/sigitriawan11/sec-every-day/pkg/state"
	"github.com/sigitriawan11/sec-every-day/pkg/store"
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
baseline: .secday/baseline.json
waivers: .secday/waivers.yaml
`+unless(extra, "gate:", "gate:\n  fail_on: high\n")+
		unless(extra, "enrich:", "enrich:\n  enabled: false\n")+extra)
}

// unless supplies a default YAML block only when the caller has not written
// one. Two blocks with the same key is a duplicate-key parse error, and the
// resulting usage failure looks nothing like the cause.
func unless(extra, key, block string) string {
	if strings.Contains(extra, key) {
		return ""
	}
	return block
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

// --- notifications --------------------------------------------------------

type telegramStub struct {
	mu   sync.Mutex
	sent []map[string]any
	srv  *httptest.Server
}

func newTelegramStub(t *testing.T) *telegramStub {
	t.Helper()
	s := &telegramStub{}
	s.srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		var msg map[string]any
		_ = json.Unmarshal(body, &msg)
		s.mu.Lock()
		s.sent = append(s.sent, msg)
		s.mu.Unlock()
		w.Header().Set("Content-Type", "application/json")
		fmt.Fprint(w, `{"ok":true}`)
	}))
	t.Cleanup(s.srv.Close)
	return s
}

func (s *telegramStub) messages() []map[string]any {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]map[string]any(nil), s.sent...)
}

func (p *project) withTelegram(t *testing.T, stub *telegramStub) {
	t.Helper()
	p.config(t, `
notifiers:
  - id: telegram
    type: telegram
    token: env:SECDAY_TEST_TOKEN
    chat_id: "-100777"
    api_base: `+stub.srv.URL+`
`)
}

func TestScanSendsFindingsToTelegram(t *testing.T) {
	t.Setenv("SECDAY_TEST_TOKEN", "TEST-TOKEN-VALUE-123456")
	p := newProject(t)
	stub := newTelegramStub(t)
	p.withTelegram(t, stub)

	if code, out, _ := p.run(); code != 1 {
		t.Fatalf("exit = %d\n%s", code, out)
	}

	msgs := stub.messages()
	if len(msgs) != 1 {
		t.Fatalf("sent %d messages, want 1", len(msgs))
	}
	text, _ := msgs[0]["text"].(string)
	if !strings.Contains(text, "AWS key committed") {
		t.Fatalf("message does not name the finding:\n%s", text)
	}
	if chat, _ := msgs[0]["chat_id"].(string); chat != "-100777" {
		t.Fatalf("chat = %q", chat)
	}
}

// The credential must not reach a chat message any more than it reaches the
// terminal or the database.
func TestNotificationNeverCarriesASecret(t *testing.T) {
	t.Setenv("SECDAY_TEST_TOKEN", "TEST-TOKEN-VALUE-123456")
	p := newProject(t)
	stub := newTelegramStub(t)
	p.withTelegram(t, stub)
	p.run()

	for _, m := range stub.messages() {
		text, _ := m["text"].(string)
		for _, secret := range []string{"EXAMPLEKEYVALUE0001", "EXAMPLEKEYVALUE0002", "TEST-TOKEN-VALUE-123456"} {
			if strings.Contains(text, secret) {
				t.Fatalf("a notification carried a secret:\n%s", text)
			}
		}
	}
}

// A failed scan is its own message. Folding it into a findings summary is how
// "we could not look" gets read as "we found nothing".
func TestFailedScanIsItsOwnNotification(t *testing.T) {
	t.Setenv("SECDAY_TEST_TOKEN", "TEST-TOKEN-VALUE-123456")
	p := newProject(t)
	stub := newTelegramStub(t)
	p.withTelegram(t, stub)
	p.scanner(t, "secrets.yaml", "sh", `["-c", "echo broken >&2; exit 3"]`)

	if code, _, _ := p.run(); code != 2 {
		t.Fatalf("exit = %d, want 2", code)
	}

	msgs := stub.messages()
	if len(msgs) != 1 {
		t.Fatalf("sent %d messages, want 1", len(msgs))
	}
	text, _ := msgs[0]["text"].(string)
	if !strings.Contains(text, "did not complete") || !strings.Contains(text, "unknown") {
		t.Fatalf("the message does not say the result is unknown:\n%s", text)
	}
}

func TestNoNotifySuppressesDelivery(t *testing.T) {
	t.Setenv("SECDAY_TEST_TOKEN", "TEST-TOKEN-VALUE-123456")
	p := newProject(t)
	stub := newTelegramStub(t)
	p.withTelegram(t, stub)

	p.run("-no-notify")
	if n := len(stub.messages()); n != 0 {
		t.Fatalf("sent %d messages despite -no-notify", n)
	}
}

// A missing credential stops the run before any work, rather than after
// several minutes that nobody will be told about.
func TestMissingCredentialFailsBeforeScanning(t *testing.T) {
	p := newProject(t)
	stub := newTelegramStub(t)
	p.withTelegram(t, stub)

	code, out, errOut := p.run()
	if code != exitUsage {
		t.Fatalf("exit = %d, want a usage error\n%s", code, out)
	}
	if !strings.Contains(errOut, "SECDAY_TEST_TOKEN") {
		t.Fatalf("the error does not name the missing variable: %q", errOut)
	}
	if strings.Contains(out, "BLOCKING") {
		t.Fatal("the scan ran before the credential was checked")
	}
}

func TestNotifyTestSendsASyntheticMessage(t *testing.T) {
	t.Setenv("SECDAY_TEST_TOKEN", "TEST-TOKEN-VALUE-123456")
	p := newProject(t)
	stub := newTelegramStub(t)
	p.withTelegram(t, stub)

	var out, errb bytes.Buffer
	if code := run([]string{"notify-test", p.cfgPath()}, &out, &errb); code != 0 {
		t.Fatalf("exit = %d: %s", code, errb.String())
	}

	msgs := stub.messages()
	if len(msgs) != 1 {
		t.Fatalf("sent %d messages", len(msgs))
	}
	text, _ := msgs[0]["text"].(string)
	if !strings.Contains(text, "reach you") {
		t.Fatalf("unexpected self-test body:\n%s", text)
	}
	if !strings.Contains(out.String(), "sent via telegram") {
		t.Fatalf("no confirmation printed: %q", out.String())
	}
}

// store: references need the server, and the CLI must say so rather than
// silently sending nothing.
func TestStoreReferenceIsRefusedByTheCLI(t *testing.T) {
	p := newProject(t)
	p.config(t, `
notifiers:
  - id: telegram
    type: telegram
    token: store:telegram.bot_token
    chat_id: "-100777"
`)
	code, _, errOut := p.run()
	if code != exitUsage {
		t.Fatalf("exit = %d, want a usage error", code)
	}
	if !strings.Contains(errOut, "env:NAME") {
		t.Fatalf("the error does not offer the alternative: %q", errOut)
	}
}

// --- enrichment -----------------------------------------------------------

const stubKEV = `{"vulnerabilities":[{"cveID":"CVE-2021-44228"}]}`

const stubEPSS = "cve,epss,percentile\nCVE-2021-44228,0.97540,0.99960\n"

// A dependency finding whose rule id is a CVE should be re-ranked by the
// feeds, and the reason should be stated rather than left as a number.
func TestEnrichmentRaisesPriorityAndExplainsWhy(t *testing.T) {
	feeds := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.Contains(r.URL.Path, "kev") {
			fmt.Fprint(w, stubKEV)
			return
		}
		fmt.Fprint(w, stubEPSS)
	}))
	t.Cleanup(feeds.Close)

	p := &project{dir: t.TempDir()}
	write(t, filepath.Join(p.dir, "findings.json"), `[
  {"RuleID":"CVE-2021-44228","Description":"Log4Shell","Ecosystem":"maven","Package":"log4j-core","File":"pom.xml","StartLine":40,"Match":"log4j-core 2.14.1"}
]`)
	write(t, filepath.Join(p.dir, "deps.yaml"), `
id: deps
command: cat
args: ["{{.Ref}}/findings.json"]
format: json
class: dependency
kinds: [repo]
tier: 0
default_severity: high
mapping:
  rule_id: RuleID
  title: Description
  ecosystem: Ecosystem
  package: Package
  file: File
  line: StartLine
  match: Match
`)
	write(t, filepath.Join(p.dir, "secday.yaml"), `
version: 1
targets:
  - id: repo:demo
    kind: repo
    ref: .
scanners:
  - deps.yaml
gate:
  fail_on: high
baseline: .secday/baseline.json
waivers: .secday/waivers.yaml
enrich:
  cache_dir: .secday/cache
  kev_url: `+feeds.URL+`/kev.json
  epss_url: `+feeds.URL+`/epss.csv
`)

	code, out, _ := p.run("-verbose")
	if code != 1 {
		t.Fatalf("exit = %d\n%s", code, out)
	}
	if !strings.Contains(out, "CISA KEV") {
		t.Fatalf("the kev boost was not applied or not explained:\n%s", out)
	}
	if !strings.Contains(out, "EPSS") {
		t.Fatalf("the epss score was not applied:\n%s", out)
	}
	// 50 for high, +25 kev, +15 for an epss near 1.
	if !strings.Contains(out, "[ 90]") {
		t.Fatalf("priority was not raised to 90:\n%s", out)
	}
}

// A feed being unreachable must not stop a scan, and must not be hidden.
func TestUnreachableFeedsDegradeVisibly(t *testing.T) {
	dead := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {}))
	dead.Close()

	p := newProject(t)
	p.config(t, `
enrich:
  cache_dir: .secday/cache
  kev_url: `+dead.URL+`/kev.json
  epss_url: `+dead.URL+`/epss.csv
`)

	code, out, _ := p.run()
	if code != 1 {
		t.Fatalf("exit = %d — an unreachable feed stopped the scan\n%s", code, out)
	}
	if !strings.Contains(out, "LESS INFORMATION") {
		t.Fatalf("the degradation was hidden:\n%s", out)
	}
	if !strings.Contains(out, "BLOCKING") {
		t.Fatalf("findings were lost when the feeds failed:\n%s", out)
	}
}

// Air-gapped runners must never reach out.
func TestOfflineFlagMakesNoRequests(t *testing.T) {
	var hits int
	feeds := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits++
	}))
	t.Cleanup(feeds.Close)

	p := newProject(t)
	p.config(t, `
enrich:
  cache_dir: .secday/cache
  kev_url: `+feeds.URL+`/kev.json
  epss_url: `+feeds.URL+`/epss.csv
`)

	p.run("-offline")
	if hits != 0 {
		t.Fatalf("made %d requests despite -offline", hits)
	}
}

// --- the dead man's switch ------------------------------------------------

// seedState writes state as though the target were last scanned successfully
// some time ago.
func seedState(t *testing.T, p *project, targetID string, ago time.Duration) {
	t.Helper()
	last := time.Now().UTC().Add(-ago).Format(time.RFC3339Nano)
	write(t, filepath.Join(p.dir, ".secday", "state.json"), `{
  "version": 1,
  "targets": {
    "`+targetID+`": {"id": "`+targetID+`", "last_success": "`+last+`", "last_attempt": "`+last+`"}
  }
}`)
}

// storedState reads what the run persisted. State lives in the store now; the
// JSON file is only an import source.
func storedState(t *testing.T, p *project) state.State {
	t.Helper()
	db, err := store.Open(filepath.Join(p.dir, ".secday", "secday.db"))
	if err != nil {
		t.Fatalf("opening the store: %v", err)
	}
	defer db.Close()

	st, err := db.State()
	if err != nil {
		t.Fatal(err)
	}
	return st
}

func TestScanRecordsStateForEachTarget(t *testing.T) {
	p := newProject(t)
	p.run()

	st := storedState(t, p)
	tgt, ok := st.Targets["repo:demo"]
	if !ok {
		t.Fatalf("no target recorded: %+v", st.Targets)
	}
	if tgt.LastSuccess == nil {
		t.Fatal("no successful scan recorded")
	}
}

// A scanner that has been failing produces no findings, and no findings is
// what a healthy estate also produces.
func TestFailedScanIsNotRecordedAsSuccess(t *testing.T) {
	p := newProject(t)
	p.scanner(t, "secrets.yaml", "sh", `["-c", "exit 3"]`)
	p.run()

	tgt := storedState(t, p).Targets["repo:demo"]
	if tgt.LastSuccess != nil {
		t.Fatal("a failed scan was recorded as a success")
	}
	if tgt.LastError == "" {
		t.Fatal("the failure reason was discarded")
	}
}

func TestStaleTargetIsReported(t *testing.T) {
	p := newProject(t)
	p.config(t, "\nstale_after: 24h\n")
	seedState(t, p, "repo:demo", 72*time.Hour)

	_, out, _ := p.run()
	if !strings.Contains(out, "TARGETS THAT STOPPED REPORTING") {
		t.Fatalf("staleness was not reported:\n%s", out)
	}
	if !strings.Contains(out, "Silence is not the same as safety") {
		t.Fatalf("the report does not explain why this matters:\n%s", out)
	}
}

// Checking after the run would clear every target the check exists to catch.
func TestStalenessIsJudgedBeforeTheRunUpdatesState(t *testing.T) {
	p := newProject(t)
	p.config(t, "\nstale_after: 24h\n")
	seedState(t, p, "repo:demo", 72*time.Hour)

	_, out, _ := p.run()
	if !strings.Contains(out, "TARGETS THAT STOPPED REPORTING") {
		t.Fatalf("the run cleared the staleness it was meant to report:\n%s", out)
	}
	// And the run does refresh the record, so the next one is quiet.
	_, out2, _ := p.run()
	if strings.Contains(out2, "TARGETS THAT STOPPED REPORTING") {
		t.Fatalf("staleness persisted after a successful scan:\n%s", out2)
	}
}

func TestFailOnStaleExitsTwo(t *testing.T) {
	p := newProject(t)
	// Nothing for the gate to block on, so only staleness can fail this.
	write(t, filepath.Join(p.dir, "findings.json"), `[]`)
	p.config(t, "\nstale_after: 24h\ngate:\n  fail_on_stale: true\n")
	seedState(t, p, "repo:demo", 72*time.Hour)

	code, out, _ := p.run()
	if code != 2 {
		t.Fatalf("exit = %d, want 2 — a target that stopped reporting means we could not look\n%s", code, out)
	}
}

func TestStaleIsAdvisoryByDefault(t *testing.T) {
	p := newProject(t)
	write(t, filepath.Join(p.dir, "findings.json"), `[]`)
	p.config(t, "\nstale_after: 24h\n")
	seedState(t, p, "repo:demo", 72*time.Hour)

	code, out, _ := p.run()
	if code != 0 {
		t.Fatalf("exit = %d, want 0 without fail_on_stale\n%s", code, out)
	}
	if !strings.Contains(out, "TARGETS THAT STOPPED REPORTING") {
		t.Fatal("staleness was neither reported nor failed")
	}
}

func TestZeroStaleAfterDisablesTheCheck(t *testing.T) {
	p := newProject(t)
	seedState(t, p, "repo:demo", 10000*time.Hour)

	_, out, _ := p.run()
	if strings.Contains(out, "TARGETS THAT STOPPED REPORTING") {
		t.Fatalf("the check ran with no threshold configured:\n%s", out)
	}
}

func TestStaleTargetIsNotified(t *testing.T) {
	t.Setenv("SECDAY_TEST_TOKEN", "TEST-TOKEN-VALUE-123456")
	p := newProject(t)
	stub := newTelegramStub(t)
	p.config(t, `
stale_after: 24h
notifiers:
  - id: telegram
    type: telegram
    token: env:SECDAY_TEST_TOKEN
    chat_id: "-100777"
    api_base: `+stub.srv.URL+`
`)
	seedState(t, p, "repo:demo", 72*time.Hour)
	p.run()

	var found bool
	for _, m := range stub.messages() {
		text, _ := m["text"].(string)
		if strings.Contains(text, "stopped reporting") {
			found = true
		}
	}
	if !found {
		t.Fatalf("no staleness notification was sent: %+v", stub.messages())
	}
}

// A removed host must not be reported as stale forever.
func TestRemovedTargetIsForgotten(t *testing.T) {
	p := newProject(t)
	seedState(t, p, "repo:gone", 72*time.Hour)
	p.run()

	// The JSON file is left where it is by design; the store is the truth.
	if _, kept := storedState(t, p).Targets["repo:gone"]; kept {
		t.Fatal("a target no longer configured was kept in the store")
	}
}

// --- builtin scanners -----------------------------------------------------

func TestBuiltinTLSScannerRuns(t *testing.T) {
	// A server presenting a self-signed certificate: enough to prove the
	// scanner is wired in and reporting.
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {}))
	t.Cleanup(srv.Close)
	host := strings.TrimPrefix(srv.URL, "https://")

	dir := t.TempDir()
	write(t, filepath.Join(dir, "secday.yaml"), `
version: 1
targets:
  - id: site:local
    kind: site
    ref: `+host+`
scanners:
  - builtin:tls
gate:
  fail_on: high
baseline: .secday/baseline.json
waivers: .secday/waivers.yaml
enrich:
  enabled: false
`)

	var out, errb bytes.Buffer
	code := run([]string{"scan", "-config", filepath.Join(dir, "secday.yaml"), "-no-color", "-verbose"}, &out, &errb)

	if code != 1 {
		t.Fatalf("exit = %d, want 1 for a self-signed certificate\n%s%s", code, out.String(), errb.String())
	}
	if !strings.Contains(out.String(), "self-signed") {
		t.Fatalf("the finding was not reported:\n%s", out.String())
	}
}

func TestUnknownBuiltinIsRejectedWithTheAvailableNames(t *testing.T) {
	dir := t.TempDir()
	write(t, filepath.Join(dir, "secday.yaml"), `
version: 1
targets:
  - id: site:local
    kind: site
    ref: example.com
scanners:
  - builtin:nonsense
baseline: .secday/baseline.json
waivers: .secday/waivers.yaml
enrich:
  enabled: false
`)

	var out, errb bytes.Buffer
	code := run([]string{"scan", "-config", filepath.Join(dir, "secday.yaml")}, &out, &errb)

	if code != exitUsage {
		t.Fatalf("exit = %d, want a usage error", code)
	}
	// An error that names the mistake without naming the alternatives makes
	// somebody go and read the source.
	if !strings.Contains(errb.String(), "builtin:tls") {
		t.Fatalf("the error does not list what is available: %q", errb.String())
	}
}

func TestBuiltinHTTPScannerRuns(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Access-Control-Allow-Origin", "*")
		w.Header().Set("Access-Control-Allow-Credentials", "true")
	}))
	t.Cleanup(srv.Close)

	dir := t.TempDir()
	write(t, filepath.Join(dir, "secday.yaml"), `
version: 1
targets:
  - id: site:local
    kind: site
    ref: `+srv.URL+`
scanners:
  - builtin:http
gate:
  fail_on: high
baseline: .secday/baseline.json
waivers: .secday/waivers.yaml
enrich:
  enabled: false
`)

	var out, errb bytes.Buffer
	code := run([]string{"scan", "-config", filepath.Join(dir, "secday.yaml"), "-no-color"}, &out, &errb)

	if code != 1 {
		t.Fatalf("exit = %d, want 1\n%s%s", code, out.String(), errb.String())
	}
	if !strings.Contains(out.String(), "CORS allows any origin") {
		t.Fatalf("the finding was not reported:\n%s", out.String())
	}
}

// Probing should be switched on deliberately, not inherited from a default.
func TestActiveScannerNeedsTheTierRaised(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/.env" {
			w.Write([]byte("APP_KEY=base64:abcdef\nDB_PASSWORD=x\n"))
			return
		}
		w.WriteHeader(http.StatusNotFound)
	}))
	t.Cleanup(srv.Close)

	cfg := func(maxTier string) string {
		return `
version: 1
targets:
  - id: site:local
    kind: site
    ref: ` + srv.URL + `
scanners:
  - builtin:http-paths
` + maxTier + `
gate:
  fail_on: high
baseline: .secday/baseline.json
waivers: .secday/waivers.yaml
enrich:
  enabled: false
`
	}

	// Default ceiling: the scanner is registered but never selected.
	dir := t.TempDir()
	write(t, filepath.Join(dir, "secday.yaml"), cfg(""))
	var out, errb bytes.Buffer
	if code := run([]string{"scan", "-config", filepath.Join(dir, "secday.yaml"), "-no-color"}, &out, &errb); code != 0 {
		t.Fatalf("exit = %d at the passive ceiling\n%s", code, out.String())
	}
	if strings.Contains(out.String(), "Environment file") {
		t.Fatalf("an active scanner ran at the passive ceiling:\n%s", out.String())
	}

	// Raised deliberately: now it runs.
	dir2 := t.TempDir()
	write(t, filepath.Join(dir2, "secday.yaml"), cfg("max_tier: 1"))
	out.Reset()
	errb.Reset()
	if code := run([]string{"scan", "-config", filepath.Join(dir2, "secday.yaml"), "-no-color"}, &out, &errb); code != 1 {
		t.Fatalf("exit = %d with max_tier 1\n%s%s", code, out.String(), errb.String())
	}
	if !strings.Contains(out.String(), "Environment file") {
		t.Fatalf("the exposed file was not reported:\n%s", out.String())
	}
}

// --- observers, end to end ------------------------------------------------

// portProject writes a config whose only scanner is the port observer,
// restricted to the given ports so the test does not scan the machine.
func portProject(t *testing.T, ports string) string {
	t.Helper()
	dir := t.TempDir()
	write(t, filepath.Join(dir, "secday.yaml"), `
version: 1
max_tier: 1
targets:
  - id: host:local
    kind: host
    ref: 127.0.0.1
    labels:
      ports: "`+ports+`"
scanners:
  - builtin:ports
gate:
  fail_on: high
baseline: .secday/baseline.json
waivers: .secday/waivers.yaml
state: .secday/state.json
snapshots: .secday/snapshots.json
enrich:
  enabled: false
`)
	return filepath.Join(dir, "secday.yaml")
}

func runCfg(t *testing.T, cfgPath string, args ...string) (int, string, string) {
	t.Helper()
	var out, errb bytes.Buffer
	full := append([]string{"scan", "-config", cfgPath, "-no-color"}, args...)
	code := run(full, &out, &errb)
	return code, out.String(), errb.String()
}

// A tool that greets a new installation with a hundred "this changed" alerts
// gets switched off that afternoon.
func TestFirstObservationIsSilentThenAChangeIsReported(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	_, port, _ := net.SplitHostPort(ln.Addr().String())

	cfg := portProject(t, port)

	// First run: the port is open, but there is nothing to compare against.
	code, out, _ := runCfg(t, cfg)
	if code != 0 {
		t.Fatalf("the first observation produced findings: exit %d\n%s", code, out)
	}
	if !snapshotRecorded(t, filepath.Dir(cfg), "host:local", "ports") {
		t.Fatal("nothing was recorded, so nothing will ever be comparable")
	}

	// Close it. Now something moved.
	ln.Close()

	code, out, _ = runCfg(t, cfg)
	if !strings.Contains(out, "stopped answering") {
		t.Fatalf("a port closing was not reported:\n%s", out)
	}
	// Closing is medium, which is below the configured bar.
	if code != 0 {
		t.Fatalf("exit = %d; a closed port should be advisory here\n%s", code, out)
	}
}

func TestOpenedPortBlocks(t *testing.T) {
	// Observe with nothing listening first.
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	_, port, _ := net.SplitHostPort(ln.Addr().String())
	ln.Close()

	cfg := portProject(t, port)
	if code, out, _ := runCfg(t, cfg); code != 0 {
		t.Fatalf("first run exit = %d\n%s", code, out)
	}

	// Now open it.
	ln2, err := net.Listen("tcp", "127.0.0.1:"+port)
	if err != nil {
		t.Skipf("could not re-bind port %s: %v", port, err)
	}
	defer ln2.Close()

	code, out, _ := runCfg(t, cfg)
	if code != 1 {
		t.Fatalf("exit = %d, want 1 — a port opening is high\n%s", code, out)
	}
	if !strings.Contains(out, "opened since the last scan") {
		t.Fatalf("the opened port was not reported:\n%s", out)
	}
}

// Probing ports is active, so the default passive ceiling must not run it.
func TestPortObserverNeedsTheTierRaised(t *testing.T) {
	cfg := portProject(t, "22")
	body := read(t, cfg)
	write(t, cfg, strings.Replace(body, "max_tier: 1\n", "", 1))

	code, out, _ := runCfg(t, cfg)
	if code != 0 {
		t.Fatalf("exit = %d at the passive ceiling\n%s", code, out)
	}
	// Nothing ran, so nothing was recorded.
	if snapshotRecorded(t, filepath.Dir(cfg), "host:local", "ports") {
		t.Fatal("an active observer ran at the passive ceiling")
	}
}

// snapshotRecorded reports whether an observation reached the store.
func snapshotRecorded(t *testing.T, dir, targetID, kind string) bool {
	t.Helper()
	db, err := store.Open(filepath.Join(dir, ".secday", "secday.db"))
	if err != nil {
		t.Fatalf("opening the store: %v", err)
	}
	defer db.Close()

	snaps, err := db.Snapshots()
	if err != nil {
		t.Fatal(err)
	}
	_, ok := snaps.Get(targetID, kind)
	return ok
}

// --- the kill switch ------------------------------------------------------

// The gesture the documentation promises has to stop a CI run too.
func TestTouchingTheHaltFileStopsAScan(t *testing.T) {
	p := newProject(t)

	// It works normally first.
	if code, _, _ := p.run(); code != 1 {
		t.Fatalf("baseline exit = %d", code)
	}

	write(t, filepath.Join(p.dir, ".secday", "HALT"), "")

	code, out, errOut := p.run()
	if code != 2 {
		t.Fatalf("exit = %d, want 2 — nothing ran, so the result is unknown\n%s", code, out)
	}
	if !strings.Contains(errOut, "halted") {
		t.Fatalf("the refusal was not explained: %q", errOut)
	}
	if !strings.Contains(errOut, "unknown rather than clean") {
		t.Fatalf("the report does not say the result is unknown: %q", errOut)
	}
	if strings.Contains(out, "BLOCKING") {
		t.Fatal("a scan ran despite the kill switch")
	}
}

func TestHaltAndResumeCommands(t *testing.T) {
	p := newProject(t)

	var out, errb bytes.Buffer
	if code := run([]string{"halt", "-config", p.cfgPath(), "incident", "42"}, &out, &errb); code != 0 {
		t.Fatalf("halt exit = %d: %s", code, errb.String())
	}

	// The reason has to survive, or the next person has to guess.
	out.Reset()
	if code := run([]string{"halt", "-config", p.cfgPath(), "-status"}, &out, &errb); code != 1 {
		t.Fatalf("status exit = %d while halted", code)
	}
	if !strings.Contains(out.String(), "incident 42") {
		t.Fatalf("the reason was lost: %q", out.String())
	}

	if code, _, _ := p.run(); code != 2 {
		t.Fatalf("a scan ran after halt: exit %d", code)
	}

	out.Reset()
	if code := run([]string{"resume", "-config", p.cfgPath()}, &out, &errb); code != 0 {
		t.Fatalf("resume exit = %d: %s", code, errb.String())
	}

	out.Reset()
	if code := run([]string{"halt", "-config", p.cfgPath(), "-status"}, &out, &errb); code != 0 {
		t.Fatalf("status exit = %d after resume", code)
	}
	if code, _, _ := p.run(); code != 1 {
		t.Fatalf("scanning did not resume: exit %d", code)
	}
}

func TestResumingWhenNotHaltedIsFine(t *testing.T) {
	p := newProject(t)
	var out, errb bytes.Buffer
	if code := run([]string{"resume", "-config", p.cfgPath()}, &out, &errb); code != 0 {
		t.Fatalf("exit = %d: %s", code, errb.String())
	}
}

// --- serve ----------------------------------------------------------------

// The refusal from ADR-0004, reaching all the way to the command line.
func TestServeRefusesToExposeItselfWithoutAToken(t *testing.T) {
	p := newProject(t)
	p.config(t, `
server:
  listen: 0.0.0.0:7777
`)
	var out, errb bytes.Buffer
	code := run([]string{"serve", "-config", p.cfgPath()}, &out, &errb)

	if code != exitUsage {
		t.Fatalf("exit = %d, want a usage error\n%s", code, errb.String())
	}
	if !strings.Contains(errb.String(), "refusing") {
		t.Fatalf("the refusal was not explained: %q", errb.String())
	}
	// The message has to say what to do instead.
	if !strings.Contains(errb.String(), "127.0.0.1") {
		t.Fatalf("the error does not offer an alternative: %q", errb.String())
	}
}

func TestServeStartsAndStopsCleanly(t *testing.T) {
	p := newProject(t)
	p.config(t, `
server:
  listen: 127.0.0.1:0
`)

	// Serve blocks, so it runs in the background and is interrupted the way a
	// real operator would interrupt it.
	done := make(chan int, 1)
	var out, errb bytes.Buffer
	go func() {
		done <- run([]string{"serve", "-config", p.cfgPath(), "-no-http"}, &out, &errb)
	}()

	// No schedule is configured, so the loop should report that and idle.
	time.Sleep(300 * time.Millisecond)
	proc, err := os.FindProcess(os.Getpid())
	if err != nil {
		t.Fatal(err)
	}
	if err := proc.Signal(os.Interrupt); err != nil {
		t.Skipf("cannot signal this process: %v", err)
	}

	select {
	case code := <-done:
		if code != 0 {
			t.Fatalf("exit = %d\n%s%s", code, out.String(), errb.String())
		}
	case <-time.After(5 * time.Second):
		t.Fatal("serve did not stop on interrupt")
	}
}

func TestServeRejectsAnImpossibleSchedule(t *testing.T) {
	p := newProject(t)
	p.config(t, `
schedule:
  rules:
    - targets: ["repo:*"]
      every: 1s
`)
	var out, errb bytes.Buffer
	if code := run([]string{"serve", "-config", p.cfgPath()}, &out, &errb); code != exitUsage {
		t.Fatalf("exit = %d, want a usage error for a one-second interval", code)
	}
	if !strings.Contains(errb.String(), "minimum") {
		t.Fatalf("the error does not explain the limit: %q", errb.String())
	}
}
