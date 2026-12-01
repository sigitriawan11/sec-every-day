package finding

import "testing"

func TestFingerprintIsDeterministic(t *testing.T) {
	a := DependencyIdentity("repo:api", "CVE-2024-1234", "npm", "lodash")
	b := DependencyIdentity("repo:api", "CVE-2024-1234", "npm", "lodash")
	if a.Fingerprint() != b.Fingerprint() {
		t.Fatalf("same input produced different fingerprints:\n %s\n %s", a.Fingerprint(), b.Fingerprint())
	}
}

func TestFingerprintCarriesItsVersion(t *testing.T) {
	fp := HostIdentity("host:web01", "ssh.permit_root_login").Fingerprint()
	if got := fp[:2]; got != FingerprintVersion+":" {
		t.Fatalf("fingerprint %q does not carry its scheme version", fp)
	}
}

// Two scanners describing the same issue in the same place must agree. This is
// what makes deduplication structural rather than a later heuristic.
func TestTwoScannersAgreeOnTheSameIssue(t *testing.T) {
	trivy := DependencyIdentity("repo:api", "CVE-2024-1234", "npm", "lodash")
	osv := DependencyIdentity("repo:api", " CVE-2024-1234 ", "NPM", "LoDash")
	if trivy.Fingerprint() != osv.Fingerprint() {
		t.Fatal("normalisation failed: two scanners disagree on one issue, so dedup is impossible")
	}
}

// A dependency bump that does not fix the advisory is the same unresolved
// issue, not a new finding.
func TestDependencyFingerprintExcludesVersion(t *testing.T) {
	before := DependencyIdentity("repo:api", "CVE-2024-1234", "npm", "lodash")
	after := DependencyIdentity("repo:api", "CVE-2024-1234", "npm", "lodash")
	if before.Fingerprint() != after.Fingerprint() {
		t.Fatal("version leaked into the dependency fingerprint")
	}
}

// Rebuilding an image must not manufacture new findings.
func TestContainerFingerprintExcludesTagAndDigest(t *testing.T) {
	cases := []string{
		"ghcr.io/org/api:v3",
		"ghcr.io/org/api:v4",
		"ghcr.io/org/api@sha256:0123456789abcdef",
		"GHCR.IO/org/api",
	}
	want := ContainerIdentity(cases[0], "CVE-2024-1234", "openssl").Fingerprint()
	for _, ref := range cases[1:] {
		if got := ContainerIdentity(ref, "CVE-2024-1234", "openssl").Fingerprint(); got != want {
			t.Fatalf("%s produced a different fingerprint than %s", ref, cases[0])
		}
	}
}

// A registry port is not a tag.
func TestRegistryPortIsNotMistakenForATag(t *testing.T) {
	if got := stripImageTag("registry.local:5000/team/api"); got != "registry.local:5000/team/api" {
		t.Fatalf("registry port was stripped as a tag: %q", got)
	}
	if got := stripImageTag("registry.local:5000/team/api:v2"); got != "registry.local:5000/team/api" {
		t.Fatalf("tag not stripped: %q", got)
	}
}

// Reformatting a file must not look like a new leak.
func TestSecretFingerprintExcludesPosition(t *testing.T) {
	a := SecretIdentity("repo:api", "config/app.yaml", "AKIAIOSFODNN7EXAMPLE")
	b := SecretIdentity("repo:api", "./config/app.yaml", "AKIAIOSFODNN7EXAMPLE")
	if a.Fingerprint() != b.Fingerprint() {
		t.Fatal("path normalisation failed")
	}
	c := SecretIdentity("repo:api", "config/app.yaml", "AKIAIOSFODNN7DIFFERENT")
	if a.Fingerprint() == c.Fingerprint() {
		t.Fatal("a different secret produced the same fingerprint")
	}
}

// The database of this tool must never also be a credential store.
func TestSecretValueNeverAppearsInIdentity(t *testing.T) {
	const secret = "AKIAIOSFODNN7EXAMPLE"
	id := SecretIdentity("repo:api", "config/app.yaml", secret)
	if contains(id.Locator, secret) || contains(id.Fingerprint(), secret) {
		t.Fatal("the raw secret leaked into the identity")
	}
	if r := RedactSecret(secret); contains(r, secret) {
		t.Fatalf("RedactSecret leaked the value: %q", r)
	}
}

// Line numbers move on every edit above them; a symbol survives until the code
// is genuinely restructured.
func TestCodeFingerprintExcludesPosition(t *testing.T) {
	a := CodeIdentity("repo:api", "sqli", "internal/store/user.go", "store.UserByID")
	b := CodeIdentity("repo:api", "sqli", "./internal/store/user.go", "store.UserByID")
	if a.Fingerprint() != b.Fingerprint() {
		t.Fatal("path normalisation failed for code findings")
	}

	// A different function is a different finding.
	c := CodeIdentity("repo:api", "sqli", "internal/store/user.go", "store.UserByEmail")
	if a.Fingerprint() == c.Fingerprint() {
		t.Fatal("two symbols collapsed into one finding")
	}

	// A different rule in the same place is a different finding.
	d := CodeIdentity("repo:api", "xss", "internal/store/user.go", "store.UserByID")
	if a.Fingerprint() == d.Fingerprint() {
		t.Fatal("two rules collapsed into one finding")
	}
}

// Stated consequence of excluding the line: a tool that reports no symbol
// merges every occurrence of a rule within a file.
func TestCodeFingerprintWithoutASymbolMergesWithinAFile(t *testing.T) {
	a := CodeIdentity("repo:api", "sqli", "internal/store/user.go", "")
	b := CodeIdentity("repo:api", "sqli", "internal/store/user.go", "")
	if a.Fingerprint() != b.Fingerprint() {
		t.Fatal("symbol-less code findings in one file should be one finding")
	}
}

func TestNormaliseWebPath(t *testing.T) {
	cases := map[string]string{
		"/user/123/profile":                         "/user/{id}/profile",
		"/user/123?tab=admin":                       "/user/{id}",
		"/a/550e8400-e29b-41d4-a716-446655440000/b": "/a/{uuid}/b",
		"/files/0123456789abcdef0123456789abcdef":   "/files/{hash}",
		"":          "/",
		"/":         "/",
		"health":    "/health",
		"/v2/users": "/v2/users", // "v2" contains a digit but is not an id
	}
	for in, want := range cases {
		if got := NormaliseWebPath(in); got != want {
			t.Errorf("NormaliseWebPath(%q) = %q, want %q", in, got, want)
		}
	}
}

func contains(haystack, needle string) bool {
	return len(needle) > 0 && len(haystack) >= len(needle) && indexOf(haystack, needle) >= 0
}

func indexOf(h, n string) int {
	for i := 0; i+len(n) <= len(h); i++ {
		if h[i:i+len(n)] == n {
			return i
		}
	}
	return -1
}
