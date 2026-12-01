package finding

import (
	"crypto/sha256"
	"encoding/hex"
	"path"
	"regexp"
	"strings"
)

// FingerprintVersion prefixes every fingerprint. A change to the hashing
// scheme invalidates every stored baseline, so the version travels with the
// value and old and new can coexist during a migration.
const FingerprintVersion = "1"

// sep cannot occur in any normalised component, so concatenation is
// unambiguous and "ab"+"c" cannot collide with "a"+"bc".
const sep = "\x00"

// Fingerprint is the stable identity of an issue in a place. It deliberately
// excludes everything that moves without the issue changing — line numbers,
// commits, package versions, image tags. The exclusions are enforced by the
// constructors below rather than by convention.
func (i Identity) Fingerprint() string {
	h := sha256.New()
	for _, part := range []string{
		FingerprintVersion,
		string(i.Class),
		i.RuleID,
		i.TargetID,
		i.Locator,
		i.Qualifier,
	} {
		h.Write([]byte(part))
		h.Write([]byte(sep))
	}
	return FingerprintVersion + ":" + hex.EncodeToString(h.Sum(nil))[:32]
}

// HashSecret returns the sha256 of a secret value. The value itself is never
// stored anywhere: this database is a map of its users' weaknesses and must
// not also be a credential store.
func HashSecret(value string) string {
	sum := sha256.Sum256([]byte(value))
	return hex.EncodeToString(sum[:])
}

// RedactSecret renders a secret as something a human can recognise without
// exposing it: the first four characters and a hash prefix.
func RedactSecret(value string) string {
	prefix := value
	if len(prefix) > 4 {
		prefix = prefix[:4]
	}
	return prefix + "…(sha256:" + HashSecret(value)[:12] + ")"
}

// NewEvidence builds evidence with its hash filled in. The hash keys
// false-positive suppression, so a materially changed finding resurfaces
// rather than staying silently dismissed.
func NewEvidence(kind, content string) Evidence {
	sum := sha256.Sum256([]byte(content))
	return Evidence{Kind: kind, Content: content, Hash: hex.EncodeToString(sum[:])}
}

// --- per-class identity constructors -------------------------------------
//
// Each one encodes the exclusions from ADR-0001. Adapters use these rather
// than building an Identity by hand, which is what stops the rules being
// forgotten one adapter at a time.

// SecretIdentity identifies a leaked credential by its hash and the file it
// sits in. The line number and the commit are excluded: reformatting a file
// must not look like a new leak. The secret value is hashed immediately and
// never retained.
func SecretIdentity(targetID, filePath, secretValue string) Identity {
	return Identity{
		Class:    ClassSecret,
		RuleID:   "secret",
		TargetID: targetID,
		Locator:  HashSecret(secretValue) + sep + normalisePath(filePath),
	}
}

// DependencyIdentity identifies a vulnerable package. The *version is
// excluded*: a bump from 4.17.20 to 4.17.21 that does not fix the advisory is
// the same unresolved issue. If the bump does fix it, the finding simply stops
// appearing and is marked fixed by the ordinary path.
func DependencyIdentity(targetID, vulnID, ecosystem, pkg string) Identity {
	return Identity{
		Class:    ClassDependency,
		RuleID:   strings.TrimSpace(vulnID),
		TargetID: targetID,
		Locator:  lower(ecosystem) + sep + lower(pkg),
	}
}

// ContainerIdentity identifies a vulnerable package inside an image. The tag
// and digest are excluded, so rebuilding the same image does not manufacture a
// new finding.
func ContainerIdentity(imageRepo, vulnID, pkg string) Identity {
	return Identity{
		Class:    ClassContainer,
		RuleID:   strings.TrimSpace(vulnID),
		TargetID: stripImageTag(imageRepo),
		Locator:  lower(pkg),
	}
}

// HostIdentity identifies a configuration check on a host. The observed value
// and the timestamp are excluded: the check either passes or it does not.
func HostIdentity(hostID, checkID string) Identity {
	return Identity{
		Class:    ClassHost,
		RuleID:   strings.TrimSpace(checkID),
		TargetID: hostID,
		Locator:  hostID,
	}
}

// WebIdentity identifies a finding on an HTTP endpoint. The path is normalised
// so that /user/1 and /user/2 are one finding: without this, scanning a site
// with ten thousand user pages yields ten thousand findings.
func WebIdentity(targetID, ruleID, rawPath, param string) Identity {
	return Identity{
		Class:     ClassWeb,
		RuleID:    strings.TrimSpace(ruleID),
		TargetID:  targetID,
		Locator:   NormaliseWebPath(rawPath),
		Qualifier: param,
	}
}

// CodeIdentity identifies a static-analysis finding in application source.
//
// The symbol — a function or class name, where the tool reports one — is part
// of the identity, and the line number is not. Line numbers move on every edit
// above them; a symbol survives until the code is genuinely restructured.
//
// The consequence, stated plainly: two occurrences of the same rule inside the
// same function collapse into one finding. That is the intended trade. One bad
// pattern in one function is one thing for a person to go and fix, and the
// alternative — including the line, or hashing the snippet — makes every
// reformat look like a fresh problem, which is exactly how a gate earns its
// first continue-on-error.
//
// Tools that report no symbol fall back to rule plus file, which merges more
// aggressively. Prefer a tool that emits logical locations.
func CodeIdentity(targetID, ruleID, filePath, symbol string) Identity {
	return Identity{
		Class:     ClassCode,
		RuleID:    strings.TrimSpace(ruleID),
		TargetID:  targetID,
		Locator:   normalisePath(filePath),
		Qualifier: strings.TrimSpace(symbol),
	}
}

// IaCIdentity identifies a misconfiguration in a declarative manifest. The
// resource address is stable under reordering; the line number is not, so it
// is excluded.
func IaCIdentity(targetID, ruleID, filePath, resourceAddr string) Identity {
	return Identity{
		Class:    ClassIaC,
		RuleID:   strings.TrimSpace(ruleID),
		TargetID: targetID,
		Locator:  normalisePath(filePath) + sep + strings.TrimSpace(resourceAddr),
	}
}

// --- normalisation --------------------------------------------------------

var (
	numericSeg = regexp.MustCompile(`^[0-9]+$`)
	uuidSeg    = regexp.MustCompile(`^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$`)
	hexSeg     = regexp.MustCompile(`^[0-9a-fA-F]{24,}$`)
)

// NormaliseWebPath collapses identifier-shaped path segments to placeholders.
//
// Over-collapsing hides real findings by merging distinct endpoints, so the
// patterns are deliberately narrow: only wholly numeric segments, UUIDs, and
// long hex strings. A segment that merely contains a digit is left alone.
func NormaliseWebPath(raw string) string {
	if i := strings.IndexAny(raw, "?#"); i >= 0 {
		raw = raw[:i]
	}
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return "/"
	}
	if !strings.HasPrefix(raw, "/") {
		raw = "/" + raw
	}
	segs := strings.Split(path.Clean(raw), "/")
	for i, s := range segs {
		switch {
		case s == "":
		case numericSeg.MatchString(s):
			segs[i] = "{id}"
		case uuidSeg.MatchString(s):
			segs[i] = "{uuid}"
		case hexSeg.MatchString(s):
			segs[i] = "{hash}"
		}
	}
	out := strings.Join(segs, "/")
	if out == "" {
		return "/"
	}
	return out
}

func normalisePath(p string) string {
	p = strings.ReplaceAll(strings.TrimSpace(p), "\\", "/")
	p = strings.TrimPrefix(p, "./")
	if p == "" {
		return ""
	}
	return path.Clean(p)
}

func lower(s string) string { return strings.ToLower(strings.TrimSpace(s)) }

// stripImageTag reduces ghcr.io/org/api:v3 and ghcr.io/org/api@sha256:… to
// ghcr.io/org/api. A registry port (host:5000/img) is preserved because the
// colon it contains is not a tag separator.
func stripImageTag(ref string) string {
	ref = lower(ref)
	if i := strings.Index(ref, "@"); i >= 0 {
		ref = ref[:i]
	}
	if i := strings.LastIndex(ref, ":"); i >= 0 {
		if !strings.Contains(ref[i+1:], "/") {
			ref = ref[:i]
		}
	}
	return ref
}
