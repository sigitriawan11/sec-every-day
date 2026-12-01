package exec

import (
	"encoding/json"
	"fmt"
	"strconv"
	"strings"

	"github.com/sigitriawan11/sec-every-day/pkg/finding"
)

// SARIF is the OASIS standard that most code scanners can emit. Supporting it
// means a tool that speaks SARIF needs no field mapping at all — only a
// command line.
//
// Only the subset that carries a finding is decoded. SARIF is large, and
// decoding fields nobody reads is a way to acquire parsing bugs for free.
type sarifDoc struct {
	Runs []struct {
		Tool struct {
			Driver struct {
				Name  string `json:"name"`
				Rules []struct {
					ID               string `json:"id"`
					Name             string `json:"name"`
					ShortDescription struct {
						Text string `json:"text"`
					} `json:"shortDescription"`
					Help struct {
						Text string `json:"text"`
					} `json:"help"`
				} `json:"rules"`
			} `json:"driver"`
		} `json:"tool"`
		Results []sarifResult `json:"results"`
	} `json:"runs"`
}

type sarifResult struct {
	RuleID  string `json:"ruleId"`
	Level   string `json:"level"`
	Message struct {
		Text string `json:"text"`
	} `json:"message"`
	Locations []struct {
		PhysicalLocation struct {
			ArtifactLocation struct {
				URI string `json:"uri"`
			} `json:"artifactLocation"`
			Region struct {
				StartLine int `json:"startLine"`
				Snippet   struct {
					Text string `json:"text"`
				} `json:"snippet"`
			} `json:"region"`
		} `json:"physicalLocation"`
		LogicalLocations []struct {
			FullyQualifiedName string `json:"fullyQualifiedName"`
			Name               string `json:"name"`
		} `json:"logicalLocations"`
	} `json:"locations"`
}

// sarifLevels maps the four SARIF levels onto our scale.
//
// SARIF has no "critical": its most severe level is "error". A tool that means
// critical must say so through the config's severity map, so a scanner's
// worst finding is not silently demoted.
var sarifLevels = map[string]finding.Severity{
	"error":   finding.SeverityHigh,
	"warning": finding.SeverityMedium,
	"note":    finding.SeverityLow,
	"none":    finding.SeverityInfo,
}

func parseSARIF(out []byte, cfg Config) ([]result, error) {
	if len(out) == 0 {
		// A tool that found nothing and printed nothing is a successful scan,
		// not a parse failure.
		return nil, nil
	}

	var doc sarifDoc
	if err := json.Unmarshal(out, &doc); err != nil {
		return nil, fmt.Errorf("exec: %s: parsing sarif: %w", cfg.ID, err)
	}

	var results []result
	for _, run := range doc.Runs {
		// Rule metadata carries the human-readable title and remediation,
		// which the result itself usually omits.
		titles := map[string]string{}
		fixes := map[string]string{}
		for _, r := range run.Tool.Driver.Rules {
			t := r.ShortDescription.Text
			if t == "" {
				t = r.Name
			}
			titles[r.ID] = t
			fixes[r.ID] = r.Help.Text
		}

		for _, sr := range run.Results {
			title, extra := sr.Message.Text, ""
			if cfg.TitleFrom == "rule" && titles[sr.RuleID] != "" {
				// The rule names the vulnerability; the message explains the
				// finding. Keep both — the one that is not the title goes
				// into the evidence rather than being discarded.
				title, extra = titles[sr.RuleID], sr.Message.Text
			}

			res := result{
				RuleID:   sr.RuleID,
				Title:    firstNonEmpty(title, titles[sr.RuleID], sr.RuleID),
				Severity: sarifSeverity(sr.Level, cfg),
			}
			if cfg.HelpAs == "fix" {
				res.Fix = fixes[sr.RuleID]
			} else if h := fixes[sr.RuleID]; h != "" {
				// Help text that is a description, not a remediation.
				extra = strings.TrimSpace(extra + " " + h)
			}
			if len(sr.Locations) > 0 {
				loc := sr.Locations[0]
				res.File = loc.PhysicalLocation.ArtifactLocation.URI
				res.URL = loc.PhysicalLocation.ArtifactLocation.URI
				if n := loc.PhysicalLocation.Region.StartLine; n > 0 {
					res.Line = strconv.Itoa(n)
				}
				res.Match = loc.PhysicalLocation.Region.Snippet.Text
				if len(loc.LogicalLocations) > 0 {
					// SARIF's logical location is a resource address for IaC
					// tools and an enclosing symbol for code scanners. Both
					// identity constructors want it, so fill both.
					name := firstNonEmpty(
						loc.LogicalLocations[0].FullyQualifiedName,
						loc.LogicalLocations[0].Name,
					)
					res.Resource = name
					res.Symbol = name
				}
			}
			if extra != "" {
				res.Match = strings.TrimSpace(res.Match + " " + extra)
			}
			results = append(results, res)
		}
	}
	return results, nil
}

// sarifSeverity lets an explicit config mapping win over the SARIF default,
// so a tool whose "error" really means critical can say so.
func sarifSeverity(level string, cfg Config) finding.Severity {
	if len(cfg.Severity) > 0 {
		if s := cfg.severityFor(level); s != cfg.DefaultSeverity || level == "" {
			return s
		}
	}
	if s, ok := sarifLevels[level]; ok {
		return s
	}
	// SARIF treats a missing level as "warning".
	if level == "" {
		return finding.SeverityMedium
	}
	return cfg.DefaultSeverity
}

func firstNonEmpty(vals ...string) string {
	for _, v := range vals {
		if v != "" {
			return v
		}
	}
	return ""
}
