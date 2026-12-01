package exec

import (
	"encoding/json"
	"fmt"
	"strconv"
	"strings"
)

// Arbitrary JSON is supported because not every useful tool speaks SARIF, and
// telling people "rewrite your scanner's output first" is how a plugin system
// goes unused. Fields are located by dotted path against each result object.

func parseJSON(out []byte, cfg Config) ([]result, error) {
	if len(out) == 0 {
		return nil, nil
	}

	var doc any
	if err := json.Unmarshal(out, &doc); err != nil {
		return nil, fmt.Errorf("exec: %s: parsing json: %w", cfg.ID, err)
	}

	node := doc
	if p := cfg.Mapping.Results; p != "" {
		node = getPath(doc, p)
		if node == nil {
			// A tool that found nothing may omit the array entirely.
			return nil, nil
		}
	}

	items, ok := node.([]any)
	if !ok {
		where := cfg.Mapping.Results
		if where == "" {
			where = "the document root"
		}
		return nil, fmt.Errorf("exec: %s: expected an array at %s, got %T", cfg.ID, where, node)
	}

	m := cfg.Mapping
	results := make([]result, 0, len(items))
	for i, item := range items {
		obj, ok := item.(map[string]any)
		if !ok {
			return nil, fmt.Errorf("exec: %s: result %d is %T, not an object", cfg.ID, i, item)
		}
		results = append(results, result{
			RuleID:    str(obj, m.RuleID),
			Title:     str(obj, m.Title),
			Severity:  cfg.severityFor(str(obj, m.Severity)),
			Fix:       str(obj, m.Fix),
			File:      str(obj, m.File),
			Line:      str(obj, m.Line),
			Match:     str(obj, m.Match),
			Secret:    str(obj, m.Secret),
			Ecosystem: str(obj, m.Ecosystem),
			Package:   str(obj, m.Package),
			Resource:  str(obj, m.Resource),
			Symbol:    str(obj, m.Symbol),
			URL:       str(obj, m.URL),
			Param:     str(obj, m.Param),
		})
	}
	return results, nil
}

// str resolves a dotted path and renders it as a string. An unset mapping or a
// missing field yields "", which the caller handles — a tool omitting an
// optional field is not an error.
func str(obj map[string]any, path string) string {
	if path == "" {
		return ""
	}
	return asString(getPath(obj, path))
}

// getPath walks a dotted path such as "location.file.path".
func getPath(v any, path string) any {
	cur := v
	for _, key := range strings.Split(path, ".") {
		m, ok := cur.(map[string]any)
		if !ok {
			return nil
		}
		cur, ok = m[key]
		if !ok {
			return nil
		}
	}
	return cur
}

// asString renders a JSON scalar. Numbers are formatted without a trailing
// ".0", because a line number rendered as "42.0" reads as a bug to anybody
// looking at the output.
func asString(v any) string {
	switch t := v.(type) {
	case nil:
		return ""
	case string:
		return t
	case bool:
		return strconv.FormatBool(t)
	case float64:
		if t == float64(int64(t)) {
			return strconv.FormatInt(int64(t), 10)
		}
		return strconv.FormatFloat(t, 'f', -1, 64)
	case json.Number:
		return t.String()
	default:
		return fmt.Sprint(t)
	}
}
