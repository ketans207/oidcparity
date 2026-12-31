// Package report renders findings as text, JSON, or SARIF 2.1.0.
package report

import (
	"encoding/json"
	"fmt"
	"io"
	"sort"

	"github.com/ketans207/oidcparity/internal/rules"
)

const toolName = "OIDCParity"

// Text writes a human-readable report, highest severity first.
func Text(w io.Writer, fs []rules.Finding) error {
	sorted := append([]rules.Finding(nil), fs...)
	sort.SliceStable(sorted, func(i, j int) bool {
		return rules.Rank(sorted[i].Severity) > rules.Rank(sorted[j].Severity)
	})
	if len(sorted) == 0 {
		_, err := fmt.Fprintln(w, "No findings.")
		return err
	}
	for _, f := range sorted {
		if _, err := fmt.Fprintf(w, "[%s] %s %s\n    %s\n    %s\n", f.Severity, f.RuleID, f.Title, f.URL, f.Message); err != nil {
			return err
		}
	}
	_, err := fmt.Fprintf(w, "\n%d finding(s).\n", len(sorted))
	return err
}

// JSON writes findings as an indented JSON array.
func JSON(w io.Writer, fs []rules.Finding) error {
	if fs == nil {
		fs = []rules.Finding{}
	}
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	return enc.Encode(fs)
}

func sarifLevel(sev string) string {
	switch sev {
	case rules.Critical, rules.High:
		return "error"
	case rules.Medium:
		return "warning"
	default:
		return "note"
	}
}

// SARIF writes a SARIF 2.1.0 log suitable for CI code-scanning uploads.
func SARIF(w io.Writer, fs []rules.Finding, version string) error {
	type obj = map[string]any
	var ruleDefs []obj
	for _, r := range rules.Catalog() {
		ruleDefs = append(ruleDefs, obj{"id": r.ID, "name": r.ID, "shortDescription": obj{"text": r.Title}})
	}
	results := []obj{}
	for _, f := range fs {
		results = append(results, obj{
			"ruleId":  f.RuleID,
			"level":   sarifLevel(f.Severity),
			"message": obj{"text": f.Title + ": " + f.Message},
			"locations": []obj{{
				"physicalLocation": obj{"artifactLocation": obj{"uri": f.URL}},
			}},
		})
	}
	log := obj{
		"$schema": "https://json.schemastore.org/sarif-2.1.0.json",
		"version": "2.1.0",
		"runs": []obj{{
			"tool":    obj{"driver": obj{"name": toolName, "version": version, "rules": ruleDefs}},
			"results": results,
		}},
	}
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	return enc.Encode(log)
}
