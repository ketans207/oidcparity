// Command oidcparity analyzes captured HTTP traffic (HAR) for common
// OAuth 2.0 / OIDC misconfigurations. It is passive: it never sends requests.
package main

import (
	"flag"
	"fmt"
	"io"
	"os"

	"github.com/ketans207/oidcparity/internal/har"
	"github.com/ketans207/oidcparity/internal/report"
	"github.com/ketans207/oidcparity/internal/rules"
)

const version = "1.0.0"

func main() {
	os.Exit(run(os.Args[1:], os.Stdout, os.Stderr))
}

func run(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("oidcparity", flag.ContinueOnError)
	fs.SetOutput(stderr)
	harPath := fs.String("har", "", "path to a HAR capture to analyze (required)")
	format := fs.String("format", "text", "output format: text, json, or sarif")
	failOn := fs.String("fail-on", "high", "exit 1 if any finding is at or above this severity (info, low, medium, high, critical, or none)")
	baselinePath := fs.String("baseline", "", "path to a scope baseline JSON file (enables SCOPE001 and SCOPE002)")
	listRules := fs.Bool("list-rules", false, "list every rule and exit")
	showVersion := fs.Bool("version", false, "print version and exit")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if *showVersion {
		fmt.Fprintln(stdout, "oidcparity", version)
		return 0
	}
	if *listRules {
		for _, r := range rules.Catalog() {
			fmt.Fprintf(stdout, "%-9s %s\n", r.ID, r.Title)
		}
		return 0
	}
	if *harPath == "" {
		fmt.Fprintln(stderr, "error: -har is required")
		fs.Usage()
		return 2
	}
	threshold := -1
	if *failOn != "none" {
		threshold = rules.Rank(*failOn)
		if threshold < 0 {
			fmt.Fprintf(stderr, "error: unknown -fail-on value %q\n", *failOn)
			return 2
		}
	}

	var cfg rules.Config
	if *baselinePath != "" {
		b, err := rules.LoadBaseline(*baselinePath)
		if err != nil {
			fmt.Fprintln(stderr, "error:", err)
			return 2
		}
		cfg.Baseline = b
	}

	entries, err := har.Load(*harPath)
	if err != nil {
		fmt.Fprintln(stderr, "error:", err)
		return 2
	}
	findings := rules.Analyze(entries, cfg)

	switch *format {
	case "text":
		err = report.Text(stdout, findings)
	case "json":
		err = report.JSON(stdout, findings)
	case "sarif":
		err = report.SARIF(stdout, findings, version)
	default:
		fmt.Fprintf(stderr, "error: unknown -format value %q\n", *format)
		return 2
	}
	if err != nil {
		fmt.Fprintln(stderr, "error:", err)
		return 2
	}

	if threshold >= 0 {
		for _, f := range findings {
			if rules.Rank(f.Severity) >= threshold {
				return 1
			}
		}
	}
	return 0
}
