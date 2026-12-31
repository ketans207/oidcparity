// Command oidcparity-eval scores OIDCParity against a labeled corpus and prints
// per-rule precision, recall, and F1 as a Markdown table.
package main

import (
	"flag"
	"fmt"
	"os"

	"github.com/ketans207/oidcparity/internal/eval"
	"github.com/ketans207/oidcparity/internal/rules"
)

func main() {
	corpus := flag.String("corpus", "testdata/corpus", "directory with *.har files and labels.json")
	baselinePath := flag.String("baseline", "", "scope baseline JSON used for SCOPE rules (default: <corpus>/baseline.json if present)")
	minF1 := flag.Float64("min-f1", 0, "exit 1 if any rule, or the overall total, has F1 below this value (0 disables the check)")
	flag.Parse()

	path := *baselinePath
	if path == "" {
		candidate := *corpus + "/baseline.json"
		if _, err := os.Stat(candidate); err == nil {
			path = candidate
		}
	}
	var baseline *rules.Baseline
	if path != "" {
		b, err := rules.LoadBaseline(path)
		if err != nil {
			fmt.Fprintln(os.Stderr, "error:", err)
			os.Exit(2)
		}
		baseline = b
	}

	res, err := eval.Run(*corpus, baseline)
	if err != nil {
		fmt.Fprintln(os.Stderr, "error:", err)
		os.Exit(2)
	}
	eval.Markdown(os.Stdout, res)

	if *minF1 > 0 {
		if bad := res.Below(*minF1); len(bad) > 0 {
			for _, s := range bad {
				f, _ := s.F1()
				fmt.Fprintf(os.Stderr, "\n%s has F1 %.3f, below the required %.3f", s.RuleID, f, *minF1)
			}
			fmt.Fprintln(os.Stderr)
			os.Exit(1)
		}
	}
}
