// Package eval scores OIDCParity against a labeled corpus of captures.
//
// A corpus directory holds *.har files and a labels.json that maps each file
// to the number of findings of each rule it should produce. Matching is by
// count per rule per capture: if a capture should yield two PKCE001 findings
// and yields three, that is two true positives and one false positive.
package eval

import (
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"

	"github.com/ketans207/oidcparity/internal/har"
	"github.com/ketans207/oidcparity/internal/rules"
)

// Score holds confusion counts for one rule (or the overall total).
type Score struct {
	RuleID string
	TP     int
	FP     int
	FN     int
}

// Support is the number of findings the labels expect.
func (s Score) Support() int { return s.TP + s.FN }

// Precision returns TP/(TP+FP). ok is false when there is nothing to divide.
func (s Score) Precision() (v float64, ok bool) {
	if s.TP+s.FP == 0 {
		return 0, false
	}
	return float64(s.TP) / float64(s.TP+s.FP), true
}

// Recall returns TP/(TP+FN). ok is false when no findings were expected.
func (s Score) Recall() (v float64, ok bool) {
	if s.TP+s.FN == 0 {
		return 0, false
	}
	return float64(s.TP) / float64(s.TP+s.FN), true
}

// F1 returns the harmonic mean of precision and recall.
func (s Score) F1() (v float64, ok bool) {
	if s.TP+s.FP+s.FN == 0 {
		return 0, false
	}
	return 2 * float64(s.TP) / float64(2*s.TP+s.FP+s.FN), true
}

// Mismatch records one capture where findings differed from the labels.
type Mismatch struct {
	File     string
	RuleID   string
	Expected int
	Got      int
}

// Result is the outcome of scoring a whole corpus.
type Result struct {
	Captures   int
	PerRule    []Score
	Micro      Score
	Mismatches []Mismatch
}

// Run scores every capture listed in labels.json. It returns an error if a
// .har file in the directory has no label entry, so unlabeled data cannot slip in.
func Run(dir string, baseline *rules.Baseline) (Result, error) {
	raw, err := os.ReadFile(filepath.Join(dir, "labels.json"))
	if err != nil {
		return Result{}, err
	}
	var labels map[string]map[string]int
	if err := json.Unmarshal(raw, &labels); err != nil {
		return Result{}, fmt.Errorf("decode labels.json: %w", err)
	}
	onDisk, err := filepath.Glob(filepath.Join(dir, "*.har"))
	if err != nil {
		return Result{}, err
	}
	for _, p := range onDisk {
		if _, ok := labels[filepath.Base(p)]; !ok {
			return Result{}, fmt.Errorf("%s has no entry in labels.json", filepath.Base(p))
		}
	}

	files := make([]string, 0, len(labels))
	for f := range labels {
		files = append(files, f)
	}
	sort.Strings(files)

	scores := map[string]*Score{}
	for _, info := range rules.Catalog() {
		scores[info.ID] = &Score{RuleID: info.ID}
	}
	var res Result
	for _, f := range files {
		entries, err := har.Load(filepath.Join(dir, f))
		if err != nil {
			return Result{}, fmt.Errorf("%s: %w", f, err)
		}
		got := map[string]int{}
		for _, fd := range rules.Analyze(entries, rules.Config{Baseline: baseline}) {
			got[fd.RuleID]++
		}
		seen := map[string]bool{}
		for id := range labels[f] {
			seen[id] = true
		}
		for id := range got {
			seen[id] = true
		}
		for id := range seen {
			s, ok := scores[id]
			if !ok {
				return Result{}, fmt.Errorf("%s: label or finding for unknown rule %q", f, id)
			}
			want, have := labels[f][id], got[id]
			tp := min(want, have)
			s.TP += tp
			s.FP += have - tp
			s.FN += want - tp
			if want != have {
				res.Mismatches = append(res.Mismatches, Mismatch{File: f, RuleID: id, Expected: want, Got: have})
			}
		}
		res.Captures++
	}

	res.Micro.RuleID = "ALL"
	for _, info := range rules.Catalog() {
		s := *scores[info.ID]
		res.PerRule = append(res.PerRule, s)
		res.Micro.TP += s.TP
		res.Micro.FP += s.FP
		res.Micro.FN += s.FN
	}
	sort.Slice(res.Mismatches, func(i, j int) bool {
		if res.Mismatches[i].File != res.Mismatches[j].File {
			return res.Mismatches[i].File < res.Mismatches[j].File
		}
		return res.Mismatches[i].RuleID < res.Mismatches[j].RuleID
	})
	return res, nil
}

// Below returns every rule (and the overall total) whose F1 is under min.
// A rule with no expected or produced findings is not counted as failing.
// Gating on each rule matters: one broken rule can hide in the overall average.
func (r Result) Below(min float64) []Score {
	var out []Score
	for _, s := range append(append([]Score(nil), r.PerRule...), r.Micro) {
		if f, ok := s.F1(); ok && f < min {
			out = append(out, s)
		}
	}
	return out
}

func frac(v float64, ok bool) string {
	if !ok {
		return "n/a"
	}
	return fmt.Sprintf("%.3f", v)
}

// Markdown writes a results table suitable for pasting into a paper or README.
func Markdown(w io.Writer, r Result) {
	fmt.Fprintf(w, "Captures: %d\n\n", r.Captures)
	fmt.Fprintln(w, "| Rule | Support | TP | FP | FN | Precision | Recall | F1 |")
	fmt.Fprintln(w, "|------|--------:|---:|---:|---:|----------:|-------:|---:|")
	row := func(s Score) {
		p, pok := s.Precision()
		rc, rok := s.Recall()
		f, fok := s.F1()
		fmt.Fprintf(w, "| %s | %d | %d | %d | %d | %s | %s | %s |\n",
			s.RuleID, s.Support(), s.TP, s.FP, s.FN, frac(p, pok), frac(rc, rok), frac(f, fok))
	}
	for _, s := range r.PerRule {
		row(s)
	}
	row(r.Micro)
	if len(r.Mismatches) > 0 {
		fmt.Fprintf(w, "\nMismatches (%d):\n", len(r.Mismatches))
		for i, m := range r.Mismatches {
			if i == 20 {
				fmt.Fprintf(w, "  ... and %d more\n", len(r.Mismatches)-20)
				break
			}
			fmt.Fprintf(w, "  %s %s expected %d, got %d\n", m.File, m.RuleID, m.Expected, m.Got)
		}
	}
}
