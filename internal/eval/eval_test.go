package eval

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/ketans207/oidcparity/internal/har"
	"github.com/ketans207/oidcparity/internal/report"
	"github.com/ketans207/oidcparity/internal/rules"
)

const corpus = "../../testdata/corpus"

func loadBaseline(t *testing.T) *rules.Baseline {
	t.Helper()
	b, err := rules.LoadBaseline(filepath.Join(corpus, "baseline.json"))
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func TestCorpusScores(t *testing.T) {
	res, err := Run(corpus, loadBaseline(t))
	if err != nil {
		t.Fatal(err)
	}
	if res.Captures < 100 {
		t.Errorf("corpus is too small to mean anything: %d captures", res.Captures)
	}
	for _, s := range res.PerRule {
		if s.Support() == 0 {
			t.Errorf("rule %s has no labeled examples in the corpus", s.RuleID)
		}
	}
	if bad := res.Below(0.95); len(bad) > 0 {
		var buf bytes.Buffer
		Markdown(&buf, res)
		t.Errorf("%d rule(s) have F1 below 0.95\n%s", len(bad), buf.String())
	}
}

func TestScoreMath(t *testing.T) {
	s := Score{TP: 8, FP: 2, FN: 2}
	if p, _ := s.Precision(); p != 0.8 {
		t.Errorf("precision %v", p)
	}
	if r, _ := s.Recall(); r != 0.8 {
		t.Errorf("recall %v", r)
	}
	if f, _ := s.F1(); f < 0.799 || f > 0.801 {
		t.Errorf("f1 %v", f)
	}
	if _, ok := (Score{}).Precision(); ok {
		t.Error("an empty score should report precision as undefined")
	}
}

func TestUnlabeledCaptureIsRejected(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "labels.json"), []byte(`{}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "x.har"), []byte(`{"log":{"entries":[]}}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := Run(dir, nil); err == nil {
		t.Error("a .har file with no label entry must be an error")
	}
}

// Every report format, run over the whole corpus, must keep fake secrets out.
func TestNoSecretsInAnyReport(t *testing.T) {
	files, _ := filepath.Glob(filepath.Join(corpus, "*.har"))
	if len(files) == 0 {
		t.Fatal("no corpus files")
	}
	cfg := rules.Config{Baseline: loadBaseline(t)}
	var buf bytes.Buffer
	for _, f := range files {
		entries, err := har.Load(f)
		if err != nil {
			t.Fatal(err)
		}
		fs := rules.Analyze(entries, cfg)
		buf.Reset()
		if err := report.Text(&buf, fs); err != nil {
			t.Fatal(err)
		}
		if err := report.JSON(&buf, fs); err != nil {
			t.Fatal(err)
		}
		if err := report.SARIF(&buf, fs, "test"); err != nil {
			t.Fatal(err)
		}
		if strings.Contains(buf.String(), "SYNTHETIC-") {
			t.Fatalf("%s: a report leaked a token or state value", f)
		}
	}
}
