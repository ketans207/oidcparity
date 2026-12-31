package main

import (
	"bytes"
	"encoding/json"
	"strings"
	"testing"
)

const sample = "../../testdata/sample.har"

func TestExitCodesAndFormats(t *testing.T) {
	var out, errb bytes.Buffer
	if code := run([]string{"-har", sample}, &out, &errb); code != 1 {
		t.Fatalf("default fail-on high should exit 1, got %d (%s)", code, errb.String())
	}
	if !strings.Contains(out.String(), "JWT001") {
		t.Errorf("text report missing JWT001:\n%s", out.String())
	}

	out.Reset()
	if code := run([]string{"-har", sample, "-fail-on", "none"}, &out, &errb); code != 0 {
		t.Fatalf("fail-on none should exit 0, got %d", code)
	}

	out.Reset()
	run([]string{"-har", sample, "-format", "json", "-fail-on", "none"}, &out, &errb)
	var fs []map[string]any
	if err := json.Unmarshal(out.Bytes(), &fs); err != nil || len(fs) == 0 {
		t.Fatalf("json output invalid: %v\n%s", err, out.String())
	}

	out.Reset()
	run([]string{"-har", sample, "-format", "sarif", "-fail-on", "none"}, &out, &errb)
	var sarif map[string]any
	if err := json.Unmarshal(out.Bytes(), &sarif); err != nil || sarif["version"] != "2.1.0" {
		t.Fatalf("sarif output invalid: %v", err)
	}
}

func TestReportsNeverContainSecrets(t *testing.T) {
	var out, errb bytes.Buffer
	run([]string{"-har", sample, "-format", "json", "-fail-on", "none"}, &out, &errb)
	if strings.Contains(out.String(), "SYNTHETIC-SECRET") {
		t.Errorf("report leaked a token value:\n%s", out.String())
	}
}

func TestUsageErrors(t *testing.T) {
	var out, errb bytes.Buffer
	if code := run(nil, &out, &errb); code != 2 {
		t.Errorf("missing -har should exit 2, got %d", code)
	}
	if code := run([]string{"-har", sample, "-format", "xml"}, &out, &errb); code != 2 {
		t.Errorf("bad format should exit 2, got %d", code)
	}
	if code := run([]string{"-har", "does-not-exist.har"}, &out, &errb); code != 2 {
		t.Errorf("missing file should exit 2, got %d", code)
	}
}

func TestBaselineFlag(t *testing.T) {
	var out, errb bytes.Buffer
	run([]string{"-har", sample, "-fail-on", "none"}, &out, &errb)
	if strings.Contains(out.String(), "SCOPE00") {
		t.Errorf("scope rules must stay off without a baseline:\n%s", out.String())
	}

	out.Reset()
	code := run([]string{"-har", sample, "-baseline", "../../examples/baseline.json", "-fail-on", "none"}, &out, &errb)
	if code != 0 {
		t.Fatalf("exit %d: %s", code, errb.String())
	}
	for _, id := range []string{"SCOPE001", "SCOPE002", "XORIG001"} {
		if !strings.Contains(out.String(), id) {
			t.Errorf("expected %s in report:\n%s", id, out.String())
		}
	}
}

func TestBadBaselineIsAUsageError(t *testing.T) {
	var out, errb bytes.Buffer
	if code := run([]string{"-har", sample, "-baseline", "does-not-exist.json"}, &out, &errb); code != 2 {
		t.Errorf("missing baseline should exit 2, got %d", code)
	}
}

func TestListRules(t *testing.T) {
	var out, errb bytes.Buffer
	if code := run([]string{"-list-rules"}, &out, &errb); code != 0 {
		t.Fatalf("exit %d", code)
	}
	for _, id := range []string{"PKCE001", "STATE001", "AUD001", "XORIG001", "SCOPE002"} {
		if !strings.Contains(out.String(), id) {
			t.Errorf("rule list is missing %s", id)
		}
	}
}
