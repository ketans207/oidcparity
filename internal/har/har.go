// Package har loads HTTP Archive (HAR) captures into a small, rule-friendly form.
package har

import (
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/url"
	"os"
	"strings"
	"time"
)

// Entry is one captured request/response pair.
type Entry struct {
	Started     time.Time
	Method      string
	URL         string
	Status      int
	ReqHeaders  map[string]string // header names are lowercased
	RespHeaders map[string]string // header names are lowercased
	ReqBody     string            // request body (form or JSON text), if recorded
	RespBody    string            // response body text, decoded from base64 when needed
}

type nameValue struct {
	Name  string `json:"name"`
	Value string `json:"value"`
}

type rawFile struct {
	Log struct {
		Entries []struct {
			Started string `json:"startedDateTime"`
			Request struct {
				Method   string      `json:"method"`
				URL      string      `json:"url"`
				Headers  []nameValue `json:"headers"`
				PostData struct {
					Text   string      `json:"text"`
					Params []nameValue `json:"params"`
				} `json:"postData"`
			} `json:"request"`
			Response struct {
				Status  int         `json:"status"`
				Headers []nameValue `json:"headers"`
				Content struct {
					Text     string `json:"text"`
					Encoding string `json:"encoding"`
				} `json:"content"`
			} `json:"response"`
		} `json:"entries"`
	} `json:"log"`
}

func headerMap(in []nameValue) map[string]string {
	out := make(map[string]string, len(in))
	for _, h := range in {
		out[strings.ToLower(h.Name)] = h.Value
	}
	return out
}

func requestBody(text string, params []nameValue) string {
	if text != "" {
		return text
	}
	if len(params) == 0 {
		return ""
	}
	v := url.Values{}
	for _, p := range params {
		v.Add(p.Name, p.Value)
	}
	return v.Encode()
}

func responseBody(text, encoding string) string {
	if strings.EqualFold(encoding, "base64") {
		b, err := base64.StdEncoding.DecodeString(text)
		if err != nil {
			return ""
		}
		return string(b)
	}
	return text
}

// Parse decodes HAR JSON bytes.
func Parse(data []byte) ([]Entry, error) {
	var raw rawFile
	if err := json.Unmarshal(data, &raw); err != nil {
		return nil, fmt.Errorf("decode HAR: %w", err)
	}
	entries := make([]Entry, 0, len(raw.Log.Entries))
	for _, e := range raw.Log.Entries {
		started, _ := time.Parse(time.RFC3339Nano, e.Started)
		entries = append(entries, Entry{
			Started:     started,
			Method:      e.Request.Method,
			URL:         e.Request.URL,
			Status:      e.Response.Status,
			ReqHeaders:  headerMap(e.Request.Headers),
			RespHeaders: headerMap(e.Response.Headers),
			ReqBody:     requestBody(e.Request.PostData.Text, e.Request.PostData.Params),
			RespBody:    responseBody(e.Response.Content.Text, e.Response.Content.Encoding),
		})
	}
	return entries, nil
}

// Load reads and parses a HAR file from disk.
func Load(path string) ([]Entry, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	return Parse(data)
}
