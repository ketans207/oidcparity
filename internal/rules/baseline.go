package rules

import (
	"bytes"
	"encoding/json"
	"fmt"
	"os"
)

// ClientPolicy declares the most a client is allowed to ask for.
type ClientPolicy struct {
	MaxScopes []string `json:"maxScopes"`
}

// Baseline is a team's scope policy, keyed by client_id. The key "*" is the
// default for clients that are not listed.
type Baseline struct {
	Clients map[string]ClientPolicy `json:"clients"`
}

// ParseBaseline decodes and validates a baseline document. Unknown fields are
// rejected so that a typo such as "maxScope" cannot silently disable a policy.
func ParseBaseline(data []byte) (*Baseline, error) {
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	var b Baseline
	if err := dec.Decode(&b); err != nil {
		return nil, fmt.Errorf("decode baseline: %w", err)
	}
	if len(b.Clients) == 0 {
		return nil, fmt.Errorf("baseline has no clients")
	}
	for id, p := range b.Clients {
		if p.MaxScopes == nil {
			return nil, fmt.Errorf("baseline client %q is missing maxScopes (use [] to allow none)", id)
		}
	}
	return &b, nil
}

// LoadBaseline reads a baseline file from disk.
func LoadBaseline(path string) (*Baseline, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	return ParseBaseline(data)
}

// allowed returns the scope set for a client, falling back to "*".
// ok is false when neither the client nor "*" is listed.
func (b *Baseline) allowed(clientID string) (set map[string]bool, ok bool) {
	p, found := b.Clients[clientID]
	if !found {
		p, found = b.Clients["*"]
	}
	if !found {
		return nil, false
	}
	set = make(map[string]bool, len(p.MaxScopes))
	for _, s := range p.MaxScopes {
		set[s] = true
	}
	return set, true
}
