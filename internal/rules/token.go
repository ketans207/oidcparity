package rules

import (
	"net/url"
	"strings"

	"github.com/ketans207/oidcparity/internal/har"
)

var tokenParams = []string{"access_token", "id_token", "refresh_token"}

// leakedTokenParams lists token parameter names present in a URL's query or fragment.
func leakedTokenParams(raw string) []string {
	u, err := url.Parse(raw)
	if err != nil {
		return nil
	}
	sets := []url.Values{u.Query()}
	if u.Fragment != "" {
		if f, err := url.ParseQuery(u.Fragment); err == nil {
			sets = append(sets, f)
		}
	}
	var found []string
	for _, name := range tokenParams {
		for _, s := range sets {
			if s.Get(name) != "" {
				found = append(found, name)
				break
			}
		}
	}
	return found
}

var tokenInURL = Rule{
	ID:    "TOKEN001",
	Title: "Token present in request URL",
	Check: func(e har.Entry) []Finding {
		found := leakedTokenParams(e.URL)
		if len(found) == 0 {
			return nil
		}
		return []Finding{finding("TOKEN001", High, "Token present in request URL",
			"Parameter(s) "+strings.Join(found, ", ")+" appear in the URL. URLs end up in browser history, server logs, and Referer headers.", e)}
	},
}

var tokenInReferer = Rule{
	ID:    "TOKEN002",
	Title: "Token leaked through Referer header",
	Check: func(e har.Entry) []Finding {
		ref := e.ReqHeaders["referer"]
		if ref == "" {
			return nil
		}
		found := leakedTokenParams(ref)
		if len(found) == 0 {
			return nil
		}
		return []Finding{finding("TOKEN002", High, "Token leaked through Referer header",
			"The Referer header carries "+strings.Join(found, ", ")+". Third parties receiving this request can read the token.", e)}
	},
}
