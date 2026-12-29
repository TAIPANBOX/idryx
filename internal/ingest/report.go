package ingest

import (
	"encoding/json"
	"strings"
)

// Report summarizes one connector parse call: how many records were read and
// how many were skipped for being malformed (e.g. a timestamp that does not
// parse as RFC3339). Mirrors tokenfuse.Report and passport.Report's
// shape/intent: a connector reading attacker-influenced input (SECURITY.md
// invariant 3: "every connector input... is attacker-influenced data") must
// never drop a record without a caller-visible count of what it dropped. For
// an identity plane, a silently truncated log is a detection gap nobody can
// see. The zero value is a legitimate "nothing was malformed" report.
type Report struct {
	Records   int
	Malformed int
}

// recordLists names, per source, the top-level keys whose lists hold its
// records. The empty key is a document that is itself the list.
var recordLists = map[string][]string{
	"okta":       {""},
	"entra":      {"", "value"},
	"cloudtrail": {"Records"},
	"egress":     {"flows"},
	"aws_iam":    {"UserDetailList", "RoleDetailList"},
	"gcp_iam":    {"serviceAccounts"},
	"azure":      {"servicePrincipals"},
	"agents":     {"agents"},
	"mcp":        {"servers"},
}

// ListsNoRecords reports whether data is source's own document saying it has no
// records: at least one of the source's lists is there, and each that is there
// is empty. A key is matched whatever its case, as encoding/json matches it for
// the parsers. The parsers answer "no records, no error" for a JSON document of any
// other kind as well, because a key they do not find is a list they read as
// empty. This is how a caller tells the two apart.
func ListsNoRecords(source string, data []byte) bool {
	var doc map[string]json.RawMessage
	_ = json.Unmarshal(data, &doc) // an array is not a map; the "" key covers it
	found := false
	for _, key := range recordLists[source] {
		var lists []json.RawMessage
		if key == "" && doc == nil {
			lists = append(lists, data)
		}
		for name, raw := range doc {
			if key != "" && strings.EqualFold(name, key) {
				lists = append(lists, raw)
			}
		}
		for _, raw := range lists {
			var list []json.RawMessage
			if err := json.Unmarshal(raw, &list); err != nil || list == nil || len(list) > 0 {
				return false
			}
			found = true
		}
	}
	return found
}
