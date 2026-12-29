package ingest

import "testing"

// TestAnEmptyDocumentIsToldFromADocumentOfAnotherKind: every parser here answers
// "no records" for both.
func TestAnEmptyDocumentIsToldFromADocumentOfAnotherKind(t *testing.T) {
	empty := map[string]string{
		"okta": `[]`, "entra": `{"value":[]}`, "cloudtrail": `{"Records":[]}`, "egress": `{"flows":[]}`,
		"aws_iam": `{"UserDetailList":[],"RoleDetailList":[]}`, "gcp_iam": `{"serviceAccounts":[],"policy":{}}`,
		"azure": `{"servicePrincipals":[]}`, "agents": `{"agents":[]}`, "mcp": `{"registry":["a"],"servers":[]}`,
	}
	for source := range recordLists {
		if !ListsNoRecords(source, []byte(empty[source])) {
			t.Errorf("%s: its own empty document %s is not taken as one", source, empty[source])
		}
		for other, doc := range empty {
			if other != source && !(source == "entra" && other == "okta") && ListsNoRecords(source, []byte(doc)) {
				t.Errorf("%s: %s's document %s is taken as an empty %s one", source, other, doc, source)
			}
		}
		for _, doc := range []string{``, `null`, `{}`, `"x"`, `{"` + recordLists[source][len(recordLists[source])-1] + `":null}`} {
			if ListsNoRecords(source, []byte(doc)) {
				t.Errorf("%s: %q is taken as an empty document", source, doc)
			}
		}
	}
	if ListsNoRecords("aws_iam", []byte(`{"UserDetailList":[],"RoleDetailList":[{}]}`)) {
		t.Error("aws_iam: a document with one role in it is taken as empty")
	}
	// encoding/json, and so every parser here, matches a key whatever its case.
	for doc, want := range map[string]bool{
		`{"Flows":[]}`: true, `{"FLOWS":[],"flows":[]}`: true, `{"FLOWS":[{}],"flows":[]}`: false, `{"Flow":[]}`: false,
	} {
		if got := ListsNoRecords("egress", []byte(doc)); got != want {
			t.Errorf("egress: %s taken as empty = %v, want %v", doc, got, want)
		}
	}
	if ListsNoRecords("nobody", []byte(`[]`)) {
		t.Error("a source with no known document is taken as read")
	}
}
