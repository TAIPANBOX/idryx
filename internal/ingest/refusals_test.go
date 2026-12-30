package ingest

import (
	"testing"

	"github.com/TAIPANBOX/idryx/internal/model"
)

// Every inventory loader counts what it could not read. A policy that does not
// decode leaves its principal with fewer rights than it has, and a record with no
// id describes nobody.
func TestInventoriesCountWhatTheyCouldNotRead(t *testing.T) {
	const doc = `{"Statement":[{"Effect":"Allow","Action":"s3:GetObject","Resource":"*"}]}`
	aws := func(d []byte) ([]model.Identity, Report, error) { return AWSIAM(d) }
	for name, c := range map[string]struct {
		load             func([]byte) ([]model.Identity, Report, error)
		data             string
		ids, read, short int
	}{
		"aws, all read": {aws, `{"UserDetailList":[{"UserName":"u","Arn":"arn:u","CreateDate":"2026-01-01T00:00:00Z","UserPolicyList":[{"PolicyName":"in","PolicyDocument":` + doc + `}],"AttachedManagedPolicies":[{"PolicyName":"m","PolicyArn":"arn:m"}]}],
			"Policies":[{"PolicyName":"m","Arn":"arn:m","DefaultVersionId":"v2","PolicyVersionList":[{"VersionId":"v1","Document":"%zz{"},{"VersionId":"v2","IsDefaultVersion":true,"Document":` + doc + `}]}]}`, 1, 1, 0},
		"aws, a managed policy that does not decode":   {aws, `{"RoleDetailList":[{"RoleName":"r","Arn":"arn:r"}],"Policies":[{"PolicyName":"m","Arn":"arn:m","PolicyVersionList":[{"VersionId":"v1","IsDefaultVersion":true,"Document":"{broken"}]}]}`, 1, 1, 1},
		"aws, a managed policy with no default":        {aws, `{"RoleDetailList":[{"RoleName":"r","Arn":"arn:r"}],"Policies":[{"PolicyName":"m","Arn":"arn:m","PolicyVersionList":[{"VersionId":"v1","Document":` + doc + `}]}]}`, 1, 1, 1},
		"aws, a managed policy with no arn":            {aws, `{"RoleDetailList":[{"RoleName":"r","Arn":"arn:r"}],"Policies":[{"PolicyName":"m","PolicyVersionList":[{"VersionId":"v1","IsDefaultVersion":true,"Document":` + doc + `}]}]}`, 1, 1, 1},
		"aws, an inline policy that does not decode":   {aws, `{"RoleDetailList":[{"RoleName":"r","Arn":"arn:r","RolePolicyList":[{"PolicyName":"in","PolicyDocument":"{broken"},{"PolicyName":"none"}]}]}`, 1, 1, 2},
		"aws, dates that do not parse":                 {aws, `{"RoleDetailList":[{"RoleName":"r","Arn":"arn:r","CreateDate":"yesterday","RoleLastUsed":{"LastUsedDate":"soon"}}]}`, 1, 1, 2},
		"aws, a principal with no arn":                 {aws, `{"UserDetailList":[{"UserName":"u"}],"RoleDetailList":[{"RoleName":"r","Arn":"arn:r"}]}`, 1, 2, 1},
		"aws with cloudtrail, a principal with no arn": {func(d []byte) ([]model.Identity, Report, error) { return AWSSIAMWithUsage(d, []byte(`{"Records":[]}`)) }, `{"UserDetailList":[{"UserName":"u"}]}`, 0, 1, 1},
		"gcp, all read": {GCPIAM, `{"serviceAccounts":[{"email":"a@p"}],"policy":{"bindings":[{"role":"roles/viewer","members":["serviceAccount:a@p","user:x@y"]}]}}`, 1, 1, 0},
		"gcp, an account with no email and a binding with no role": {GCPIAM, `{"serviceAccounts":[{"displayName":"x"},{"email":"a@p"}],"policy":{"bindings":[{"members":["serviceAccount:a@p"]}]}}`, 1, 2, 2},
		"gcp with audit, an account with no email":                 {func(d []byte) ([]model.Identity, Report, error) { return GCPIAMWithUsage(d, []byte(`[]`)) }, `{"serviceAccounts":[{"displayName":"x"}]}`, 0, 1, 1},
		"azure, all read": {Azure, `{"servicePrincipals":[{"id":"1","passwordCredentialEndDates":["2026-01-01T00:00:00Z"]}],"roleAssignments":[{"principalId":"1","roleDefinitionName":"Reader"}]}`, 1, 1, 0},
		"azure, no id, two assignments short and a date that does not parse": {Azure, `{"servicePrincipals":[{"displayName":"x"},{"id":"1","passwordCredentialEndDates":["soon"]}],"roleAssignments":[{"roleDefinitionName":"Owner"},{"principalId":"1"}]}`, 1, 2, 4},
		"mcp, all read":               {MCP, `{"servers":[{"name":"f","url":"u"},{"url":"v"}]}`, 2, 2, 0},
		"mcp, a server with no name":  {MCP, `{"servers":[{"tools":["exec"]},{"name":"f"}]}`, 1, 2, 1},
		"agents, a record with no id": {Agents, `{"agents":[{"owner":"x"},{"id":"  ","owner":"x"},{"id":"agent:a"}]}`, 1, 3, 2},
	} {
		ids, rep, err := c.load([]byte(c.data))
		if err != nil {
			t.Errorf("%s: %v", name, err)
			continue
		}
		if len(ids) != c.ids || rep.Records != c.read || rep.Malformed != c.short {
			t.Errorf("%s: %d identities, %d read, %d malformed; want %d, %d, %d", name, len(ids), rep.Records, rep.Malformed, c.ids, c.read, c.short)
		}
	}
}
