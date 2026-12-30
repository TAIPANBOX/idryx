package ingest

import (
	"encoding/json"
	"strings"
	"time"

	"github.com/TAIPANBOX/idryx/internal/model"
)

// awsAuthDetails is the subset of `aws iam get-account-authorization-details`
// that idryx reads. Users and roles become non-human identities; their attached
// and inline policies become permissions.
type awsAuthDetails struct {
	UserDetailList []awsPrincipal `json:"UserDetailList"`
	RoleDetailList []awsPrincipal `json:"RoleDetailList"`
	// Policies is the same call's managed-policy section: every
	// customer-managed policy in the account with its version documents. It
	// is where an attached policy's actual contents live, and reading it is
	// the only way to know what a customer-managed policy grants without
	// asking AWS a second question. Absent from exports produced with
	// --filter User,Role, in which case attached managed policies keep their
	// name and ARN and gain no actions, which is the honest result.
	Policies []awsManagedPolicy `json:"Policies"`
}

type awsManagedPolicy struct {
	PolicyName        string             `json:"PolicyName"`
	Arn               string             `json:"Arn"`
	DefaultVersionID  string             `json:"DefaultVersionId"`
	PolicyVersionList []awsPolicyVersion `json:"PolicyVersionList"`
}

type awsPolicyVersion struct {
	Document         json.RawMessage `json:"Document"`
	VersionID        string          `json:"VersionId"`
	IsDefaultVersion bool            `json:"IsDefaultVersion"`
}

type awsPrincipal struct {
	UserName        string      `json:"UserName"`
	RoleName        string      `json:"RoleName"`
	Arn             string      `json:"Arn"`
	CreateDate      string      `json:"CreateDate"`
	Tags            []awsTag    `json:"Tags"`
	AttachedManaged []awsPolicy `json:"AttachedManagedPolicies"`
	UserPolicyList  []awsInline `json:"UserPolicyList"`
	RolePolicyList  []awsInline `json:"RolePolicyList"`
	RoleLastUsed    awsLastUsed `json:"RoleLastUsed"`
}

type awsTag struct {
	Key   string `json:"Key"`
	Value string `json:"Value"`
}

type awsPolicy struct {
	PolicyName string `json:"PolicyName"`
	PolicyArn  string `json:"PolicyArn"`
}

type awsInline struct {
	PolicyName string `json:"PolicyName"`
	// PolicyDocument is the inline policy itself: URL-encoded JSON in a
	// string from the API, a decoded object from the AWS CLI. Kept raw and
	// decoded by decodePolicyDocument, which accepts both.
	PolicyDocument json.RawMessage `json:"PolicyDocument"`
}

type awsLastUsed struct {
	LastUsedDate string `json:"LastUsedDate"`
}

// AWSIAM parses an IAM account authorization details document into identities.
// These carry no events; the NHI detectors reason over metadata and permissions.
// The Report counts what could not be read: a principal with no ARN, a policy
// whose document does not decode, a date that does not parse. A principal with
// such a policy reads with fewer rights than it has.
func AWSIAM(data []byte) ([]model.Identity, Report, error) {
	var d awsAuthDetails
	if err := json.Unmarshal(data, &d); err != nil {
		return nil, Report{}, err
	}
	var rep Report

	managed := managedPolicyIndex(d.Policies, &rep)

	var out []model.Identity
	add := func(p awsPrincipal, inline []awsInline) {
		rep.Records++
		if p.Arn == "" { // it names nobody, and its rights would be nobody's
			rep.Malformed++
			return
		}
		out = append(out, principalToIdentity(p, inline, managed, &rep))
	}
	for _, p := range d.UserDetailList {
		add(p, p.UserPolicyList)
	}
	for _, p := range d.RoleDetailList {
		add(p, p.RolePolicyList)
	}
	return out, rep, nil
}

// managedPolicyGrant is what one customer-managed policy allows, resolved
// once per document so every principal attached to it gets the same answer.
type managedPolicyGrant struct {
	actions []string
	admin   bool
}

// managedPolicyIndex resolves each managed policy in the export to its
// DEFAULT version's document, keyed by ARN. The default version is the one
// in force; an older version that granted less is not what the principal
// holds today, and reading the wrong one is how a policy that was widened
// last month still reads as narrow. A policy left unresolved is counted in rep.
func managedPolicyIndex(policies []awsManagedPolicy, rep *Report) map[string]managedPolicyGrant {
	out := make(map[string]managedPolicyGrant, len(policies))
	for _, p := range policies {
		if p.Arn == "" {
			rep.Malformed++
			continue
		}
		read := false
		for _, v := range p.PolicyVersionList {
			if !v.IsDefaultVersion && (p.DefaultVersionID == "" || v.VersionID != p.DefaultVersionID) {
				continue
			}
			doc, ok := decodePolicyDocument(v.Document)
			if !ok {
				continue
			}
			actions, admin := policyEffect(doc)
			out[p.Arn] = managedPolicyGrant{actions: actions, admin: admin}
			read = true
			break
		}
		if !read {
			rep.Malformed++
		}
	}
	return out
}

func principalToIdentity(p awsPrincipal, inline []awsInline, managed map[string]managedPolicyGrant, rep *Report) model.Identity {
	id := model.Identity{
		ID:      p.Arn,
		Type:    model.IdentityServiceAccount,
		Source:  "aws_iam",
		Owner:   ownerFromTags(p.Tags),
		Created: parseAWSTime(p.CreateDate, rep),
	}
	if t := parseAWSTime(p.RoleLastUsed.LastUsedDate, rep); !t.IsZero() {
		id.LastUsed = t
	}

	for _, m := range p.AttachedManaged {
		// The name-based check stays: an AWS-managed policy has no document
		// in this export, so AdministratorAccess is still recognized by its
		// ARN. The document, when the export carries one, can only widen the
		// verdict, never narrow it.
		grant := managed[m.PolicyArn]
		id.Permissions = append(id.Permissions, model.Permission{
			Name:    m.PolicyName,
			ARN:     m.PolicyArn, // real ARN, aws- or customer-managed; remediation must use this, not reconstruct it
			Admin:   isAdminPolicy(m.PolicyName, m.PolicyArn) || grant.admin,
			Actions: grant.actions,
		})
	}
	for _, in := range inline {
		var actions []string
		admin := isAdminPolicy(in.PolicyName, "")
		if doc, ok := decodePolicyDocument(in.PolicyDocument); ok {
			var docAdmin bool
			actions, docAdmin = policyEffect(doc)
			admin = admin || docAdmin
		} else {
			rep.Malformed++
		}
		id.Permissions = append(id.Permissions, model.Permission{
			Name: in.PolicyName,
			// Inline policies have no ARN of their own in AWS; ARN stays empty.
			Admin:   admin,
			Actions: actions,
		})
	}
	id.Privileged = id.HasAdmin()
	return id
}

// isAdminPolicy flags AWS-managed AdministratorAccess and obvious admin grants.
func isAdminPolicy(name, arn string) bool {
	if arn == "arn:aws:iam::aws:policy/AdministratorAccess" {
		return true
	}
	n := strings.ToLower(name)
	return strings.Contains(n, "administratoraccess") || n == "admin"
}

func ownerFromTags(tags []awsTag) string {
	for _, t := range tags {
		switch strings.ToLower(t.Key) {
		case "owner", "team", "contact":
			return t.Value
		}
	}
	return ""
}

// AWSSIAMWithUsage parses IAM inventory data and enriches each permission with
// CloudTrail usage records. A permission is marked Used when the principal was
// observed making calls to the AWS service associated with that policy, enabling
// the least-privilege detector to distinguish never-exercised capabilities.
func AWSSIAMWithUsage(iamData, ctData []byte) ([]model.Identity, Report, error) {
	ids, rep, err := AWSIAM(iamData)
	if err != nil {
		return nil, Report{}, err
	}
	usage, err := CloudTrailUsage(ctData)
	if err != nil {
		return nil, Report{}, err
	}
	for i := range ids {
		usedSvcs := usage[ids[i].ID]
		hasAny := len(usedSvcs) > 0
		for j := range ids[i].Permissions {
			p := &ids[i].Permissions[j]
			for _, svc := range servicesFromPolicy(p.Name) {
				if (svc == "*" && hasAny) || usedSvcs[svc] {
					p.Used = true
					break
				}
			}
		}
	}
	return ids, rep, nil
}

// servicesFromPolicy infers the set of AWS service prefixes covered by a policy
// name. Returns ["*"] for administrator-equivalent policies. Returns nil when
// no recognisable service hint is present.
func servicesFromPolicy(name string) []string {
	lower := strings.ToLower(name)
	if strings.Contains(lower, "administrator") || lower == "admin" {
		return []string{"*"}
	}
	keywords := []string{
		"s3", "ec2", "iam", "sts", "lambda", "dynamodb", "rds", "ecs", "eks",
		"sqs", "sns", "kms", "secretsmanager", "cloudwatch", "logs",
		"codebuild", "codedeploy", "codecommit", "cloudformation", "ssm",
		"route53", "elasticloadbalancing", "autoscaling", "glue", "athena",
		"emr", "redshift", "kinesis", "firehose",
	}
	var out []string
	for _, kw := range keywords {
		if strings.Contains(lower, kw) {
			out = append(out, kw)
		}
	}
	return out
}

// parseAWSTime parses an IAM ISO-8601 timestamp; returns zero on
// empty and on invalid, and counts the invalid one in rep.
func parseAWSTime(s string, rep *Report) time.Time {
	if s == "" {
		return time.Time{}
	}
	if t, err := time.Parse(time.RFC3339, s); err == nil {
		return t
	}
	rep.Malformed++
	return time.Time{}
}
