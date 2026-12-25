package input

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func writeFile(t *testing.T, dir, name, content string) string {
	t.Helper()
	p := filepath.Join(dir, name)
	if err := os.WriteFile(p, []byte(content), 0o644); err != nil {
		t.Fatalf("writing %s: %v", p, err)
	}
	return p
}

func TestScan_RawJSONPolicy(t *testing.T) {
	dir := t.TempDir()
	writeFile(t, dir, "policy.json", `{
		"Version": "2012-10-17",
		"Statement": [
			{"Sid": "AllowGet", "Effect": "Allow", "Action": "s3:GetObject", "Resource": "arn:aws:s3:::bucket/*"}
		]
	}`)

	objs, skipped, err := Scan(dir)
	if err != nil {
		t.Fatalf("Scan: %v", err)
	}
	if len(skipped) != 0 {
		t.Fatalf("expected no skipped files, got %v", skipped)
	}
	if len(objs) != 1 {
		t.Fatalf("expected 1 object, got %d", len(objs))
	}
	obj := objs[0]
	if obj.Kind != KindRawPolicy {
		t.Errorf("Kind = %v, want %v", obj.Kind, KindRawPolicy)
	}
	if obj.Document == nil || len(obj.Document.Statement) != 1 {
		t.Fatalf("Document not parsed correctly: %+v", obj.Document)
	}
	stmt := obj.Document.Statement[0]
	if len(stmt.Action) != 1 || stmt.Action[0] != "s3:GetObject" {
		t.Errorf("Action = %v, want [s3:GetObject] (single string should normalize to a slice)", stmt.Action)
	}
}

func TestScan_AckRole(t *testing.T) {
	dir := t.TempDir()
	writeFile(t, dir, "role.yaml", `
apiVersion: iam.services.k8s.aws/v1alpha1
kind: Role
metadata:
  name: svc-example-prod
  annotations:
    iamsentry.io/suppress: "example.tags.owner_required, some.other.rule"
spec:
  name: svc-example-prod
  assumeRolePolicyDocument: |
    {"Version":"2012-10-17","Statement":[{"Effect":"Allow","Principal":{"Service":"pods.eks.amazonaws.com"},"Action":["sts:AssumeRole","sts:TagSession"]}]}
  inlinePolicies:
    service-permissions: |
      {"Version":"2012-10-17","Statement":[{"Effect":"Allow","Action":["s3:GetObject"],"Resource":["arn:aws:s3:::bucket/*"]}]}
  policies:
    - arn:aws:iam::aws:policy/ReadOnlyAccess
  tags:
    - key: owner
      value: platform
`)

	objs, skipped, err := Scan(dir)
	if err != nil {
		t.Fatalf("Scan: %v", err)
	}
	if len(skipped) != 0 {
		t.Fatalf("expected no skipped files, got %v", skipped)
	}
	if len(objs) != 1 {
		t.Fatalf("expected 1 object, got %d", len(objs))
	}
	obj := objs[0]
	if obj.Kind != KindRole {
		t.Fatalf("Kind = %v, want %v", obj.Kind, KindRole)
	}
	if obj.Name != "svc-example-prod" {
		t.Errorf("Name = %q", obj.Name)
	}
	if obj.AssumeRolePolicy == nil || len(obj.AssumeRolePolicy.Statement) != 1 {
		t.Fatalf("AssumeRolePolicy not parsed: %+v", obj.AssumeRolePolicy)
	}
	if len(obj.InlinePolicies) != 1 || len(obj.InlinePolicies["service-permissions"].Statement) != 1 {
		t.Fatalf("InlinePolicies not parsed: %+v", obj.InlinePolicies)
	}
	if len(obj.AttachedPolicyARNs) != 1 || obj.AttachedPolicyARNs[0] != "arn:aws:iam::aws:policy/ReadOnlyAccess" {
		t.Errorf("AttachedPolicyARNs = %v", obj.AttachedPolicyARNs)
	}
	if obj.Tags["owner"] != "platform" {
		t.Errorf("Tags[owner] = %q, want platform", obj.Tags["owner"])
	}
	if obj.Annotations["iamsentry.io/suppress"] != "example.tags.owner_required, some.other.rule" {
		t.Errorf("Annotations[iamsentry.io/suppress] = %q", obj.Annotations["iamsentry.io/suppress"])
	}
}

func TestScan_AckPolicy(t *testing.T) {
	dir := t.TempDir()
	writeFile(t, dir, "policy.yaml", `
apiVersion: iam.services.k8s.aws/v1alpha1
kind: Policy
spec:
  name: MyBoundary
  policyDocument: |
    {"Version":"2012-10-17","Statement":[{"Effect":"Deny","Action":"iam:*","Resource":"*"}]}
`)

	objs, _, err := Scan(dir)
	if err != nil {
		t.Fatalf("Scan: %v", err)
	}
	if len(objs) != 1 || objs[0].Kind != KindPolicy || objs[0].Name != "MyBoundary" {
		t.Fatalf("unexpected result: %+v", objs)
	}
}

func TestScan_UnsupportedKindIsSkippedNotFatal(t *testing.T) {
	dir := t.TempDir()
	writeFile(t, dir, "user.yaml", `
apiVersion: iam.services.k8s.aws/v1alpha1
kind: User
spec:
  name: someone
`)

	objs, skipped, err := Scan(dir)
	if err != nil {
		t.Fatalf("Scan: %v", err)
	}
	if len(objs) != 0 {
		t.Fatalf("expected no objects, got %v", objs)
	}
	if len(skipped) != 1 {
		t.Fatalf("expected 1 skipped entry, got %v", skipped)
	}
}

func TestScan_MultiDocumentYAML(t *testing.T) {
	dir := t.TempDir()
	writeFile(t, dir, "multi.yaml", `
apiVersion: iam.services.k8s.aws/v1alpha1
kind: Policy
spec:
  name: PolicyA
  policyDocument: '{"Version":"2012-10-17","Statement":[]}'
---
apiVersion: iam.services.k8s.aws/v1alpha1
kind: Policy
spec:
  name: PolicyB
  policyDocument: '{"Version":"2012-10-17","Statement":[]}'
`)

	objs, _, err := Scan(dir)
	if err != nil {
		t.Fatalf("Scan: %v", err)
	}
	if len(objs) != 2 {
		t.Fatalf("expected 2 objects from multi-doc YAML, got %d", len(objs))
	}
}

func TestScan_IgnoresUnrelatedManifests(t *testing.T) {
	dir := t.TempDir()
	writeFile(t, dir, "deployment.yaml", `
apiVersion: apps/v1
kind: Deployment
metadata:
  name: web
`)

	objs, skipped, err := Scan(dir)
	if err != nil {
		t.Fatalf("Scan: %v", err)
	}
	if len(objs) != 0 {
		t.Fatalf("expected no objects, got %v", objs)
	}
	if len(skipped) != 1 {
		t.Fatalf("expected 1 skipped entry, got %v", skipped)
	}
}

// TestScan_MalformedJSONIsHardError is the evidence behind the README's "A
// gap Helm/kubectl/ArgoCD structurally can't see" claim: the ACK CRD schema
// only declares inlinePolicies as a string field, so schema validation
// (Helm, kubectl, ArgoCD) never looks inside it. A malformed JSON blob is
// schema-valid and would sail straight through all three. Scan must reject
// it as a hard error, not a soft finding, with no AWS dependency.
func TestScan_MalformedJSONIsHardError(t *testing.T) {
	_, _, err := Scan("../../testdata/malformed/broken-inline-policy.yaml")
	if err == nil {
		t.Fatal("expected an error for malformed JSON in inlinePolicies, got nil")
	}
	if !strings.Contains(err.Error(), "parsing IAM policy document") {
		t.Errorf("error = %q, want it to name the failing field/parse step", err.Error())
	}
}

func TestScan_RawPolicyStatementLines(t *testing.T) {
	dir := t.TempDir()
	writeFile(t, dir, "policy.json", `{
  "Version": "2012-10-17",
  "Statement": [
    {"Effect": "Allow", "Action": "s3:GetObject", "Resource": "*"},
    {
      "Effect": "Allow",
      "Action": "s3:PutObject",
      "Resource": "*"
    }
  ]
}`)

	objs, _, err := Scan(dir)
	if err != nil {
		t.Fatalf("Scan: %v", err)
	}
	loc := objs[0].DocumentLocation
	if loc.Line != 1 {
		t.Errorf("DocumentLocation.Line = %d, want 1", loc.Line)
	}
	if want := []int{4, 5}; !equalInts(loc.StatementLines, want) {
		t.Errorf("StatementLines = %v, want %v", loc.StatementLines, want)
	}
}

func TestScan_AckRoleEmbeddedPolicyLines(t *testing.T) {
	dir := t.TempDir()
	writeFile(t, dir, "roles.yaml", `apiVersion: iam.services.k8s.aws/v1alpha1
kind: Policy
spec:
  name: first
  policyDocument: '{"Version":"2012-10-17","Statement":[]}'
---
apiVersion: iam.services.k8s.aws/v1alpha1
kind: Role
spec:
  name: second
  assumeRolePolicyDocument: '{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Action":"sts:AssumeRole"}]}'
  inlinePolicies:
    perms: |
      {
        "Version": "2012-10-17",
        "Statement": [
          {"Effect": "Allow", "Action": "s3:GetObject", "Resource": "*"},
          {"Effect": "Allow", "Action": "s3:PutObject", "Resource": "*"}
        ]
      }
`)

	objs, _, err := Scan(dir)
	if err != nil {
		t.Fatalf("Scan: %v", err)
	}
	if len(objs) != 2 {
		t.Fatalf("expected 2 objects, got %d", len(objs))
	}

	role := objs[1]
	if role.Line != 7 {
		t.Errorf("Role Line = %d, want 7 (lines must count across the --- separator)", role.Line)
	}

	// A quoted scalar collapses the JSON onto the key's line, so only the
	// field line is known.
	trust := role.AssumeRolePolicyLocation
	if trust.Line != 11 || trust.StatementLines != nil {
		t.Errorf("AssumeRolePolicyLocation = %+v, want Line 11 and no StatementLines", trust)
	}

	perms := role.InlinePolicyLocations["perms"]
	if perms.Line != 13 {
		t.Errorf("perms Line = %d, want 13", perms.Line)
	}
	if want := []int{17, 18}; !equalInts(perms.StatementLines, want) {
		t.Errorf("perms StatementLines = %v, want %v", perms.StatementLines, want)
	}

	one, outOfRange := 1, 5
	if got := perms.LineFor(&one); got != 18 {
		t.Errorf("LineFor(1) = %d, want 18", got)
	}
	if got := perms.LineFor(&outOfRange); got != 13 {
		t.Errorf("LineFor(out of range) = %d, want fallback 13", got)
	}
	if got := perms.LineFor(nil); got != 13 {
		t.Errorf("LineFor(nil) = %d, want fallback 13", got)
	}
}

func equalInts(a, b []int) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}

// A well-formed YAML/JSON file whose top level isn't a mapping can't be an
// IAM document; it must be skipped, not abort the scan of its neighbors.
func TestScan_SkipsNonMappingFile(t *testing.T) {
	dir := t.TempDir()
	writeFile(t, dir, "list.yaml", "- a\n- b\n")
	writeFile(t, dir, "array.json", `[1, 2]`)
	writeFile(t, dir, "policy.json", `{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Action":"s3:GetObject","Resource":"*"}]}`)

	objs, skipped, err := Scan(dir)
	if err != nil {
		t.Fatalf("Scan: %v", err)
	}
	if len(objs) != 1 {
		t.Errorf("got %d objects, want 1 (the policy)", len(objs))
	}
	if len(skipped) != 2 {
		t.Errorf("got %d skipped, want 2: %v", len(skipped), skipped)
	}
}

func TestScan_UpboundRole(t *testing.T) {
	dir := t.TempDir()
	writeFile(t, dir, "role.yaml", `apiVersion: iam.aws.upbound.io/v1beta1
kind: Role
metadata:
  name: svc-example
  annotations:
    iamsentry.io/suppress: some.rule
spec:
  forProvider:
    assumeRolePolicy: |
      {"Version":"2012-10-17","Statement":[{"Effect":"Allow","Principal":{"Service":"pods.eks.amazonaws.com"},"Action":"sts:AssumeRole"}]}
    inlinePolicy:
      - name: s3-read
        policy: |
          {"Version":"2012-10-17","Statement":[
            {"Effect":"Allow","Action":"s3:GetObject","Resource":"arn:aws:s3:::bucket/*"}
          ]}
      - name: removed
    managedPolicyArns:
      - arn:aws:iam::aws:policy/ReadOnlyAccess
    tags:
      owner: platform
`)

	objs, skipped, err := Scan(dir)
	if err != nil {
		t.Fatalf("Scan: %v", err)
	}
	if len(skipped) != 0 || len(objs) != 1 {
		t.Fatalf("objs=%+v skipped=%v", objs, skipped)
	}
	obj := objs[0]
	if obj.Kind != KindRole || obj.Name != "svc-example" {
		t.Fatalf("Kind=%v Name=%q", obj.Kind, obj.Name)
	}
	if obj.AssumeRolePolicy == nil || len(obj.AssumeRolePolicy.Statement) != 1 {
		t.Fatalf("AssumeRolePolicy not parsed: %+v", obj.AssumeRolePolicy)
	}
	if obj.AssumeRolePolicyLocation.Line != 9 {
		t.Errorf("AssumeRolePolicyLocation.Line = %d, want 9", obj.AssumeRolePolicyLocation.Line)
	}
	// An entry with no policy is how Upbound removes inline policies; nothing to check.
	if len(obj.InlinePolicies) != 1 || len(obj.InlinePolicies["s3-read"].Statement) != 1 {
		t.Fatalf("InlinePolicies = %+v", obj.InlinePolicies)
	}
	if got := obj.InlinePolicyLocations["s3-read"].LineFor(new(int)); got != 15 {
		t.Errorf("inline statement 0 line = %d, want 15", got)
	}
	if len(obj.AttachedPolicyARNs) != 1 {
		t.Errorf("AttachedPolicyARNs = %v", obj.AttachedPolicyARNs)
	}
	if obj.Tags["owner"] != "platform" {
		t.Errorf("Tags = %v", obj.Tags)
	}
	if obj.Annotations["iamsentry.io/suppress"] != "some.rule" {
		t.Errorf("Annotations = %v", obj.Annotations)
	}
}

func TestScan_CrossplanePolicyKinds(t *testing.T) {
	doc := `{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Action":"s3:*","Resource":"*"}]}`
	cases := []struct{ apiVersion, kind, field string }{
		{"iam.aws.upbound.io/v1beta1", "Policy", "policy"},
		{"iam.aws.upbound.io/v1beta1", "RolePolicy", "policy"},
		{"iam.aws.m.upbound.io/v1beta1", "Policy", "policy"},
		{"iam.aws.crossplane.io/v1beta1", "Policy", "document"},
	}
	for _, c := range cases {
		t.Run(c.apiVersion+"/"+c.kind, func(t *testing.T) {
			dir := t.TempDir()
			writeFile(t, dir, "p.yaml", "apiVersion: "+c.apiVersion+"\nkind: "+c.kind+
				"\nmetadata:\n  name: p1\nspec:\n  forProvider:\n    "+c.field+": '"+doc+"'\n")
			objs, skipped, err := Scan(dir)
			if err != nil {
				t.Fatalf("Scan: %v", err)
			}
			if len(skipped) != 0 || len(objs) != 1 {
				t.Fatalf("objs=%+v skipped=%v", objs, skipped)
			}
			o := objs[0]
			if o.Kind != KindPolicy || o.Name != "p1" || o.Document == nil || o.DocumentLocation.Line != 7 {
				t.Fatalf("unexpected object: %+v", o)
			}
		})
	}
}

func TestScan_ClassicCrossplaneRole(t *testing.T) {
	dir := t.TempDir()
	writeFile(t, dir, "role.yaml", `apiVersion: iam.aws.crossplane.io/v1beta1
kind: Role
metadata:
  name: classic
spec:
  forProvider:
    assumeRolePolicyDocument: '{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Principal":{"Service":"ec2.amazonaws.com"},"Action":"sts:AssumeRole"}]}'
    tags:
      - key: owner
        value: web
`)
	objs, _, err := Scan(dir)
	if err != nil {
		t.Fatalf("Scan: %v", err)
	}
	if len(objs) != 1 || objs[0].Kind != KindRole || objs[0].AssumeRolePolicy == nil || objs[0].Tags["owner"] != "web" {
		t.Fatalf("unexpected result: %+v", objs)
	}
}

// crossplane render emits the XR followed by every composed resource; only
// the IAM ones are scannable, and a policy left for runtime patching is
// skipped rather than aborting the scan.
func TestScan_CrossplaneRenderOutput(t *testing.T) {
	dir := t.TempDir()
	writeFile(t, dir, "rendered.yaml", `apiVersion: platform.example.org/v1alpha1
kind: XApp
metadata:
  name: app
---
apiVersion: iam.aws.upbound.io/v1beta1
kind: Policy
metadata:
  name: app-policy
spec:
  forProvider:
    policy: '{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Action":"s3:GetObject","Resource":"*"}]}'
---
apiVersion: iam.aws.upbound.io/v1beta1
kind: Policy
metadata:
  name: app-patched-later
spec:
  forProvider: {}
---
apiVersion: iam.aws.upbound.io/v1beta1
kind: RolePolicyAttachment
metadata:
  name: app-attach
spec:
  forProvider:
    role: app
`)
	objs, skipped, err := Scan(dir)
	if err != nil {
		t.Fatalf("Scan: %v", err)
	}
	if len(objs) != 1 || objs[0].Name != "app-policy" {
		t.Fatalf("objs = %+v", objs)
	}
	if len(skipped) != 3 {
		t.Fatalf("skipped = %v, want XR, unpatched policy, attachment", skipped)
	}
}

// Fixtures are real `crossplane render` output of Upbound's platform-ref-aws
// dependencies; testdata/crossplane/e2e.sh regenerates them.
func TestScan_PlatformRefAWSRenders(t *testing.T) {
	objs, _, err := Scan("../../testdata/crossplane")
	if err != nil {
		t.Fatalf("Scan: %v", err)
	}
	roles := map[string]Object{}
	for _, o := range objs {
		if o.Kind != KindRole {
			t.Fatalf("unexpected kind %v in %s", o.Kind, o.SourceFile)
		}
		roles[o.Name] = o
	}
	if len(roles) != 4 {
		t.Fatalf("got %d roles, want 3 EKS + 1 LB controller pod identity", len(roles))
	}
	for name, r := range roles {
		if r.AssumeRolePolicy == nil || len(r.AssumeRolePolicy.Statement) == 0 {
			t.Errorf("%s: trust policy not parsed", name)
		}
		if r.Tags["upbound.io/ctp-id"] == "" && len(r.InlinePolicies) == 0 {
			t.Errorf("%s: neither tags nor inline policy parsed", name)
		}
	}
	lb, ok := roles["configuration-aws-lb-controller-1098bd2086f0"]
	if !ok {
		t.Fatalf("LB controller role missing; got %v", objs)
	}
	if n := len(lb.InlinePolicies["aws-lb-controller-policy"].Statement); n != 16 {
		t.Errorf("LB controller inline policy has %d statements, want 16", n)
	}
}

// Suppression globs match SourceFile, so a file named directly must get the
// same cleaned path a directory walk produces ("./a/p.json" -> "a/p.json").
func TestScan_SingleFilePathIsCleaned(t *testing.T) {
	dir := t.TempDir()
	writeFile(t, dir, "p.json", `{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Action":"s3:GetObject","Resource":"*"}]}`)

	objs, _, err := Scan(dir + "/./p.json")
	if err != nil {
		t.Fatalf("Scan: %v", err)
	}
	if want := filepath.Join(dir, "p.json"); len(objs) != 1 || objs[0].SourceFile != want {
		t.Fatalf("SourceFile = %q, want %q", objs[0].SourceFile, want)
	}
}
