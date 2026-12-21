package policy

import (
	"encoding/json"
	"testing"
)

// TestStringOrSlice_MarshalAlwaysArray guards a real bug: an earlier version
// of MarshalJSON collapsed a single-element StringOrSlice back to a bare
// JSON string, which silently broke `stmt.Action[_]` iteration in every
// Rego rule whenever a statement had exactly one action — the rules simply
// never fired, with no error anywhere in the pipeline.
func TestStringOrSlice_MarshalAlwaysArray(t *testing.T) {
	stmt := Statement{Effect: "Allow", Action: StringOrSlice{"iam:PutRolePolicy"}}
	b, err := json.Marshal(stmt)
	if err != nil {
		t.Fatalf("Marshal: %v", err)
	}
	var m map[string]any
	if err := json.Unmarshal(b, &m); err != nil {
		t.Fatalf("Unmarshal: %v", err)
	}
	if _, ok := m["Action"].([]any); !ok {
		t.Errorf("Action marshaled as %T (%v), want a JSON array even for one element", m["Action"], m["Action"])
	}
}

func TestStringOrSlice_UnmarshalsBothShapes(t *testing.T) {
	var single Statement
	if err := json.Unmarshal([]byte(`{"Effect":"Allow","Action":"s3:GetObject"}`), &single); err != nil {
		t.Fatalf("Unmarshal single: %v", err)
	}
	if len(single.Action) != 1 || single.Action[0] != "s3:GetObject" {
		t.Errorf("single string form: Action = %v", single.Action)
	}

	var multi Statement
	if err := json.Unmarshal([]byte(`{"Effect":"Allow","Action":["s3:GetObject","s3:PutObject"]}`), &multi); err != nil {
		t.Fatalf("Unmarshal multi: %v", err)
	}
	if len(multi.Action) != 2 {
		t.Errorf("array form: Action = %v", multi.Action)
	}
}

// IAM allows "Statement" to be a single object instead of an array; a
// scan used to abort on it.
func TestDocument_UnmarshalsSingleStatementObject(t *testing.T) {
	var d Document
	if err := json.Unmarshal([]byte(`{"Version":"2012-10-17","Statement":{"Effect":"Allow","Action":"s3:GetObject","Resource":"*"}}`), &d); err != nil {
		t.Fatalf("Unmarshal single-object Statement: %v", err)
	}
	if d.Version != "2012-10-17" || len(d.Statement) != 1 || d.Statement[0].Effect != "Allow" {
		t.Errorf("Document = %+v, want Version kept and one Allow statement", d)
	}

	b, err := json.Marshal(d)
	if err != nil {
		t.Fatalf("Marshal: %v", err)
	}
	var m map[string]any
	if err := json.Unmarshal(b, &m); err != nil {
		t.Fatalf("Unmarshal marshaled output: %v", err)
	}
	if _, ok := m["Statement"].([]any); !ok {
		t.Errorf("Statement marshaled as %T, want an array (what Rego and Access Analyzer expect)", m["Statement"])
	}
}
