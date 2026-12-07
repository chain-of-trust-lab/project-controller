package main

import (
	"encoding/json"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

// the end-to-end example of the contexts repository: 7 role credentials and one run of 9 provenance credentials
const organization = "did:sov:SeQNS5zqxdhL6hHDCeA3ge"

func load(t *testing.T, pattern string) []*credential {
	t.Helper()
	files, _ := filepath.Glob(pattern)
	slices.Sort(files)
	var credentials []*credential
	for _, file := range files {
		data, err := os.ReadFile(file)
		if err != nil {
			t.Fatal(err)
		}
		vc, err := parseCredential(data)
		if err != nil {
			t.Fatalf("%s: %v", file, err)
		}
		credentials = append(credentials, vc)
	}
	if len(credentials) == 0 {
		t.Fatalf("no files for %s", pattern)
	}
	return credentials
}

func exampleRoles(t *testing.T) []role {
	var roles []role
	for _, vc := range load(t, "testdata/role/*.json") {
		roles = append(roles, role{holder: vc.Subject.ID, role: vc.Subject.Role, scope: vc.Subject.Scope, credential: vc})
	}
	return roles
}

func testController(t *testing.T) *controller {
	data, err := os.ReadFile("testdata/provenance-v1.schema.json")
	if err != nil {
		t.Fatal(err)
	}
	schema, err := compileSchema(defaultSchemaURL, data)
	if err != nil {
		t.Fatal(err)
	}
	return &controller{schema: schema, organization: organization, log: slog.New(slog.NewTextHandler(io.Discard, nil))}
}

// offer is a signed example turned back into the credential an issuer would offer: without its proof, then changed
func offer(t *testing.T, vc *credential, change func(document map[string]any)) *credential {
	t.Helper()
	var document map[string]any
	if err := json.Unmarshal(vc.raw, &document); err != nil {
		t.Fatal(err)
	}
	delete(document, "proof")
	if change != nil {
		change(document)
	}
	raw, _ := json.Marshal(document)
	offered, err := parseCredential(raw)
	if err != nil {
		t.Fatal(err)
	}
	return offered
}

func subject(document map[string]any) map[string]any {
	return document["credentialSubject"].(map[string]any)
}

func TestCredentialDigestsLinkTheExampleChain(t *testing.T) {
	chain := load(t, "testdata/provenance/*.json")
	for i := 1; i < len(chain); i++ {
		digest, err := credentialDigest(chain[i-1].raw)
		if err != nil {
			t.Fatal(err)
		}
		if got := chain[i].Subject.PreviousCredential.CredentialDigest; got != digest {
			t.Errorf("%s: previousCredential %s, computed %s", chain[i].stepType(), got, digest)
		}
	}
}

func TestCanonicalJSON(t *testing.T) {
	cases := map[string]string{
		`{"b": 1, "a": [true, null, "x"]}`:  `{"a":[true,null,"x"],"b":1}`,
		`{"€": 1, "é": 2, "z": 3}`:          `{"z":3,"é":2,"€":1}`,
		`"<tab>\t</tab> \u001f \"q\" \\ /"`: `"<tab>\t</tab> \u001f \"q\" \\ /"`,
	}
	for in, want := range cases {
		got, err := canonicalJSON([]byte(in))
		if err != nil || string(got) != want {
			t.Errorf("%s: got %s (%v), want %s", in, got, err, want)
		}
	}
	if _, err := canonicalJSON([]byte(`{"a": 1.5}`)); err == nil {
		t.Error("a fractional number must be refused")
	}
}

// every example credential, offered in order, passes every check against the chain before it
func TestTheExampleRunIsAccepted(t *testing.T) {
	c := testController(t)
	chain := load(t, "testdata/provenance/*.json")
	w := &wallet{roles: exampleRoles(t)}
	for _, vc := range chain {
		if err := c.checkOffer(w, offer(t, vc, nil), vc.Issuer); err != nil {
			t.Fatalf("%s rejected: %v", vc.stepType(), err)
		}
		w.provenance = append(w.provenance, vc)
	}
}

func TestOffersThatAreRejected(t *testing.T) {
	c := testController(t)
	chain := load(t, "testdata/provenance/*.json")
	roles := exampleRoles(t)
	build, tester := chain[1].Issuer, chain[2].Issuer
	cases := []struct {
		name    string
		stored  int // how many credentials of the run the project holds
		offered int // index of the offered example
		sender  string
		change  func(map[string]any)
		reason  string
	}{
		{"sent by another agent", 1, 1, tester, nil, "not the agent that sent it"},
		{"issuer without the role", 1, 1, tester, func(d map[string]any) { d["issuer"] = tester }, "no registered Builder role"},
		{"skips a step", 1, 2, tester, nil, "must follow a PackageBuiltCredential"},
		{"second first credential", 1, 0, chain[0].Issuer, nil, "already has credentials"},
		{"fork after a stored next", 2, 1, build, nil, "must follow a SourceCommittedCredential"},
		{"wrong digest", 1, 1, build, func(d map[string]any) {
			subject(d)["previousCredential"].(map[string]any)["credentialDigest"] = "sha256:" + strings.Repeat("0", 64)
		}, "credentialDigest does not match"},
		{"other package tested", 2, 2, tester, func(d map[string]any) {
			subject(d)["digest"] = "sha256:" + strings.Repeat("a", 64)
			subject(d)["id"] = "urn:sha256:" + strings.Repeat("a", 64)
		}, "same Package"},
		{"built from another commit", 1, 1, build, func(d map[string]any) {
			subject(d)["inputs"].([]any)[0].(map[string]any)["id"] = "urn:git:sha1:" + strings.Repeat("b", 40)
		}, "inputs must be exactly"},
		{"other run", 1, 1, build, func(d map[string]any) {
			subject(d)["pipelineRun"].(map[string]any)["runAttempt"] = "2"
		}, "pipelineRun differs"},
		{"no unit-test report", 1, 1, build, func(d map[string]any) { delete(subject(d), "reportDigest") }, "JSON Schema"},
		{"undefined field", 1, 1, build, func(d map[string]any) { subject(d)["buildHost"] = "x" }, "JSON Schema"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			w := &wallet{roles: roles, provenance: chain[:tc.stored]}
			err := c.checkOffer(w, offer(t, chain[tc.offered], tc.change), tc.sender)
			if err == nil || !strings.Contains(err.Error(), tc.reason) {
				t.Fatalf("got %v, want an error with %q", err, tc.reason)
			}
		})
	}
}

func TestOrderChainRefusesAFork(t *testing.T) {
	chain := load(t, "testdata/provenance/*.json")
	fork := offer(t, chain[1], func(d map[string]any) { d["id"] = "urn:uuid:00000000-0000-4000-8000-000000000000" })
	if _, err := orderChain([]*credential{chain[0], chain[1], fork}); err == nil {
		t.Fatal("a fork must be refused")
	}
	ordered, err := orderChain([]*credential{chain[2], chain[0], chain[1]})
	if err != nil || ordered[0] != chain[0] || ordered[2] != chain[2] {
		t.Fatalf("got %v", err)
	}
}

func TestDisclose(t *testing.T) {
	chain := load(t, "testdata/provenance/*.json")
	cases := []struct {
		name      string
		stored    int
		requested string
		roles     []string
		want      int // credentials disclosed, or 0 for a refusal
	}{
		{"tester gets the package build", 2, "PackageBuiltCredential", []string{"Tester"}, 1},
		{"builder gets the commit", 1, "SourceCommittedCredential", []string{"Builder"}, 1},
		{"builder gets the published package", 4, "PackagePublishedCredential", []string{"Builder"}, 1},
		{"approver gets the published image", 7, "ImagePublishedCredential", []string{"ReleaseApprover"}, 1},
		{"gate gets the approved chain", 8, provenanceType, []string{"DeployGate"}, 8},
		{"tester may not read the commit", 1, "SourceCommittedCredential", []string{"Tester"}, 0},
		{"publisher may not read the package build", 2, "PackageBuiltCredential", []string{"Publisher"}, 0},
		{"a stage may not read the whole chain", 8, provenanceType, []string{"Builder"}, 0},
		{"gate before approval", 7, provenanceType, []string{"DeployGate"}, 0},
		{"no role", 2, "PackageBuiltCredential", nil, 0},
		{"predecessor no longer last", 3, "PackageBuiltCredential", []string{"Tester"}, 0},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got, err := disclose(chain[:tc.stored], tc.requested, tc.roles)
			if tc.want == 0 {
				if err == nil {
					t.Fatalf("disclosed %d credentials, want a refusal", len(got))
				}
				return
			}
			if err != nil || len(got) != tc.want {
				t.Fatalf("got %d (%v), want %d", len(got), err, tc.want)
			}
			if tc.want == 1 && got[0] != chain[tc.stored-1] {
				t.Fatal("disclosed the wrong credential")
			}
		})
	}
}

func TestStepPositionFollowsTheRunOrder(t *testing.T) {
	position := func(t string) int { return stepPosition(&credential{Types: []string{"VerifiableCredential", t}}) }
	if got := position("SourceCommittedCredential"); got != 0 {
		t.Errorf("SourceCommittedCredential at %d, want 0", got)
	}
	if got := position("ImageDeployedCredential"); got != len(steps)-1 {
		t.Errorf("ImageDeployedCredential at %d, want %d", got, len(steps)-1)
	}
	if got := position("SomethingElse"); got != len(steps) {
		t.Errorf("an unknown type at %d, want %d", got, len(steps))
	}
	if got := stepPosition(nil); got != len(steps) {
		t.Errorf("no credential at %d, want %d", got, len(steps))
	}
}
