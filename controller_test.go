package main

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
)

// fakeAgent is the part of the project agent's admin API the controller uses, with the other agents' side of each
// exchange played by the test
type fakeAgent struct {
	mu            sync.Mutex
	self          string
	connections   map[string]connection
	wallet        []storedCredential
	credentials   map[string]*credentialExchange
	presentations map[string]*fakePresentation
	reports       map[string]string // exchange id -> problem report
	next          int
}

type fakePresentation struct {
	presentationExchange
	role string
	sent map[string]any // what the controller sent: request or send-presentation body
}

func newFakeAgent(self string) *fakeAgent {
	return &fakeAgent{self: self, connections: map[string]connection{}, credentials: map[string]*credentialExchange{},
		presentations: map[string]*fakePresentation{}, reports: map[string]string{}}
}

func (f *fakeAgent) id(prefix string) string {
	f.next++
	return prefix + "-" + strings.Repeat("0", 3) + string(rune('a'+f.next))
}

func (f *fakeAgent) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if r.Header.Get("X-API-Key") != "admin-key" {
		http.Error(w, "unauthorized", 401)
		return
	}
	var body map[string]any
	_ = json.NewDecoder(r.Body).Decode(&body)
	reply := func(v any) { _ = json.NewEncoder(w).Encode(v) }
	path, q := r.URL.Path, r.URL.Query()
	parts := strings.Split(strings.Trim(path, "/"), "/")
	switch {
	case path == "/wallet/did/public":
		reply(map[string]any{"result": map[string]any{"did": strings.TrimPrefix(f.self, "did:sov:")}})
	case path == "/connections":
		var all []connection
		for _, c := range f.connections {
			all = append(all, c)
		}
		reply(map[string]any{"results": all})
	case parts[0] == "connections":
		reply(f.connections[parts[1]])
	case path == "/credentials/w3c":
		reply(map[string]any{"results": f.wallet})
	case path == "/vc/credentials/store":
		raw, _ := json.Marshal(body["verifiableCredential"])
		f.wallet = append(f.wallet, storedCredential{RecordID: f.id("record"), Value: raw})
		reply(map[string]any{})
	case path == "/issue-credential-2.0/records":
		var results []any
		for _, e := range f.credentials {
			if e.State == q.Get("state") {
				results = append(results, map[string]any{"cred_ex_record": e})
			}
		}
		reply(map[string]any{"results": results})
	case parts[0] == "issue-credential-2.0":
		e := f.credentials[parts[2]]
		switch parts[3] {
		case "send-request":
			e.State = "request-sent"
		case "store":
			f.wallet = append(f.wallet, storedCredential{RecordID: f.id("record"), Value: e.ByFormat.Issue.LDProof})
			e.State = "done"
		case "problem-report":
			f.reports[e.ID] = body["description"].(string)
			e.State = "abandoned"
		}
		reply(map[string]any{})
	case path == "/present-proof-2.0/records":
		var results []any
		for _, p := range f.presentations {
			if p.State == q.Get("state") && p.role == q.Get("role") {
				results = append(results, p.presentationExchange)
			}
		}
		reply(map[string]any{"results": results})
	case path == "/present-proof-2.0/send-request":
		if err := answerable(body); err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		id := f.id("verifier")
		f.presentations[id] = &fakePresentation{presentationExchange: presentationExchange{ID: id, ConnectionID: body["connection_id"].(string), State: "request-sent"}, role: "verifier", sent: body}
		reply(map[string]any{})
	case parts[0] == "present-proof-2.0":
		p := f.presentations[parts[2]]
		switch parts[3] {
		case "verify-presentation":
			p.State = "done"
			if p.Verified == "" {
				p.Verified = "true"
			}
			reply(p.presentationExchange)
			return
		case "send-presentation":
			p.State, p.sent = "presentation-sent", body
		case "problem-report":
			f.reports[p.ID] = body["description"].(string)
			p.State = "abandoned"
		}
		reply(map[string]any{})
	default:
		http.Error(w, "unknown "+path, 404)
	}
}

// settle runs passes until nothing changes any more, as the main loop does
func settle(t *testing.T, c *controller) {
	t.Helper()
	for range 50 {
		err := c.pass(context.Background())
		if errors.Is(err, errChanged) {
			continue
		}
		if err != nil {
			t.Fatal(err)
		}
		return
	}
	t.Fatal("the controller did not settle")
}

func TestTheControllerAgainstAFakeAgent(t *testing.T) {
	roles := load(t, "testdata/role/*.json") // maintainer, approver, build, test, deliver, deploy, project
	chain := load(t, "testdata/provenance/*.json")
	maintainer, build, tester, project := roles[0].Subject.ID, roles[2].Subject.ID, roles[3].Subject.ID, roles[6].Subject.ID
	intruder := "did:sov:XntruderDid22222222222"

	agent := newFakeAgent(project)
	agent.wallet = []storedCredential{{RecordID: "record-project-role", Value: roles[6].raw}}
	for name, did := range map[string]string{"organization": organization, "maintainer": maintainer, "build": build, "test": tester, "intruder": intruder} {
		// as ACA-Py records a connection the other agent requested to the project's public DID: their_public_did empty,
		// their_did the bare ID of the other agent's public DID
		agent.connections[name] = connection{ID: name, State: "active", TheirDID: strings.TrimPrefix(did, "did:sov:")}
	}
	server := httptest.NewServer(agent)
	defer server.Close()
	c := testController(t)
	c.agent = newACAPy(server.URL, "admin-key")

	// 1. the controller asks every agent but the organization for its role
	settle(t, c)
	asked := map[string]string{}
	for id, p := range agent.presentations {
		asked[p.ConnectionID] = id
	}
	if len(asked) != 4 || asked["organization"] != "" {
		t.Fatalf("role requests sent to %v", asked)
	}

	// 2. the agents present, each signing with its own DID; the intruder presents the build agent's role
	present := func(connection string, role *credential, signer string) {
		p := agent.presentations[asked[connection]]
		vp, _ := json.Marshal(map[string]any{"verifiableCredential": []json.RawMessage{role.raw}, "proof": map[string]any{"verificationMethod": signer + "#key-1"}})
		p.State, p.ByFormat.Presentation.DIF = "presentation-received", vp
	}
	present("maintainer", roles[0], maintainer)
	present("build", roles[2], build)
	present("test", roles[3], tester)
	present("intruder", roles[2], intruder)
	settle(t, c)
	if reason := agent.reports[asked["intruder"]]; !strings.Contains(reason, "not a role credential") {
		t.Fatalf("the intruder's presentation was not refused: %q", reason)
	}
	if len(agent.wallet) != 4 {
		t.Fatalf("the wallet holds %d credentials, want the project's and 3 registered roles", len(agent.wallet))
	}

	// 3. offers: accepted, then stored once the issuer sent the signed credential; a wrong sender is rejected
	offerFrom := func(connection string, vc *credential) string {
		id := agent.id("offer")
		e := &credentialExchange{ID: id, ConnectionID: connection, State: "offer-received"}
		unsigned := offer(t, vc, nil)
		e.ByFormat.Offer.LDProof = &struct {
			Credential json.RawMessage `json:"credential"`
		}{Credential: unsigned.raw}
		e.ByFormat.Issue.LDProof = vc.raw
		agent.credentials[id] = e
		return id
	}
	issue := func(id string) {
		if agent.credentials[id].State != "request-sent" {
			t.Fatalf("offer %s is %s, want request-sent (report: %q)", id, agent.credentials[id].State, agent.reports[id])
		}
		agent.credentials[id].State = "credential-received"
		settle(t, c)
	}
	commit := offerFrom("maintainer", chain[0])
	early := offerFrom("build", chain[1]) // arrives before the commit is stored: waits, then is accepted
	settle(t, c)
	if agent.credentials[early].State != "offer-received" {
		t.Fatalf("the package offer was decided before the commit was stored: %s (report: %q)", agent.credentials[early].State, agent.reports[early])
	}
	issue(commit)
	issue(early)
	wrong := offerFrom("build", chain[2]) // a PackageTested credential from the build agent
	settle(t, c)
	if reason := agent.reports[wrong]; !strings.Contains(reason, "not the agent that sent it") {
		t.Fatalf("the wrong sender was not rejected: %q", reason)
	}

	// 4. presentations: the tester gets the package build and the builder's role; the builder may not
	request := func(connection, requested string) string {
		id := agent.id("prover")
		p := &fakePresentation{presentationExchange: presentationExchange{ID: id, ConnectionID: connection, State: "request-received"}, role: "prover"}
		definition := `{"input_descriptors":[
			{"id":"provenance","schema":[{"uri":"` + provenancePrefix + requested + `"}],
			 "constraints":{"fields":[{"path":["` + runPath + `"],"filter":{"const":"` + chain[0].run() + `"}}]}},
			{"id":"roles","schema":[{"uri":"` + roleURI + `"}],
			 "constraints":{"fields":[{"path":["$.credentialSubject.role"],"filter":{"type":"string"}}]}}]}`
		p.ByFormat.Request.DIF = &difRequest{}
		_ = json.Unmarshal([]byte(definition), &p.ByFormat.Request.DIF.Definition)
		agent.presentations[id] = p
		return id
	}
	granted := request("test", "PackageBuiltCredential")
	denied := request("build", "PackageBuiltCredential")
	settle(t, c)
	sent := agent.presentations[granted].sent
	if sent == nil {
		t.Fatalf("the tester got no presentation: %q", agent.reports[granted])
	}
	dif := sent["dif"].(map[string]any)
	records := dif["record_ids"].(map[string]any)
	if dif["issuer_id"] != project || len(records["provenance"].([]any)) != 1 || len(records["roles"].([]any)) != 1 {
		t.Fatalf("unexpected presentation: %v", dif)
	}
	if reason := agent.reports[denied]; !strings.Contains(reason, "may not receive") {
		t.Fatalf("the builder was not refused: %q", reason)
	}
}

func TestSenderIsTheOtherAgentsDidSovDID(t *testing.T) {
	const id = "Mnt4inerDid22222222222"
	for _, tc := range []struct {
		name string
		conn connection
		want string
	}{
		{"their_did of a connection the other agent requested", connection{TheirDID: id}, "did:sov:" + id},
		{"their_did already qualified", connection{TheirDID: "did:sov:" + id}, "did:sov:" + id},
		{"their_public_did of a connection the project requested", connection{TheirPublicDID: id, TheirDID: "did:peer:4zQm"}, "did:sov:" + id},
		{"a peer DID", connection{TheirDID: "did:peer:2.Ez6LS"}, ""},
		{"a DID of another method", connection{TheirDID: "did:web:example.org"}, ""},
		{"no DID", connection{}, ""},
		{"not a DID", connection{TheirDID: "not-a-did"}, ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := tc.conn.sender(); got != tc.want {
				t.Fatalf("sender() = %q, want %q", got, tc.want)
			}
		})
	}
}

// answerable fails a DIF request the other agent's ACA-Py 1.6.2 could not answer: it fails with a 500 when an input
// descriptor has no constraints.fields
func answerable(body map[string]any) error {
	var request struct {
		PresentationRequest struct {
			DIF struct {
				Definition presentationDefinition `json:"presentation_definition"`
			} `json:"dif"`
		} `json:"presentation_request"`
	}
	data, _ := json.Marshal(body)
	if err := json.Unmarshal(data, &request); err != nil {
		return err
	}
	descriptors := request.PresentationRequest.DIF.Definition.Descriptors
	if len(descriptors) == 0 {
		return errors.New("no input descriptors")
	}
	for _, d := range descriptors {
		if len(d.Constraints.Fields) == 0 {
			return errors.New("AttributeError: 'NoneType' object has no attribute 'limit_disclosure'")
		}
	}
	return nil
}

func TestTheRoleRequestAsksForARoleFromTheOrganization(t *testing.T) {
	c := testController(t)
	request := c.roleRequest()
	if err := answerable(map[string]any{"presentation_request": map[string]any{"dif": request}}); err != nil {
		t.Fatalf("ACA-Py could not answer the role request: %v", err)
	}
	data, _ := json.Marshal(request)
	for _, want := range []string{`"proof_type":["Ed25519Signature2018"]`, `"path":["$.issuer"]`, `"const":"` + c.organization + `"`, roleURI} {
		if !strings.Contains(string(data), want) {
			t.Errorf("the role request lacks %s: %s", want, data)
		}
	}
}

func TestARequestWithoutConstraintsIsRefused(t *testing.T) {
	var definition presentationDefinition
	if err := json.Unmarshal([]byte(`{"input_descriptors":[{"id":"roles","schema":[{"uri":"`+roleURI+`"}]}]}`), &definition); err != nil {
		t.Fatal(err)
	}
	if _, _, _, err := parseRequest(definition); err == nil || !strings.Contains(err.Error(), "constraints.fields") {
		t.Fatalf("parseRequest() error = %v, want one about constraints.fields", err)
	}
}
