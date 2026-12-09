package main

import (
	"context"
	"crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"slices"
	"strings"

	"github.com/santhosh-tekuri/jsonschema/v6"
)

const (
	provenancePrefix = contextBase + "/provenance/v1#"
	roleURI          = contextBase + "/role/v1#" + roleType
	runPath          = "$.credentialSubject.pipelineRun.id"
	custodianRole    = "ReleaseCustodian"
	roleProofType    = "Ed25519Signature2018"
)

var errChanged = errors.New("the wallet changed")

type controller struct {
	agent       *acapy
	schema      *jsonschema.Schema
	trustAnchor string
	self        string
	log         *slog.Logger
}

type wallet struct {
	roles      []role
	provenance []*credential
	recordIDs  map[*credential]string
}

func (c *controller) readWallet(ctx context.Context) (*wallet, error) {
	stored, err := c.agent.w3cCredentials(ctx)
	if err != nil {
		return nil, err
	}
	w := &wallet{recordIDs: map[*credential]string{}}
	for _, s := range stored {
		vc, err := parseCredential(s.Value)
		if err != nil {
			c.log.Warn("skipping an unreadable credential in the wallet", "record", s.RecordID, "error", err)
			continue
		}
		w.recordIDs[vc] = s.RecordID
		switch {
		case vc.is(roleType) && vc.Issuer == c.trustAnchor:
			w.roles = append(w.roles, role{holder: vc.Subject.ID, role: vc.Subject.Role, scope: vc.Subject.Scope, credential: vc})
		case vc.is(provenanceType):
			w.provenance = append(w.provenance, vc)
		}
	}
	return w, nil
}

func (w *wallet) run(id string) []*credential {
	var run []*credential
	for _, vc := range w.provenance {
		if vc.run() == id {
			run = append(run, vc)
		}
	}
	return run
}

func (w *wallet) rolesOf(holder, repository string) []string {
	var names []string
	for _, r := range w.roles {
		if r.holder == holder && r.scope == repository {
			names = append(names, r.role)
		}
	}
	return names
}

func (c *controller) pass(ctx context.Context) error {
	if c.self == "" {
		self, err := c.agent.publicDID(ctx)
		if err != nil {
			return err
		}
		c.self = self
	}
	w, err := c.readWallet(ctx)
	if err != nil {
		return err
	}
	connections, err := c.agent.connections(ctx)
	if err != nil {
		return err
	}
	senders := map[string]string{}
	for _, conn := range connections {
		senders[conn.ID] = conn.sender()
	}

	if err := c.registerRoles(ctx, w, connections); err != nil {
		return wrap("role registration", err)
	}
	if !w.holdsCustodianRole(c.self) {
		c.log.Info("waiting for the project's own role credential from the organization", "organization", c.trustAnchor)
		return nil
	}
	if err := c.decideOffers(ctx, w, senders); err != nil {
		return wrap("credential offers", err)
	}
	if err := c.answerRequests(ctx, w, senders); err != nil {
		return wrap("presentation requests", err)
	}
	return nil
}

func (w *wallet) holdsCustodianRole(holder string) bool {
	return slices.ContainsFunc(w.roles, func(r role) bool { return r.holder == holder && r.role == custodianRole })
}

func wrap(what string, err error) error {
	if errors.Is(err, errChanged) {
		return err
	}
	return fmt.Errorf("%s: %w", what, err)
}

func (c *controller) registerRoles(ctx context.Context, w *wallet, connections []connection) error {
	received, err := c.agent.presentationExchanges(ctx, "verifier", "presentation-received")
	if err != nil {
		return err
	}
	for _, exchange := range received {
		conn, err := c.agent.connection(ctx, exchange.ConnectionID)
		if err != nil {
			return err
		}
		if err := c.registerRole(ctx, exchange, conn.sender()); err != nil {
			c.log.Warn("role not registered", "agent", conn.sender(), "reason", err)
			_ = c.agent.presentationAction(ctx, exchange.ID, "problem-report", map[string]string{"description": err.Error()}, nil)
			continue
		}
		return errChanged
	}

	pending := map[string]bool{}
	waiting, err := c.agent.presentationExchanges(ctx, "verifier", "request-sent")
	if err != nil {
		return err
	}
	for _, exchange := range waiting {
		pending[exchange.ConnectionID] = true
	}
	for _, conn := range connections {
		sender := conn.sender()
		if !conn.active() || sender == "" || sender == c.trustAnchor || sender == c.self || pending[conn.ID] {
			continue
		}
		if slices.ContainsFunc(w.roles, func(r role) bool { return r.holder == sender }) {
			continue
		}
		if err := c.agent.requestPresentation(ctx, conn.ID, c.roleRequest()); err != nil {
			return err
		}
		c.log.Info("asked for a role credential", "agent", sender)
	}
	return nil
}

// ACA-Py 1.6.2 fails with a 500 on an input descriptor without constraints.fields, so the issuer field is also what
// makes the request answerable.
func (c *controller) roleRequest() map[string]any {
	return map[string]any{
		"options": map[string]any{"challenge": newID(), "domain": "project-controller"},
		"presentation_definition": map[string]any{
			"id":     newID(),
			"format": map[string]any{"ldp_vp": map[string]any{"proof_type": []any{roleProofType}}},
			"input_descriptors": []any{map[string]any{
				"id":     "role",
				"schema": []any{map[string]any{"uri": roleURI}},
				"constraints": map[string]any{
					"fields": []any{map[string]any{
						"path":   []any{"$.issuer"},
						"filter": map[string]any{"type": "string", "const": c.trustAnchor},
					}},
				},
			}},
		},
	}
}

type signedPresentation struct {
	Credentials []json.RawMessage `json:"verifiableCredential"`
	Proof       struct {
		VerificationMethod string `json:"verificationMethod"`
	} `json:"proof"`
}

func (p signedPresentation) signedBy(did string) bool {
	return strings.HasPrefix(p.Proof.VerificationMethod, did+"#")
}

func (c *controller) registerRole(ctx context.Context, exchange presentationExchange, sender string) error {
	if sender == "" {
		return errors.New("the agent did not connect with a public DID")
	}
	var verified presentationExchange
	if err := c.agent.presentationAction(ctx, exchange.ID, "verify-presentation", nil, &verified); err != nil {
		return err
	}
	if verified.Verified != "true" {
		return errors.New("the presentation does not verify")
	}
	var presentation signedPresentation
	if err := json.Unmarshal(verified.ByFormat.Presentation.DIF, &presentation); err != nil {
		return fmt.Errorf("unreadable presentation: %w", err)
	}
	if !presentation.signedBy(sender) {
		return fmt.Errorf("the presentation is not signed by %s", sender)
	}
	if len(presentation.Credentials) == 0 {
		return errors.New("the presentation holds no credential")
	}
	for _, raw := range presentation.Credentials {
		vc, err := parseCredential(raw)
		if err != nil {
			return err
		}
		if !vc.is(roleType) || vc.Issuer != c.trustAnchor || vc.Subject.ID != sender || vc.Subject.Role == "" || vc.Subject.Scope == "" {
			return fmt.Errorf("not a role credential from %s for %s", c.trustAnchor, sender)
		}
		if err := c.agent.storeCredential(ctx, raw); err != nil {
			return err
		}
		c.log.Info("role registered", "agent", sender, "role", vc.Subject.Role, "scope", vc.Subject.Scope)
	}
	return nil
}

func (c *controller) decideOffers(ctx context.Context, w *wallet, senders map[string]string) error {
	awaitingSigned := map[string]bool{}
	for _, state := range []string{"request-sent", "credential-received"} {
		exchanges, err := c.agent.credentialExchanges(ctx, state)
		if err != nil {
			return err
		}
		for _, exchange := range exchanges {
			offered := provenanceOffer(exchange)
			if offered == nil {
				continue
			}
			awaitingSigned[offered.run()] = true
			if state == "credential-received" {
				if err := c.agent.credentialAction(ctx, exchange.ID, "store", nil); err != nil {
					return err
				}
				c.log.Info("stored", "type", offered.stepType(), "id", offered.ID, "run", offered.run())
				return errChanged
			}
		}
	}

	offers, err := c.agent.credentialExchanges(ctx, "offer-received")
	if err != nil {
		return err
	}
	sortByRunOrder(offers)
	for _, exchange := range offers {
		offered := provenanceOffer(exchange)
		if offered == nil {
			continue
		}
		if awaitingSigned[offered.run()] {
			continue
		}
		if err := c.checkOffer(w, offered, senders[exchange.ConnectionID]); err != nil {
			c.log.Warn("rejected", "type", offered.stepType(), "id", offered.ID, "issuer", offered.Issuer, "reason", err)
			if err := c.agent.credentialAction(ctx, exchange.ID, "problem-report", map[string]string{"description": err.Error()}); err != nil {
				return err
			}
			continue
		}
		if err := c.agent.credentialAction(ctx, exchange.ID, "send-request", nil); err != nil {
			return err
		}
		awaitingSigned[offered.run()] = true
		c.log.Info("accepted", "type", offered.stepType(), "id", offered.ID, "issuer", offered.Issuer, "run", offered.run())
	}
	return nil
}

func sortByRunOrder(offers []credentialExchange) {
	slices.SortStableFunc(offers, func(a, b credentialExchange) int {
		return stepPosition(provenanceOffer(a)) - stepPosition(provenanceOffer(b))
	})
}

func stepPosition(vc *credential) int {
	if vc == nil {
		return len(steps)
	}
	position := 0
	for t := vc.stepType(); ; position++ {
		s, ok := steps[t]
		if !ok || position >= len(steps) {
			return len(steps)
		}
		if s.follows == "" {
			return position
		}
		t = s.follows
	}
}

func provenanceOffer(exchange credentialExchange) *credential {
	if exchange.ByFormat.Offer.LDProof == nil {
		return nil
	}
	vc, err := parseCredential(exchange.ByFormat.Offer.LDProof.Credential)
	if err != nil || !vc.is(provenanceType) {
		return nil
	}
	return vc
}

func (c *controller) checkOffer(w *wallet, offered *credential, sender string) error {
	var document any
	if err := json.Unmarshal(offered.raw, &document); err != nil {
		return err
	}
	if err := c.schema.Validate(document); err != nil {
		return fmt.Errorf("does not match the provenance JSON Schema: %v", err)
	}
	if sender == "" || offered.Issuer != sender {
		return fmt.Errorf("the issuer %s is not the agent that sent it (%s)", offered.Issuer, sender)
	}
	rule := steps[offered.stepType()]
	repository := offered.Subject.PipelineRun.Repository
	if _, ok := findRole(w.roles, offered.Issuer, rule.role, repository); !ok {
		return fmt.Errorf("%s holds no registered %s role for %s", offered.Issuer, rule.role, repository)
	}
	chain, err := orderChain(w.run(offered.run()))
	if err != nil {
		return err
	}
	return checkNext(chain, offered)
}

func (c *controller) answerRequests(ctx context.Context, w *wallet, senders map[string]string) error {
	requests, err := c.agent.presentationExchanges(ctx, "prover", "request-received")
	if err != nil {
		return err
	}
	for _, exchange := range requests {
		verifier := senders[exchange.ConnectionID]
		body, err := c.presentation(w, exchange, verifier)
		if err != nil {
			c.log.Warn("presentation refused", "verifier", verifier, "reason", err)
			if err := c.agent.presentationAction(ctx, exchange.ID, "problem-report", map[string]string{"description": err.Error()}, nil); err != nil {
				return err
			}
			continue
		}
		if err := c.agent.presentationAction(ctx, exchange.ID, "send-presentation", body, nil); err != nil {
			return err
		}
		c.log.Info("presented", "verifier", verifier, "record_ids", body["dif"].(map[string]any)["record_ids"])
	}
	return nil
}

func (c *controller) presentation(w *wallet, exchange presentationExchange, verifier string) (map[string]any, error) {
	request := exchange.ByFormat.Request.DIF
	if request == nil {
		return nil, errors.New("only DIF presentation requests are answered")
	}
	if verifier == "" {
		return nil, errors.New("the verifier did not connect with a public DID")
	}
	requested, run, wantsRoles, err := parseRequest(request.Definition)
	if err != nil {
		return nil, err
	}
	chain, err := orderChain(w.run(run))
	if err != nil {
		return nil, err
	}
	if len(chain) == 0 {
		return nil, fmt.Errorf("no credentials for the run %s", run)
	}
	disclosed, err := disclose(chain, requested, w.rolesOf(verifier, chain[0].Subject.PipelineRun.Repository))
	if err != nil {
		return nil, err
	}
	recordIDs := map[string][]string{}
	for _, vc := range disclosed {
		recordIDs["provenance"] = append(recordIDs["provenance"], w.recordIDs[vc])
		if !wantsRoles {
			continue
		}
		issuerRole, ok := findRole(w.roles, vc.Issuer, steps[vc.stepType()].role, vc.Subject.PipelineRun.Repository)
		if !ok {
			return nil, fmt.Errorf("the role credential of %s is missing", vc.Issuer)
		}
		if id := w.recordIDs[issuerRole.credential]; !slices.Contains(recordIDs["roles"], id) {
			recordIDs["roles"] = append(recordIDs["roles"], id)
		}
	}
	return map[string]any{"dif": map[string]any{"issuer_id": c.self, "record_ids": recordIDs}}, nil
}

func parseRequest(definition presentationDefinition) (requested, run string, wantsRoles bool, err error) {
	for _, descriptor := range definition.Descriptors {
		// the project's ACA-Py 1.6.2 fails with a 500 answering such a descriptor, so it is refused here instead
		if len(descriptor.Constraints.Fields) == 0 {
			return "", "", false, fmt.Errorf("the input descriptor %q has no constraints.fields", descriptor.ID)
		}
		switch descriptor.ID {
		case "provenance":
			if len(descriptor.Schema) != 1 || !strings.HasPrefix(descriptor.Schema[0].URI, provenancePrefix) {
				return "", "", false, errors.New("the provenance descriptor must name one provenance/v1 type")
			}
			requested = strings.TrimPrefix(descriptor.Schema[0].URI, provenancePrefix)
			for _, field := range descriptor.Constraints.Fields {
				if slices.Contains(field.Path, runPath) && field.Filter != nil {
					run, _ = field.Filter.Const.(string)
				}
			}
		case "roles":
			if len(descriptor.Schema) != 1 || descriptor.Schema[0].URI != roleURI {
				return "", "", false, errors.New("the roles descriptor must name RoleCredential")
			}
			wantsRoles = true
		default:
			return "", "", false, fmt.Errorf("unknown input descriptor %q", descriptor.ID)
		}
	}
	if requested == "" || run == "" {
		return "", "", false, fmt.Errorf("the request must name a type and a run (%s)", runPath)
	}
	if _, ok := steps[requested]; !ok && requested != provenanceType {
		return "", "", false, fmt.Errorf("unknown type %s", requested)
	}
	return requested, run, wantsRoles, nil
}

func newID() string {
	b := make([]byte, 16)
	_, _ = rand.Read(b)
	b[6] = b[6]&0x0f | 0x40
	b[8] = b[8]&0x3f | 0x80
	return fmt.Sprintf("%x-%x-%x-%x-%x", b[0:4], b[4:6], b[6:8], b[8:10], b[10:])
}
