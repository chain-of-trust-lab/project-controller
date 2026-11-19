package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"slices"
)

const (
	contextBase    = "https://chain-of-trust-lab.github.io/contexts"
	provenanceType = "ProvenanceCredential"
	roleType       = "RoleCredential"
)

// step is one provenance credential type: the role its issuer must hold, the type it follows in a run and the type of
// its subject artifact. A build step names the artifact it was built from in inputs.
type step struct {
	role     string
	follows  string
	artifact string
	build    bool
}

// the run order of provenance/v1, from the commit to the deployment
var steps = map[string]step{
	"SourceCommittedCredential":  {role: "AuthorizedMaintainer", artifact: "SourceRevision"},
	"PackageBuiltCredential":     {role: "Builder", follows: "SourceCommittedCredential", artifact: "Package", build: true},
	"PackageTestedCredential":    {role: "Tester", follows: "PackageBuiltCredential", artifact: "Package"},
	"PackagePublishedCredential": {role: "Publisher", follows: "PackageTestedCredential", artifact: "Package"},
	"ImageBuiltCredential":       {role: "Builder", follows: "PackagePublishedCredential", artifact: "DeployableImage", build: true},
	"ImageTestedCredential":      {role: "Tester", follows: "ImageBuiltCredential", artifact: "DeployableImage"},
	"ImagePublishedCredential":   {role: "Publisher", follows: "ImageTestedCredential", artifact: "DeployableImage"},
	"ImageApprovedCredential":    {role: "ReleaseApprover", follows: "ImagePublishedCredential", artifact: "DeployableImage"},
	"ImageDeployedCredential":    {role: "DeployGate", follows: "ImageApprovedCredential", artifact: "DeployableImage"},
}

type artifact struct {
	ID     string `json:"id"`
	Type   string `json:"type"`
	Name   string `json:"name"`
	Digest string `json:"digest"`
}

type pipelineRun struct {
	ID             string `json:"id"`
	Repository     string `json:"repository"`
	Workflow       string `json:"workflow"`
	WorkflowDigest string `json:"workflowDigest"`
	RunID          string `json:"runId"`
	RunAttempt     string `json:"runAttempt"`
}

type link struct {
	ID               string `json:"id"`
	CredentialDigest string `json:"credentialDigest"`
}

// credential is a signed or offered W3C credential, provenance or role. raw keeps it byte for byte, for digests and
// for storing.
type credential struct {
	raw          json.RawMessage
	ID           string
	Types        []string
	Issuer       string
	IssuanceDate string
	Subject      struct {
		artifact
		Step               string       `json:"step"`
		Inputs             []artifact   `json:"inputs"`
		PreviousCredential *link        `json:"previousCredential"`
		PipelineRun        *pipelineRun `json:"pipelineRun"`
		Role               string       `json:"role"`
		Scope              string       `json:"scope"`
	}
	Proof struct {
		VerificationMethod string `json:"verificationMethod"`
	}
}

func parseCredential(raw json.RawMessage) (*credential, error) {
	var doc struct {
		ID           string          `json:"id"`
		Type         json.RawMessage `json:"type"`
		Issuer       json.RawMessage `json:"issuer"`
		IssuanceDate string          `json:"issuanceDate"`
		Subject      json.RawMessage `json:"credentialSubject"`
		Proof        json.RawMessage `json:"proof"`
	}
	if err := json.Unmarshal(raw, &doc); err != nil {
		return nil, fmt.Errorf("not a credential: %w", err)
	}
	c := &credential{raw: raw, ID: doc.ID, IssuanceDate: doc.IssuanceDate}
	var err error
	if c.Types, err = oneOrMany(doc.Type); err != nil {
		return nil, fmt.Errorf("type: %w", err)
	}
	if c.Issuer, err = idOf(doc.Issuer); err != nil {
		return nil, fmt.Errorf("issuer: %w", err)
	}
	if err := json.Unmarshal(doc.Subject, &c.Subject); err != nil {
		return nil, fmt.Errorf("credentialSubject: %w", err)
	}
	// a subject type may come back from JSON-LD processing as a one-item list
	var subjectType struct {
		Type json.RawMessage `json:"type"`
	}
	if json.Unmarshal(doc.Subject, &subjectType) == nil && len(subjectType.Type) > 0 {
		types, err := oneOrMany(subjectType.Type)
		if err != nil || len(types) != 1 {
			return nil, errors.New("credentialSubject.type must be one value")
		}
		c.Subject.Type = types[0]
	}
	if len(doc.Proof) > 0 {
		_ = json.Unmarshal(doc.Proof, &c.Proof)
	}
	return c, nil
}

// a JSON-LD value can be one string or a list of strings
func oneOrMany(raw json.RawMessage) ([]string, error) {
	var one string
	if json.Unmarshal(raw, &one) == nil {
		return []string{one}, nil
	}
	var many []string
	if err := json.Unmarshal(raw, &many); err != nil {
		return nil, errors.New("expected a string or a list of strings")
	}
	return many, nil
}

// an issuer is a DID string or an object with an id
func idOf(raw json.RawMessage) (string, error) {
	var id string
	if json.Unmarshal(raw, &id) == nil {
		return id, nil
	}
	var object struct {
		ID string `json:"id"`
	}
	if err := json.Unmarshal(raw, &object); err != nil || object.ID == "" {
		return "", errors.New("expected a DID or an object with an id")
	}
	return object.ID, nil
}

func (c *credential) is(t string) bool { return slices.Contains(c.Types, t) }

// stepType is the credential's provenance step type, or "" if it has none or more than one
func (c *credential) stepType() string {
	found := ""
	for _, t := range c.Types {
		if _, ok := steps[t]; ok {
			if found != "" {
				return ""
			}
			found = t
		}
	}
	return found
}

func (c *credential) run() string {
	if c.Subject.PipelineRun == nil {
		return ""
	}
	return c.Subject.PipelineRun.ID
}

// orderChain orders one run's credentials from the first (no previousCredential) along their links. Credentials of a
// run that do not form one unbroken line are an error: the controller never stores a fork.
func orderChain(run []*credential) ([]*credential, error) {
	next := map[string]*credential{}
	var first *credential
	for _, c := range run {
		if c.Subject.PreviousCredential == nil {
			if first != nil {
				return nil, errors.New("the run has two first credentials")
			}
			first = c
			continue
		}
		if next[c.Subject.PreviousCredential.ID] != nil {
			return nil, fmt.Errorf("two credentials follow %s", c.Subject.PreviousCredential.ID)
		}
		next[c.Subject.PreviousCredential.ID] = c
	}
	if first == nil {
		if len(run) == 0 {
			return nil, nil
		}
		return nil, errors.New("the run has no first credential")
	}
	ordered := []*credential{first}
	for c := next[first.ID]; c != nil; c = next[c.ID] {
		ordered = append(ordered, c)
	}
	if len(ordered) != len(run) {
		return nil, errors.New("the run's credentials are not one linked chain")
	}
	return ordered, nil
}

// checkNext decides whether an offered provenance credential may extend its run's chain (ordered, possibly empty):
// step order, the link to the run's last credential and the artifacts it names.
func checkNext(chain []*credential, offered *credential) error {
	t := offered.stepType()
	rule, ok := steps[t]
	if !ok {
		return errors.New("not a provenance step credential")
	}
	if offered.Subject.PipelineRun == nil {
		return errors.New("no pipelineRun")
	}
	if offered.Subject.Type != rule.artifact {
		return fmt.Errorf("a %s must be about a %s, not a %s", t, rule.artifact, offered.Subject.Type)
	}
	if rule.follows == "" {
		if len(chain) > 0 {
			return fmt.Errorf("the run %s already has credentials: a %s must be the first", offered.run(), t)
		}
		return nil
	}
	if len(chain) == 0 {
		return fmt.Errorf("the run %s has no credentials yet: a %s must follow a %s", offered.run(), t, rule.follows)
	}
	last := chain[len(chain)-1]
	if last.stepType() != rule.follows {
		return fmt.Errorf("a %s must follow a %s, but the run's last credential is a %s", t, rule.follows, last.stepType())
	}
	previous := offered.Subject.PreviousCredential
	if previous == nil || previous.ID != last.ID {
		return fmt.Errorf("previousCredential must be the run's last credential %s", last.ID)
	}
	digest, err := credentialDigest(last.raw)
	if err != nil {
		return err
	}
	if previous.CredentialDigest != digest {
		return fmt.Errorf("previousCredential.credentialDigest does not match %s", last.ID)
	}
	if *offered.Subject.PipelineRun != *chain[0].Subject.PipelineRun {
		return errors.New("pipelineRun differs from the run's first credential")
	}
	if offered.IssuanceDate < last.IssuanceDate {
		return errors.New("issued before the run's last credential")
	}
	if rule.build {
		// a build names what it was built from: the commit for a package, the published package for an image
		if len(offered.Subject.Inputs) != 1 || offered.Subject.Inputs[0] != last.Subject.artifact {
			return fmt.Errorf("inputs must be exactly the %s's %s", last.stepType(), last.Subject.Type)
		}
		if offered.Subject.ID == last.Subject.ID {
			return errors.New("a build must produce a new artifact")
		}
	} else if offered.Subject.artifact != last.Subject.artifact {
		return fmt.Errorf("the subject must be the same %s as in the %s", rule.artifact, last.stepType())
	}
	return nil
}

// role is a registered role credential: the organization granted holder this role for a repository
type role struct {
	holder     string
	role       string
	scope      string
	credential *credential
}

func findRole(roles []role, holder, name, repository string) (role, bool) {
	for _, r := range roles {
		if r.holder == holder && r.role == name && r.scope == repository {
			return r, true
		}
	}
	return role{}, false
}
