package main

import (
	"fmt"
	"slices"
)

// the credentials a stage may receive: only the one its own step follows. The deploy gate receives the whole chain.
var predecessors = map[string][]string{
	"Builder":         {"SourceCommittedCredential", "PackagePublishedCredential"},
	"Tester":          {"PackageBuiltCredential", "ImageBuiltCredential"},
	"Publisher":       {"PackageTestedCredential", "ImageTestedCredential"},
	"ReleaseApprover": {"ImagePublishedCredential"},
}

const deployGate = "DeployGate"

// disclose decides what a verifier receives when it asks for credentials of type requested in a run's chain. A stage
// asks for its predecessor's type and gets the run's last credential if it is of that type. The deploy gate asks for
// ProvenanceCredential and gets the whole chain once the image is approved. verifierRoles are the roles the verifier
// holds for the run's repository.
func disclose(chain []*credential, requested string, verifierRoles []string) ([]*credential, error) {
	if len(chain) == 0 {
		return nil, fmt.Errorf("the run has no credentials")
	}
	last := chain[len(chain)-1]
	if requested == provenanceType {
		if !slices.Contains(verifierRoles, deployGate) {
			return nil, fmt.Errorf("only a %s may receive the whole chain", deployGate)
		}
		if last.stepType() != "ImageApprovedCredential" {
			return nil, fmt.Errorf("the run is at %s, not approved yet", last.stepType())
		}
		return chain, nil
	}
	allowed := false
	for _, r := range verifierRoles {
		allowed = allowed || slices.Contains(predecessors[r], requested)
	}
	if !allowed {
		return nil, fmt.Errorf("the verifier's roles %v may not receive a %s", verifierRoles, requested)
	}
	if last.stepType() != requested {
		return nil, fmt.Errorf("the run is at %s, not at %s", last.stepType(), requested)
	}
	return []*credential{last}, nil
}
