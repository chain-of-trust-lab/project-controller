package main

import (
	"fmt"
	"slices"
)

var disclosableTo = map[string][]string{
	"Builder":         {"SourceCommittedCredential", "PackagePublishedCredential"},
	"Tester":          {"PackageBuiltCredential", "ImageBuiltCredential"},
	"Publisher":       {"PackageTestedCredential", "ImageTestedCredential"},
	"ReleaseApprover": {"ImagePublishedCredential"},
}

const deployGate = "DeployGate"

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
		allowed = allowed || slices.Contains(disclosableTo[r], requested)
	}
	if !allowed {
		return nil, fmt.Errorf("the verifier's roles %v may not receive a %s", verifierRoles, requested)
	}
	if last.stepType() != requested {
		return nil, fmt.Errorf("the run is at %s, not at %s", last.stepType(), requested)
	}
	return []*credential{last}, nil
}
