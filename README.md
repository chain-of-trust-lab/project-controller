# project-controller

The controller of the **project agent**, the Release Custodian of the chain of trust in the master thesis "Enhancing
Software Supply Chain Security Through Verifiable Identity Chains and Impersonation Prevention" (TU Berlin).

The project agent (ACA-Py 1.6.2) holds every provenance credential of a pipeline run. It accepts no credential and
answers no presentation request by itself. This controller makes both decisions. ACA-Py calls it through webhooks,
and it drives the agent through its admin API on the same machine.

Related repositories: the [contexts](https://github.com/chain-of-trust-lab/contexts) it checks credentials against
([provenance/v1](https://chain-of-trust-lab.github.io/contexts/provenance/v1),
[role/v1](https://chain-of-trust-lab.github.io/contexts/role/v1)), the private infrastructure repository `network`
that installs a release of it, and the private pipeline `rest-api` whose stages talk to it.

## What it does

**Registers roles.** It asks every agent connected with a public DID, except the organization, to present its role
credential (present-proof v2, DIF). It stores the role credential when ACA-Py verifies the presentation, the
presentation is signed by the agent's own DID, and the role credential was issued by the organization
(`ORGANIZATION_DID`) to that DID. The bootstrap in `network` answers these requests for the agents.

**Accepts provenance credentials.** For each offered `ProvenanceCredential` (issue-credential v2, `ld_proof`), it
checks, in this order:

1. the credential matches the published provenance JSON Schema
2. its `issuer` is the public DID of the agent that sent it
3. the issuer holds a registered role for the credential's type, with `scope` equal to `pipelineRun.repository`
4. it is the next step of its run: the run order of provenance/v1, `previousCredential` naming the run's last
   credential with the right RFC 8785 `credentialDigest`, the same `pipelineRun`, and the same artifact (or, for a
   build, `inputs` naming the previous artifact)

If all pass, it accepts the credential and stores it once the issuer has signed it. Otherwise it sends a problem report
with the reason, and the issuer sees the exchange abandoned. A run's next offer waits until the previous credential is
stored, so a run is always one linked chain.

**Presents by role.** A verifier sees only what its role needs:

| Verifier's role | Receives | When the run's last credential is |
|---|---|---|
| Builder | SourceCommitted or PackagePublished | that credential |
| Tester | PackageBuilt or ImageBuilt | that credential |
| Publisher | PackageTested or ImageTested | that credential |
| Release Approver | ImagePublished | ImagePublished |
| Deploy Gate | the whole chain | ImageApproved |

Anything else gets a problem report. The presentation also holds the role credential of each disclosed credential's
issuer, and it is signed with the project agent's DID and the verifier's challenge.

The controller keeps no state of its own. Every pass reads the wallet and the exchange records, so a restart or a
missed webhook loses nothing. Passes run one at a time, at each webhook and every `PASS_INTERVAL`.

## Requesting credentials

A verifier sends a present-proof v2 DIF request with these input descriptors:

```json
{
  "options": {"challenge": "<random>", "domain": "<anything>"},
  "presentation_definition": {
    "id": "<random>",
    "input_descriptors": [
      {
        "id": "provenance",
        "schema": [{"uri": "https://chain-of-trust-lab.github.io/contexts/provenance/v1#PackageBuiltCredential"}],
        "constraints": {"fields": [{
          "path": ["$.credentialSubject.pipelineRun.id"],
          "filter": {"const": "https://github.com/<owner>/<repo>/actions/runs/<runId>/attempts/<runAttempt>"}
        }]}
      },
      {
        "id": "roles",
        "schema": [{"uri": "https://chain-of-trust-lab.github.io/contexts/role/v1#RoleCredential"}],
        "constraints": {"fields": [{"path": ["$.credentialSubject.role"], "filter": {"type": "string"}}]}
      }
    ]
  }
}
```

The `provenance` descriptor names the expected type (the deploy gate names `ProvenanceCredential`) and the run. The
`roles` descriptor is optional. Every descriptor needs `constraints.fields`: ACA-Py 1.6.2 fails with a 500 when it
answers a descriptor without them, so the controller refuses such a request with a problem report. For the same reason,
its own role request names the organization in a `$.issuer` field.

## Configuration

From the environment:

| Variable | Meaning |
|---|---|
| `ACAPY_ADMIN_URL` | the project agent's admin API (default `http://127.0.0.1:80`) |
| `ACAPY_ADMIN_API_KEY` | its admin API key |
| `WEBHOOK_API_KEY` | the key ACA-Py sends with each webhook: the part after `#` in `ACAPY_WEBHOOK_URL` |
| `LISTEN_ADDRESS` | where webhooks arrive (default `127.0.0.1:8080`) |
| `ORGANIZATION_DID` | the trust anchor: the `did:sov` DID that issues role credentials |
| `PROVENANCE_SCHEMA_URL` | the provenance JSON Schema (default the published provenance/v1 schema) |
| `PASS_INTERVAL` | how often to check without a webhook (default `30s`) |

The agent runs with `ACAPY_WEBHOOK_URL=http://127.0.0.1:8080#<WEBHOOK_API_KEY>`, and with
`ACAPY_AUTO_RESPOND_CREDENTIAL_OFFER`, `ACAPY_AUTO_STORE_CREDENTIAL` and `ACAPY_AUTO_RESPOND_PRESENTATION_REQUEST` set
to `false`. The controller decides nothing until the project agent holds its own Release Custodian role credential
from `ORGANIZATION_DID`. It never logs the keys.

## Build, test and release

```shell
go test ./...
go build .
```

The tests use the signed end-to-end example of the contexts repository (`testdata/`) and a fake ACA-Py admin API.

A release is made by pushing a tag by hand:

```shell
git tag v0.1.0 && git push origin v0.1.0
```

`.github/workflows/release.yml` then builds a static `linux/amd64` binary that comes out byte for byte the same for the
same tag, and publishes it with its sha256 as a GitHub release. `network` pins the version and the sha256. The
workflows run on GitHub-hosted runners only.

## License

Apache License 2.0, see [LICENSE](LICENSE).
