# project-controller

project-controller is the controller of the project agent. The project agent is the Release Custodian of the chain of
trust in the master thesis "Enhancing Software Supply Chain Security Through Verifiable Identity Chains and
Impersonation Prevention" at TU Berlin.

The project agent runs ACA-Py 1.6.2 and holds every provenance credential of a pipeline run. The agent accepts no
credential and answers no presentation request by itself. The controller makes both decisions. ACA-Py calls the
controller through webhooks, and the controller drives the agent through the admin API on the same machine.

Related repositories:

- [contexts](https://github.com/chain-of-trust-lab/contexts) publishes the contexts the controller checks credentials
  against, [provenance/v1](https://chain-of-trust-lab.github.io/contexts/provenance/v1) and
  [role/v1](https://chain-of-trust-lab.github.io/contexts/role/v1).
- `network` is the private infrastructure repository. It installs a release of the controller.
- `rest-api` is the private pipeline. Its stages talk to the controller.

## What it does

### Registers roles

The controller asks every agent connected with a public DID, except the organization, to present its role credential
with present-proof v2 and DIF. It stores the role credential only if all of these hold:

- ACA-Py verifies the presentation.
- The agent's own DID signed the presentation.
- The organization, `ORGANIZATION_DID`, issued the role credential to that DID.

The bootstrap in `network` answers these requests for the agents.

### Accepts provenance credentials

For each `ProvenanceCredential` offered with issue-credential v2 in the `ld_proof` format, the controller checks the
following, in this order:

1. The credential matches the published provenance JSON Schema.
2. Its `issuer` is the public DID of the agent that sent it.
3. The issuer holds a registered role for the credential's type, and the role's `scope` equals
   `pipelineRun.repository`.
4. The credential is the next step of its run. It follows the run order of provenance/v1. Its `previousCredential`
   names the run's last credential with the right RFC 8785 `credentialDigest`. It has the same `pipelineRun` and the
   same artifact as that credential. A build credential instead names the previous artifact in `inputs`.

If every check passes, the controller accepts the credential and stores it once the issuer has signed it. Otherwise it
sends a problem report with the reason, and the issuer sees the exchange abandoned. The controller handles a run's next
offer only after it has stored the previous credential, so each run is one linked chain.

### Presents by role

A verifier receives only the credentials its role needs:

| Verifier's role | Receives | When the run's last credential is |
|---|---|---|
| Builder | SourceCommitted or PackagePublished | that credential |
| Tester | PackageBuilt or ImageBuilt | that credential |
| Publisher | PackageTested or ImageTested | that credential |
| Release Approver | ImagePublished | ImagePublished |
| Deploy Gate | the whole chain | ImageApproved |

Every other request gets a problem report. The presentation also holds the role credential of the issuer of each
credential it discloses. The controller signs the presentation with the project agent's DID and the verifier's
challenge.

The controller keeps no state of its own. Every pass reads the wallet and the exchange records, so a restart or a
missed webhook loses nothing. Passes run one at a time, on each webhook and every `PASS_INTERVAL`.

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

The `provenance` descriptor names the expected type and the run. The deploy gate names `ProvenanceCredential` as the
type. The `roles` descriptor is optional.

Every descriptor needs `constraints.fields`. ACA-Py 1.6.2 fails with a 500 when it answers a descriptor without them,
so the controller refuses such a request with a problem report. For the same reason, the controller's own role request
names the organization in a `$.issuer` field.

## Configuration

The controller reads these environment variables:

| Variable | Meaning |
|---|---|
| `ACAPY_ADMIN_URL` | The project agent's admin API. Defaults to `http://127.0.0.1:80`. |
| `ACAPY_ADMIN_API_KEY` | The admin API key |
| `WEBHOOK_API_KEY` | The key ACA-Py sends with each webhook, which is the part after `#` in `ACAPY_WEBHOOK_URL` |
| `LISTEN_ADDRESS` | The address that receives webhooks. Defaults to `127.0.0.1:8080`. |
| `ORGANIZATION_DID` | The trust anchor, which is the `did:sov` DID that issues role credentials |
| `PROVENANCE_SCHEMA_URL` | The provenance JSON Schema. Defaults to the published provenance/v1 schema. |
| `PASS_INTERVAL` | How often the controller checks without a webhook. Defaults to `30s`. |

The agent runs with `ACAPY_WEBHOOK_URL=http://127.0.0.1:8080#<WEBHOOK_API_KEY>`. It also runs with
`ACAPY_AUTO_RESPOND_CREDENTIAL_OFFER`, `ACAPY_AUTO_STORE_CREDENTIAL` and `ACAPY_AUTO_RESPOND_PRESENTATION_REQUEST` set
to `false`. The controller decides nothing until the project agent holds its own Release Custodian role credential from
`ORGANIZATION_DID`. The controller never logs the keys.

## Build, test and release

```shell
go test ./...
go build .
```

The tests use a fake ACA-Py admin API and the signed end-to-end example from the contexts repository, which is copied
in `testdata/`.

To make a release, push a tag by hand:

```shell
git tag v0.1.0 && git push origin v0.1.0
```

`.github/workflows/release.yml` then builds a static `linux/amd64` binary. The same tag always gives a byte-for-byte
identical binary. The workflow publishes the binary with its sha256 as a GitHub release. `network` pins the version
and the sha256. The workflows run only on GitHub-hosted runners.

## License

Apache License 2.0. See [LICENSE](LICENSE).
