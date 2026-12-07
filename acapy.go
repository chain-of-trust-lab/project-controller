package main

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"
)

// acapy calls the project agent's admin API
type acapy struct {
	baseURL string
	apiKey  string // never log
	http    *http.Client
}

func newACAPy(baseURL, apiKey string) *acapy {
	return &acapy{baseURL: baseURL, apiKey: apiKey, http: &http.Client{Timeout: 60 * time.Second}}
}

func (a *acapy) call(ctx context.Context, method, path string, body, result any) error {
	var reader io.Reader
	if body != nil {
		data, err := json.Marshal(body)
		if err != nil {
			return err
		}
		reader = bytes.NewReader(data)
	}
	request, err := http.NewRequestWithContext(ctx, method, a.baseURL+path, reader)
	if err != nil {
		return err
	}
	request.Header.Set("X-API-Key", a.apiKey)
	if body != nil {
		request.Header.Set("Content-Type", "application/json")
	}
	response, err := a.http.Do(request)
	if err != nil {
		return fmt.Errorf("%s %s: %w", method, path, err)
	}
	defer response.Body.Close()
	data, err := io.ReadAll(response.Body)
	if err != nil {
		return err
	}
	if response.StatusCode != http.StatusOK {
		return fmt.Errorf("%s %s: %d %s", method, path, response.StatusCode, bytes.TrimSpace(data))
	}
	if result == nil {
		return nil
	}
	return json.Unmarshal(data, result)
}

func (a *acapy) publicDID(ctx context.Context) (string, error) {
	var result struct {
		Result struct {
			DID string `json:"did"`
		} `json:"result"`
	}
	if err := a.call(ctx, "GET", "/wallet/did/public", nil, &result); err != nil {
		return "", err
	}
	if result.Result.DID == "" {
		return "", fmt.Errorf("the agent has no public DID")
	}
	return "did:sov:" + result.Result.DID, nil
}

type connection struct {
	ID             string `json:"connection_id"`
	State          string `json:"state"`
	TheirDID       string `json:"their_did"`
	TheirPublicDID string `json:"their_public_did"`
	CreatedAt      string `json:"created_at"`
}

func (c connection) active() bool { return c.State == "active" || c.State == "completed" }

// sender is the did:sov DID of the agent on the other side of a connection, or "" if it did not connect with one.
//
// ACA-Py sets their_public_did only on the side that requested the connection. When an agent connects to the
// project's public DID with its own public DID, the project's record holds that DID in their_did instead. A peer DID
// there gives "". A role is registered only from a presentation signed by this DID, see registerRole.
func (c connection) sender() string {
	did := c.TheirPublicDID
	if did == "" {
		did = c.TheirDID
	}
	if did != "" && !strings.HasPrefix(did, "did:") {
		did = "did:sov:" + did
	}
	if !didPattern.MatchString(did) {
		return ""
	}
	return did
}

func (a *acapy) connections(ctx context.Context) ([]connection, error) {
	var result struct {
		Results []connection `json:"results"`
	}
	err := a.call(ctx, "GET", "/connections?limit=1000", nil, &result)
	return result.Results, err
}

func (a *acapy) connection(ctx context.Context, id string) (connection, error) {
	var result connection
	err := a.call(ctx, "GET", "/connections/"+url.PathEscape(id), nil, &result)
	return result, err
}

// storedCredential is a W3C credential in the project wallet
type storedCredential struct {
	RecordID string          `json:"record_id"`
	Value    json.RawMessage `json:"cred_value"`
}

func (a *acapy) w3cCredentials(ctx context.Context) ([]storedCredential, error) {
	var result struct {
		Results []storedCredential `json:"results"`
	}
	err := a.call(ctx, "POST", "/credentials/w3c", map[string]any{"max_results": 10000}, &result)
	return result.Results, err
}

func (a *acapy) storeCredential(ctx context.Context, vc json.RawMessage) error {
	return a.call(ctx, "POST", "/vc/credentials/store", map[string]any{"verifiableCredential": vc}, nil)
}

// credentialExchange is an issue-credential v2 record in which the project agent is the holder
type credentialExchange struct {
	ID           string `json:"cred_ex_id"`
	ConnectionID string `json:"connection_id"`
	State        string `json:"state"`
	ByFormat     struct {
		Offer struct {
			LDProof *struct {
				Credential json.RawMessage `json:"credential"`
			} `json:"ld_proof"`
		} `json:"cred_offer"`
		Issue struct {
			LDProof json.RawMessage `json:"ld_proof"`
		} `json:"cred_issue"`
	} `json:"by_format"`
}

func (a *acapy) credentialExchanges(ctx context.Context, state string) ([]credentialExchange, error) {
	var result struct {
		Results []struct {
			Record credentialExchange `json:"cred_ex_record"`
		} `json:"results"`
	}
	err := a.call(ctx, "GET", "/issue-credential-2.0/records?role=holder&limit=1000&state="+url.QueryEscape(state), nil, &result)
	exchanges := make([]credentialExchange, len(result.Results))
	for i, r := range result.Results {
		exchanges[i] = r.Record
	}
	return exchanges, err
}

func (a *acapy) credentialAction(ctx context.Context, id, action string, body any) error {
	if body == nil {
		body = map[string]any{}
	}
	return a.call(ctx, "POST", "/issue-credential-2.0/records/"+url.PathEscape(id)+"/"+action, body, nil)
}

// presentationExchange is a present-proof v2 record, with the project agent as prover or verifier
type presentationExchange struct {
	ID           string `json:"pres_ex_id"`
	ConnectionID string `json:"connection_id"`
	State        string `json:"state"`
	Verified     string `json:"verified"`
	ByFormat     struct {
		Request struct {
			DIF *difRequest `json:"dif"`
		} `json:"pres_request"`
		Presentation struct {
			DIF json.RawMessage `json:"dif"`
		} `json:"pres"`
	} `json:"by_format"`
}

type difRequest struct {
	Options struct {
		Challenge string `json:"challenge"`
		Domain    string `json:"domain"`
	} `json:"options"`
	Definition presentationDefinition `json:"presentation_definition"`
}

type presentationDefinition struct {
	ID          string            `json:"id"`
	Descriptors []inputDescriptor `json:"input_descriptors"`
}

type inputDescriptor struct {
	ID     string `json:"id"`
	Schema []struct {
		URI string `json:"uri"`
	} `json:"schema"`
	Constraints struct {
		Fields []struct {
			Path   []string `json:"path"`
			Filter *struct {
				Const any `json:"const"`
			} `json:"filter"`
		} `json:"fields"`
	} `json:"constraints"`
}

func (a *acapy) presentationExchanges(ctx context.Context, role, state string) ([]presentationExchange, error) {
	var result struct {
		Results []presentationExchange `json:"results"`
	}
	err := a.call(ctx, "GET", "/present-proof-2.0/records?limit=1000&role="+url.QueryEscape(role)+"&state="+url.QueryEscape(state), nil, &result)
	return result.Results, err
}

func (a *acapy) presentationAction(ctx context.Context, id, action string, body any, result any) error {
	if body == nil {
		body = map[string]any{}
	}
	return a.call(ctx, "POST", "/present-proof-2.0/records/"+url.PathEscape(id)+"/"+action, body, result)
}

func (a *acapy) requestPresentation(ctx context.Context, connectionID string, request any) error {
	return a.call(ctx, "POST", "/present-proof-2.0/send-request", map[string]any{
		"connection_id":        connectionID,
		"auto_verify":          false,
		"presentation_request": map[string]any{"dif": request},
	}, nil)
}
