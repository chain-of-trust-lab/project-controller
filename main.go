// Command project-controller is the controller of the project agent, the Release Custodian of the chain of trust. It
// accepts a provenance credential only after checking its issuer's role, its JSON Schema and its link to the run's
// chain, and presents a run's credentials only to the verifier whose role may see them.
//
// Configuration, from the environment:
//
//	ACAPY_ADMIN_URL        the project agent's admin API (default http://127.0.0.1:80)
//	ACAPY_ADMIN_API_KEY    its admin API key
//	WEBHOOK_API_KEY        the key ACA-Py sends with each webhook (the part after # in ACAPY_WEBHOOK_URL)
//	LISTEN_ADDRESS         where webhooks arrive (default 127.0.0.1:8080)
//	ORGANIZATION_DID       the trust anchor: did:sov DID of the organization that issues role credentials
//	PROVENANCE_SCHEMA_URL  the provenance JSON Schema (default the published provenance/v1 schema)
//	PASS_INTERVAL          how often to check without a webhook (default 30s)
package main

import (
	"context"
	"crypto/subtle"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"os"
	"os/signal"
	"regexp"
	"strings"
	"syscall"
	"time"

	"github.com/santhosh-tekuri/jsonschema/v6"
)

const defaultSchemaURL = contextBase + "/provenance/v1.schema.json"

var didPattern = regexp.MustCompile(`^did:sov:[1-9A-HJ-NP-Za-km-z]{21,22}$`)

// version is set at build time (-ldflags "-X main.version=...")
var version = "dev"

func main() {
	log := slog.New(slog.NewJSONHandler(os.Stdout, nil))
	if err := run(log); err != nil {
		log.Error("stopped", "error", err)
		os.Exit(1)
	}
}

func run(log *slog.Logger) error {
	env := func(name, fallback string) string {
		if value := os.Getenv(name); value != "" {
			return value
		}
		return fallback
	}
	adminKey, webhookKey := os.Getenv("ACAPY_ADMIN_API_KEY"), os.Getenv("WEBHOOK_API_KEY")
	if adminKey == "" || webhookKey == "" {
		return errors.New("ACAPY_ADMIN_API_KEY and WEBHOOK_API_KEY must be set")
	}
	organization := os.Getenv("ORGANIZATION_DID")
	if !didPattern.MatchString(organization) {
		return fmt.Errorf("ORGANIZATION_DID must be a did:sov DID, not %q", organization)
	}
	interval, err := time.ParseDuration(env("PASS_INTERVAL", "30s"))
	if err != nil {
		return fmt.Errorf("PASS_INTERVAL: %w", err)
	}

	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()
	schemaURL := env("PROVENANCE_SCHEMA_URL", defaultSchemaURL)
	schema, err := loadSchema(ctx, schemaURL, log)
	if err != nil {
		return err
	}
	c := &controller{
		agent:        newACAPy(strings.TrimSuffix(env("ACAPY_ADMIN_URL", "http://127.0.0.1:80"), "/"), adminKey),
		schema:       schema,
		organization: organization,
		log:          log,
	}

	// a webhook only asks for an early pass: the pass reads everything from the agent itself
	trigger := make(chan struct{}, 1)
	server := &http.Server{Addr: env("LISTEN_ADDRESS", "127.0.0.1:8080"), Handler: webhooks(webhookKey, trigger), ReadHeaderTimeout: 10 * time.Second}
	go func() {
		if err := server.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
			log.Error("webhook server", "error", err)
			stop()
		}
	}()
	log.Info("started", "version", version, "organization", organization, "schema", schemaURL, "listen", server.Addr)

	ticker := time.NewTicker(interval)
	defer ticker.Stop()
	for {
		for {
			err := c.pass(ctx)
			if errors.Is(err, errChanged) {
				continue
			}
			if err != nil {
				log.Error("pass failed", "error", err)
			}
			break
		}
		select {
		case <-ctx.Done():
			shutdown, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer cancel()
			return server.Shutdown(shutdown)
		case <-ticker.C:
		case <-trigger:
		}
	}
}

func webhooks(key string, trigger chan<- struct{}) http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("POST /topic/{topic}/", func(w http.ResponseWriter, r *http.Request) {
		if subtle.ConstantTimeCompare([]byte(r.Header.Get("x-api-key")), []byte(key)) != 1 {
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
		_, _ = io.Copy(io.Discard, io.LimitReader(r.Body, 1<<20))
		select {
		case trigger <- struct{}{}:
		default: // a pass is already due
		}
		w.WriteHeader(http.StatusOK)
	})
	mux.HandleFunc("GET /health", func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(http.StatusOK) })
	return mux
}

// loadSchema downloads the provenance JSON Schema, retrying until it is reachable, so the published schema stays the
// only definition of a valid credential
func loadSchema(ctx context.Context, url string, log *slog.Logger) (*jsonschema.Schema, error) {
	for {
		schema, err := fetchSchema(ctx, url)
		if err == nil {
			return schema, nil
		}
		log.Warn("cannot load the provenance JSON Schema, retrying", "url", url, "error", err)
		select {
		case <-ctx.Done():
			return nil, ctx.Err()
		case <-time.After(30 * time.Second):
		}
	}
}

func fetchSchema(ctx context.Context, url string) (*jsonschema.Schema, error) {
	request, err := http.NewRequestWithContext(ctx, "GET", url, nil)
	if err != nil {
		return nil, err
	}
	response, err := (&http.Client{Timeout: 30 * time.Second}).Do(request)
	if err != nil {
		return nil, err
	}
	defer response.Body.Close()
	if response.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("GET %s: %s", url, response.Status)
	}
	data, err := io.ReadAll(response.Body)
	if err != nil {
		return nil, err
	}
	return compileSchema(url, data)
}

func compileSchema(url string, data []byte) (*jsonschema.Schema, error) {
	var document any
	if err := json.Unmarshal(data, &document); err != nil {
		return nil, err
	}
	compiler := jsonschema.NewCompiler()
	compiler.AssertFormat()
	if err := compiler.AddResource(url, document); err != nil {
		return nil, err
	}
	return compiler.Compile(url)
}
