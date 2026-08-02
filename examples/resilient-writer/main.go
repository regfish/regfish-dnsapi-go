// Command resilient-writer shows the retry loop a long-running process needs.
//
// The trap it avoids: the API reports a Domain-Guardian block as HTTP 500 on
// the DNS record endpoints, with the same error code as a genuinely retryable
// fault. A plain retry-on-5xx loop hammers a decision that cannot succeed until
// a human confirms the change in the regfish dash.
//
//	RF_API_KEY=... RF_TEST_DOMAIN=example.com go run ./examples/resilient-writer
package main

import (
	"context"
	"errors"
	"fmt"
	"log"
	"os"
	"time"

	regfishapi "github.com/regfish/regfish-dnsapi-go"
)

const maxAttempts = 5

func main() {
	apiKey, domain := os.Getenv("RF_API_KEY"), os.Getenv("RF_TEST_DOMAIN")
	if apiKey == "" || domain == "" {
		log.Fatal("set RF_API_KEY and RF_TEST_DOMAIN")
	}

	client := regfishapi.NewClient(apiKey)
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()

	record := regfishapi.Record{
		Name: "example-retry-demo." + domain + ".",
		Type: regfishapi.RecordTypeTXT,
		Data: "resilient-writer example",
		TTL:  60,
	}

	created, err := withRetry(ctx, func() (regfishapi.Record, error) {
		return client.AddRecord(ctx, record)
	})
	if err != nil {
		explain(err)
		os.Exit(1)
	}
	fmt.Printf("created rrid %d\n", created.ID)

	if err := client.DeleteRecordByRRID(ctx, created.ID); err != nil {
		log.Printf("cleanup failed, remove rrid %d by hand: %v", created.ID, err)
	}
}

func withRetry(ctx context.Context, call func() (regfishapi.Record, error)) (regfishapi.Record, error) {
	var err error
	for attempt := 0; attempt < maxAttempts; attempt++ {
		var record regfishapi.Record
		record, err = call()
		if err == nil {
			return record, nil
		}

		// IsPermanent is one-directional: true means no retry can clear it,
		// false only means "not known to be permanent". Cap the attempts either
		// way — several policy refusals are permanent but indistinguishable.
		if regfishapi.IsPermanent(err) {
			return regfishapi.Record{}, err
		}

		backoff := time.Duration(1<<attempt) * time.Second
		log.Printf("attempt %d failed, retrying in %s: %v", attempt+1, backoff, err)
		select {
		case <-ctx.Done():
			return regfishapi.Record{}, errors.Join(err, ctx.Err())
		case <-time.After(backoff):
		}
	}
	return regfishapi.Record{}, err
}

// explain turns a refusal into the action a human has to take.
func explain(err error) {
	switch regfishapi.DenialOf(err) {
	case regfishapi.DenialPermission:
		if permission, ok := regfishapi.MissingPermission(err); ok {
			log.Printf("grant %s to this API key in the regfish dash", permission)
			return
		}
		log.Printf("this API key is not permitted to do that: %v", err)
	case regfishapi.DenialScope:
		log.Printf("this is a scope-bound platform credential, not a customer key: %v", err)
	case regfishapi.DenialUnmappedOperation:
		operation, _ := regfishapi.DeniedOperation(err)
		log.Printf("regfish has no permission mapping for %q — report it", operation)
	case regfishapi.DenialGuardian:
		log.Printf("the Domain-Guardian blocked this; confirm it in the dash or exempt this key")
	case regfishapi.DenialQuota:
		log.Printf("a rate limit or daily budget is exhausted: %v", err)
	case regfishapi.DenialUnauthenticated:
		log.Printf("the API key was not accepted")
	default:
		log.Printf("giving up: %v", err)
	}
}
