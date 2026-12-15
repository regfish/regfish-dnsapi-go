// Command resilient-writer shows the retry loop a long-running process needs.
//
// It avoids three traps. Before API version 1.14.0 a Domain-Guardian block on
// the DNS record endpoints arrived as HTTP 500, so a plain retry-on-5xx loop
// hammers a decision that cannot succeed until a human confirms the change in
// the regfish dash; the library recognises that shape as well. A 4xx other
// than a 429 is a decision about the request and never changes on its own. And a create whose
// answer was lost may have taken effect: repeated, it fails as a duplicate of
// the record the first attempt made.
//
// IsRetryable covers the first two. The third is specific to the operation,
// so the loop below handles it for AddRecord. Never put CreateCertificate in
// such a loop: a repeated order is placed and billed again.
//
//	RF_API_KEY=... RF_TEST_DOMAIN=example.com go run ./examples/resilient-writer
package main

import (
	"context"
	"errors"
	"fmt"
	"log"
	"os"
	"strings"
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

	created, err := addWithRetry(ctx, client, domain, record)
	if err != nil {
		explain(err)
		os.Exit(1)
	}
	fmt.Printf("created rrid %d\n", created.ID)

	if err := client.DeleteRecordByRRID(ctx, created.ID); err != nil {
		log.Printf("cleanup failed, remove rrid %d by hand: %v", created.ID, err)
	}
}

func addWithRetry(ctx context.Context, client *regfishapi.Client, domain string, record regfishapi.Record) (regfishapi.Record, error) {
	var err error
	for attempt := 0; attempt < maxAttempts; attempt++ {
		var created regfishapi.Record
		created, err = client.AddRecord(ctx, record)
		if err == nil {
			return created, nil
		}

		// A duplicate after a retry means an earlier attempt succeeded and
		// only its answer was lost. Look the record up instead of failing.
		if attempt > 0 && regfishapi.ErrorCode(err) == regfishapi.CodeResourceRecordAlreadyExists {
			return findRecord(ctx, client, domain, record)
		}

		// IsRetryable is true only for failures a repetition can clear: no
		// answer, a short-term rate limit, a 5xx that is no Domain-Guardian
		// block. Everything else is final.
		if !regfishapi.IsRetryable(err) {
			return regfishapi.Record{}, err
		}

		backoff := time.Duration(1<<attempt) * time.Second
		if wait, ok := regfishapi.RetryAfter(err); ok {
			backoff = wait
		}
		log.Printf("attempt %d failed, retrying in %s: %v", attempt+1, backoff, err)
		select {
		case <-ctx.Done():
			return regfishapi.Record{}, errors.Join(err, ctx.Err())
		case <-time.After(backoff):
		}
	}
	return regfishapi.Record{}, err
}

// findRecord returns the record of the zone that has the name, type and value
// of want.
func findRecord(ctx context.Context, client *regfishapi.Client, domain string, want regfishapi.Record) (regfishapi.Record, error) {
	records, err := client.ListRecordsByDomain(ctx, domain)
	if err != nil {
		return regfishapi.Record{}, err
	}
	for _, record := range records {
		if strings.EqualFold(record.Name, want.Name) && record.Type == want.Type && record.Data == want.Data {
			return record, nil
		}
	}
	return regfishapi.Record{}, fmt.Errorf("record %s %s reported as existing, but not found", want.Name, want.Type)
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
		log.Printf("this key is bound to a scope, use an ordinary API key: %v", err)
	case regfishapi.DenialUnmappedOperation:
		operation, _ := regfishapi.DeniedOperation(err)
		log.Printf("regfish has no permission mapping for %q; report it", operation)
	case regfishapi.DenialGuardian:
		log.Printf("the Domain-Guardian blocked this; confirm it in the dash or exempt this key")
	case regfishapi.DenialQuota:
		log.Printf("a rate limit or daily budget is exhausted: %v", err)
	case regfishapi.DenialAccessBlocked:
		log.Print("access to the account is blocked; contact regfish support")
	case regfishapi.DenialAccountLocked:
		log.Printf("the regfish account is locked for changes; contact regfish support")
	case regfishapi.DenialUnauthenticated:
		log.Printf("the API key was not accepted")
	default:
		log.Printf("giving up: %v", err)
	}
}
