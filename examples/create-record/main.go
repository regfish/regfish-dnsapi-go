// Command create-record adds an A record and deletes it again, showing the
// basic create/read/delete cycle and how to read an API error.
//
//	RF_API_KEY=... RF_TEST_DOMAIN=example.com go run ./examples/create-record
package main

import (
	"context"
	"fmt"
	"log"
	"os"
	"time"

	regfishapi "github.com/regfish/regfish-dnsapi-go"
)

func main() {
	apiKey, domain := os.Getenv("RF_API_KEY"), os.Getenv("RF_TEST_DOMAIN")
	if apiKey == "" || domain == "" {
		log.Fatal("set RF_API_KEY and RF_TEST_DOMAIN")
	}

	client := regfishapi.NewClient(apiKey)
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	record, err := client.AddRecord(ctx, regfishapi.Record{
		Name: "example-client-demo." + domain + ".",
		Type: regfishapi.RecordTypeA,
		Data: "192.0.2.1",
		TTL:  60,
	})
	if err != nil {
		// The API distinguishes a duplicate from a zone constraint violation,
		// and both from a policy refusal — so branch on the code, not the text.
		switch {
		case regfishapi.ErrorCode(err) == regfishapi.CodeResourceRecordAlreadyExists:
			log.Fatal("that record already exists")
		case regfishapi.IsDomainGuardianBlocked(err):
			log.Fatal("the Domain-Guardian blocked this — confirm it in the dash")
		default:
			log.Fatalf("create failed: %v", err)
		}
	}
	fmt.Printf("created rrid %d: %s %s %s (ttl %d)\n",
		record.ID, record.Name, record.Type, record.Data, record.TTL)

	fetched, err := client.GetRecordByRRID(ctx, record.ID)
	if err != nil {
		log.Fatalf("read failed: %v", err)
	}
	fmt.Printf("read back: %s, active=%t, created at %d\n",
		fetched.Data, fetched.Active, fetched.TSCreated)

	if err := client.DeleteRecordByRRID(ctx, record.ID); err != nil {
		log.Fatalf("delete failed: %v", err)
	}
	fmt.Println("deleted")
}
