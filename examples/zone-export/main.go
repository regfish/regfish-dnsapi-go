// Command zone-export prints a zone summary and writes the BIND export to
// stdout.
//
//	RF_API_KEY=... RF_TEST_DOMAIN=example.com go run ./examples/zone-export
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
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()

	zone, err := client.GetDNSZoneByDomain(ctx, domain)
	if err != nil {
		if regfishapi.IsNotFound(err) {
			// The API answers 404 for another customer's zone too, so that it
			// cannot be used to probe for other tenants' objects.
			log.Fatalf("no zone %q reachable with this key", domain)
		}
		log.Fatalf("read zone: %v", err)
	}

	fmt.Fprintf(os.Stderr, "%s: serial %d, %d records, DNSSEC %s, regfish NS: %t\n",
		zone.Origin, zone.SOA.Serial, zone.RecordCount, zone.DNSSECState,
		zone.UsingRegfishNameservers)
	for recordType, count := range zone.Counts.ByType {
		fmt.Fprintf(os.Stderr, "  %-6s %d\n", recordType, count)
	}

	body, err := client.ExportDNSZoneBindByDomain(ctx, domain)
	if err != nil {
		log.Fatalf("export zone: %v", err)
	}
	os.Stdout.Write(body)
}
