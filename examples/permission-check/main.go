// Command permission-check inspects the API key and reports whether it can do
// what a program needs, so a misconfigured key fails at startup instead of
// during the first write.
//
//	RF_API_KEY=... go run ./examples/permission-check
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
	apiKey := os.Getenv("RF_API_KEY")
	if apiKey == "" {
		log.Fatal("set RF_API_KEY")
	}

	client := regfishapi.NewClient(apiKey)
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	info, err := client.GetTokenInfo(ctx)
	if err != nil {
		log.Fatalf("could not read token info: %v", err)
	}

	fmt.Printf("key %s (…%s), customer %d\n", info.KeyID, info.TokenL4, info.CustomerID)
	switch info.Kind() {
	case regfishapi.KeyKindLegacy:
		fmt.Println("kind: legacy — predates RBAC, holds every permission")
	case regfishapi.KeyKindRBAC:
		fmt.Printf("kind: RBAC — granted %v\n", info.Permissions)
	case regfishapi.KeyKindCapability:
		// A scope-bound credential carries no permission list, so permission
		// questions cannot be answered for it. Reading Permissions directly
		// would make it look like a legacy full-access key.
		fmt.Printf("kind: capability-scoped (%s) — limited to a fixed set of operations\n",
			info.ScopeName())
	default:
		fmt.Println("kind: unknown")
	}

	// Name the permissions this program actually needs.
	report, err := client.CheckPermissions(ctx,
		regfishapi.PermissionDNSRead,
		regfishapi.PermissionDNSWrite,
	)
	if err != nil {
		log.Fatalf("permission check failed: %v", err)
	}

	fmt.Println(report)
	if !report.Satisfied() {
		// Gate on Satisfied, not on len(Missing): a scope-bound key has nothing
		// missing and still cannot do the work.
		log.Fatal("this key is not sufficient — fix it before deploying")
	}
	fmt.Println("key looks sufficient (the API remains the only authority)")
}
