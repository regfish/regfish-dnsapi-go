//go:build integration

// This test talks to the live regfish API and creates, updates and deletes a
// real DNS record. Run it explicitly:
//
//	RF_API_KEY=... RF_TEST_DOMAIN=example.com go test -tags integration -v
//
// RF_API_KEY may also come from a .env file in this directory.
package regfishapi

import (
	"context"
	"os"
	"testing"
	"time"

	"github.com/joho/godotenv"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func integrationClient(t *testing.T) (*Client, string) {
	t.Helper()

	// A missing .env is fine as long as the variables come from the
	// environment.
	_ = godotenv.Load(".env")

	apiKey := os.Getenv("RF_API_KEY")
	if apiKey == "" {
		t.Skip("RF_API_KEY not set")
	}
	domain := os.Getenv("RF_TEST_DOMAIN")
	if domain == "" {
		t.Skip("RF_TEST_DOMAIN not set")
	}

	opts := []Option{}
	if baseURL := os.Getenv("RF_API_BASE_URL"); baseURL != "" {
		opts = append(opts, WithBaseURL(baseURL))
	}
	return NewClient(apiKey, opts...), domain
}

func TestIntegrationTokenInfo(t *testing.T) {
	client, _ := integrationClient(t)

	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	info, err := client.GetTokenInfo(ctx)
	require.NoError(t, err)
	assert.NotEmpty(t, info.KeyID)
	assert.NotZero(t, info.CustomerID)
	t.Logf("key %s (customer %d), permissions: %v", info.KeyID, info.CustomerID, info.Permissions)
}

func TestIntegrationRecordLifecycle(t *testing.T) {
	client, domain := integrationClient(t)

	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()

	name := "go-client-test1." + domain + "."

	created, err := client.AddRecord(ctx, Record{
		Name: name,
		Type: RecordTypeA,
		Data: "10.2.3.4",
		TTL:  60,
	})
	require.NoError(t, err, "create record")
	require.NotZero(t, created.ID)

	// Clean up even if an assertion below fails, so a broken run does not
	// leave records behind.
	t.Cleanup(func() {
		cleanupCtx, cleanupCancel := context.WithTimeout(context.Background(), 30*time.Second)
		defer cleanupCancel()
		if err := client.DeleteRecordByRRID(cleanupCtx, created.ID); err != nil && !IsNotFound(err) {
			t.Errorf("cleanup of record %d failed: %v", created.ID, err)
		}
	})

	fetched, err := client.GetRecordByRRID(ctx, created.ID)
	require.NoError(t, err, "read record")
	assert.Equal(t, "10.2.3.4", fetched.Data)

	updated, err := client.PatchRecordByRRID(ctx, created.ID, Record{
		Name: name,
		Type: RecordTypeA,
		Data: "10.2.3.5",
		TTL:  61,
	})
	require.NoError(t, err, "update record")
	assert.Equal(t, "10.2.3.5", updated.Data)
	assert.Equal(t, 61, updated.TTL)

	records, err := client.ListRecordsByDomain(ctx, domain)
	require.NoError(t, err, "list records")
	assert.NotEmpty(t, records)
}

func TestIntegrationReadOnlyEndpoints(t *testing.T) {
	client, domain := integrationClient(t)

	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()

	t.Run("ListDomains", func(t *testing.T) {
		list, err := client.ListDomains(ctx, &ListDomainsOptions{PageSize: 10})
		require.NoError(t, err)
		t.Logf("%d domains", list.TotalItems)
	})

	t.Run("GetDomainByName", func(t *testing.T) {
		details, err := client.GetDomainByName(ctx, domain)
		require.NoError(t, err)
		assert.Equal(t, domain, details.Domain.Domain)
	})

	t.Run("ListDNSZones", func(t *testing.T) {
		zones, err := client.ListDNSZones(ctx)
		require.NoError(t, err)
		t.Logf("%d zones", len(zones))
	})

	t.Run("GetDNSZoneByDomain", func(t *testing.T) {
		zone, err := client.GetDNSZoneByDomain(ctx, domain)
		require.NoError(t, err)
		assert.Equal(t, domain, zone.Domain)
	})

	t.Run("GetDNSSECByDomain", func(t *testing.T) {
		dnssec, err := client.GetDNSSECByDomain(ctx, domain)
		require.NoError(t, err)
		t.Logf("dnssec: %s (mode %s)", dnssec.DNSSECState, dnssec.Mode)
	})

	t.Run("ExportZone", func(t *testing.T) {
		body, err := client.ExportDNSZoneBindByDomain(ctx, domain)
		require.NoError(t, err)
		assert.NotEmpty(t, body)
	})
}
