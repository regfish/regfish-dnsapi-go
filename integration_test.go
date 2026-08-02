//go:build integration

// This test talks to the live regfish API and creates, updates and deletes a
// real DNS record. Run it explicitly:
//
//	RF_API_KEY=... RF_TEST_DOMAIN=example.com go test -tags integration -v
//
// Subtests whose permission the key does not hold are skipped rather than
// failed, so running with a least-privilege RBAC key reports honestly instead
// of looking like a library regression.
package regfishapi

import (
	"context"
	"os"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func integrationClient(t *testing.T) (*Client, string) {
	t.Helper()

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

// requirePermission skips the calling test unless the key can be expected to
// hold the permission. A capability-scoped credential reports Undetermined for
// everything, so it skips every permission-gated test — which is the honest
// outcome, since it may call almost nothing.
func requirePermission(t *testing.T, client *Client, permission string) {
	t.Helper()

	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	report, err := client.CheckPermissions(ctx, permission)
	require.NoError(t, err, "read token info")
	if !report.Satisfied() {
		t.Skipf("key cannot be confirmed for %s: %s", permission, report)
	}
}

func TestIntegrationTokenInfo(t *testing.T) {
	client, _ := integrationClient(t)

	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	info, err := client.GetTokenInfo(ctx)
	require.NoError(t, err)
	assert.NotEmpty(t, info.KeyID)
	assert.NotZero(t, info.CustomerID)
	t.Logf("key %s (customer %d), kind %s, permissions: %v",
		info.KeyID, info.CustomerID, info.Kind(), info.Permissions)

	// Whatever the key is, the report must describe it without claiming more
	// than the metadata supports.
	report := info.CheckPermissions(PermissionDNSRead, PermissionDNSWrite, PermissionDomainRead)
	t.Log(report)
	assert.Len(t, append(append(append([]string{}, report.Granted...), report.Missing...), report.Undetermined...), 3,
		"every requested permission must land in exactly one bucket")
}

// A denial from the live API must classify the way the unit tests assert
// against transcribed fixtures — this is the only check that the fixtures still
// match the deployed server.
func TestIntegrationDenialClassification(t *testing.T) {
	client, _ := integrationClient(t)

	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	info, err := client.GetTokenInfo(ctx)
	require.NoError(t, err)

	// Find a permission this key does NOT hold, so the call is guaranteed to be
	// refused. A legacy key holds everything and cannot provoke one.
	probes := []struct {
		permission string
		call       func() error
	}{
		{PermissionDomainRead, func() error { _, err := client.ListDomains(ctx, nil); return err }},
		{PermissionTLSRead, func() error { _, err := client.ListCertificates(ctx); return err }},
		{PermissionHostingRead, func() error { _, err := client.ListHostingPackages(ctx); return err }},
	}
	for _, probe := range probes {
		if info.Permits(probe.permission) != DecisionDenied {
			continue
		}
		err := probe.call()
		require.Error(t, err, "the API must refuse %s", probe.permission)
		assert.True(t, IsPermissionDenied(err), "got %v", err)
		assert.True(t, IsPermanent(err))
		if perm, ok := MissingPermission(err); ok {
			assert.Equal(t, probe.permission, perm)
		} else {
			t.Logf("the API no longer names the permission in its denial: %q", err)
		}
		return
	}
	t.Skip("this key holds every probed permission — cannot provoke a denial")
}

func TestIntegrationRecordLifecycle(t *testing.T) {
	client, domain := integrationClient(t)
	requirePermission(t, client, PermissionDNSWrite)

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
		requirePermission(t, client, PermissionDomainRead)
		list, err := client.ListDomains(ctx, &ListDomainsOptions{PageSize: 10})
		require.NoError(t, err)
		t.Logf("%d domains", list.TotalItems)
	})

	t.Run("GetDomainByName", func(t *testing.T) {
		requirePermission(t, client, PermissionDomainRead)
		details, err := client.GetDomainByName(ctx, domain)
		require.NoError(t, err)
		assert.Equal(t, domain, details.Domain.Domain)
	})

	t.Run("ListDNSZones", func(t *testing.T) {
		requirePermission(t, client, PermissionDNSRead)
		zones, err := client.ListDNSZones(ctx)
		require.NoError(t, err)
		t.Logf("%d zones", len(zones))
	})

	t.Run("GetDNSZoneByDomain", func(t *testing.T) {
		requirePermission(t, client, PermissionDNSRead)
		zone, err := client.GetDNSZoneByDomain(ctx, domain)
		require.NoError(t, err)
		assert.Equal(t, domain, zone.Domain)
	})

	t.Run("GetDNSSECByDomain", func(t *testing.T) {
		requirePermission(t, client, PermissionDNSRead)
		dnssec, err := client.GetDNSSECByDomain(ctx, domain)
		require.NoError(t, err)
		t.Logf("dnssec: %s (mode %s)", dnssec.DNSSECState, dnssec.Mode)
	})

	t.Run("ExportZone", func(t *testing.T) {
		requirePermission(t, client, PermissionDNSRead)
		body, err := client.ExportDNSZoneBindByDomain(ctx, domain)
		require.NoError(t, err)
		assert.NotEmpty(t, body)
	})
}
