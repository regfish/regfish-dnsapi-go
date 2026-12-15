package regfishapi

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// newTestServer spins up a stub API and returns a client pointed at it. The
// handler receives every request so tests can assert on method, path and body.
func newTestServer(t *testing.T, handler http.HandlerFunc) *Client {
	t.Helper()
	srv := httptest.NewServer(handler)
	t.Cleanup(srv.Close)
	return NewClient("test-key", WithBaseURL(srv.URL))
}

func TestNewClient(t *testing.T) {
	client := NewClient("secret")
	require.NotNil(t, client)
	assert.Equal(t, DefaultBaseURL, client.BaseURL)
	assert.Equal(t, "secret", client.APIKey)
	require.NotNil(t, client.Client)
	assert.NotZero(t, client.Client.Timeout, "default client must not block forever")

	custom := NewClient("secret", WithBaseURL("https://api.regfish.com/"), WithUserAgent("acme/1.0"))
	assert.Equal(t, "https://api.regfish.com", custom.BaseURL)
	assert.Equal(t, "acme/1.0", custom.userAgent)
}

func TestRequestSendsAuthAndUserAgent(t *testing.T) {
	var gotKey, gotUA, gotAccept, gotContentType string
	client := newTestServer(t, func(w http.ResponseWriter, r *http.Request) {
		gotKey = r.Header.Get("x-api-key")
		gotUA = r.Header.Get("User-Agent")
		gotAccept = r.Header.Get("Accept")
		gotContentType = r.Header.Get("Content-Type")
		_, _ = io.WriteString(w, `{"success":true,"code":0,"response":{"id":1,"name":"www.example.com.","type":"A","data":"10.0.0.1"}}`)
	})

	_, err := client.GetRecordByRRID(context.Background(), 1)
	require.NoError(t, err)
	assert.Equal(t, "test-key", gotKey)
	assert.Equal(t, DefaultUserAgent, gotUA)
	assert.Equal(t, "application/json", gotAccept)
	assert.Empty(t, gotContentType, "GET requests must not announce a JSON body")
}

func TestGetRecordByRRID(t *testing.T) {
	client := newTestServer(t, func(w http.ResponseWriter, r *http.Request) {
		assert.Equal(t, http.MethodGet, r.Method)
		assert.Equal(t, "/dns/rr/4711", r.URL.Path)
		_, _ = io.WriteString(w, `{"success":true,"code":0,"response":{
			"id":4711,"name":"www.example.com.","type":"A","data":"10.2.3.4","ttl":600,
			"auto":false,"active":true,"ts_created":1700000000,"ts_updated":1700000001}}`)
	})

	rec, err := client.GetRecordByRRID(context.Background(), 4711)
	require.NoError(t, err)
	assert.Equal(t, 4711, rec.ID)
	assert.Equal(t, "www.example.com.", rec.Name)
	assert.Equal(t, RecordTypeA, rec.Type)
	assert.Equal(t, 600, rec.TTL)
	assert.True(t, rec.Active)
	assert.Equal(t, int64(1700000001), rec.TSUpdated)
}

func TestAddRecordOmitsReadOnlyFields(t *testing.T) {
	var payload map[string]any
	client := newTestServer(t, func(w http.ResponseWriter, r *http.Request) {
		assert.Equal(t, http.MethodPost, r.Method)
		assert.Equal(t, "/dns/rr", r.URL.Path)
		assert.Equal(t, "application/json", r.Header.Get("Content-Type"))
		require.NoError(t, json.NewDecoder(r.Body).Decode(&payload))
		_, _ = io.WriteString(w, `{"success":true,"code":0,"response":{"id":1,"name":"mail.example.com.","type":"MX","data":"mx.example.com.","priority":10}}`)
	})

	priority := 10
	rec, err := client.AddRecord(context.Background(), Record{
		Name:     "mail.example.com.",
		Type:     RecordTypeMX,
		Data:     "mx.example.com.",
		Priority: &priority,
		// Read-only fields a caller might carry over from a previous response.
		ID:        99,
		Auto:      true,
		TSCreated: 1700000000,
	})
	require.NoError(t, err)
	assert.Equal(t, 1, rec.ID)

	assert.NotContains(t, payload, "id", "the write payload must not carry an rrid")
	assert.NotContains(t, payload, "auto")
	assert.NotContains(t, payload, "ts_created")
	assert.Equal(t, float64(10), payload["priority"])
	assert.NotContains(t, payload, "ttl", "an unset TTL must be omitted, not sent as 0")
}

func TestAddRecordSendsSRVFields(t *testing.T) {
	var payload map[string]any
	client := newTestServer(t, func(w http.ResponseWriter, r *http.Request) {
		require.NoError(t, json.NewDecoder(r.Body).Decode(&payload))
		_, _ = io.WriteString(w, `{"success":true,"code":0,"response":{"id":7,"name":"_imaps._tcp.example.com.","type":"SRV","priority":0,"weight":0,"port":993,"data":"mail.example.com.","ttl":600}}`)
	})

	// Zero is a valid priority and weight, so both must reach the API rather
	// than being dropped as empty values.
	priority, weight, port := 0, 0, 993
	rec, err := client.AddRecord(context.Background(), Record{
		Name:     "_imaps._tcp.example.com.",
		Type:     RecordTypeSRV,
		Data:     "mail.example.com.",
		Priority: &priority,
		Weight:   &weight,
		Port:     &port,
	})
	require.NoError(t, err)

	assert.Equal(t, float64(0), payload["priority"])
	assert.Equal(t, float64(0), payload["weight"])
	assert.Equal(t, float64(993), payload["port"])
	assert.NotContains(t, payload, "usage", "TLSA fields must be omitted for other types")

	require.NotNil(t, rec.Weight)
	require.NotNil(t, rec.Port)
	assert.Equal(t, 0, *rec.Weight)
	assert.Equal(t, 993, *rec.Port)
}

func TestAddRecordSendsTLSAFields(t *testing.T) {
	var payload map[string]any
	client := newTestServer(t, func(w http.ResponseWriter, r *http.Request) {
		require.NoError(t, json.NewDecoder(r.Body).Decode(&payload))
		_, _ = io.WriteString(w, `{"success":true,"code":0,"response":{"id":8,"name":"_25._tcp.mail.example.com.","type":"TLSA","usage":3,"selector":1,"matching_type":1,"data":"aa"}}`)
	})

	usage, selector, matchingType := 3, 1, 1
	rec, err := client.AddRecord(context.Background(), Record{
		Name:         "_25._tcp.mail.example.com.",
		Type:         RecordTypeTLSA,
		Data:         "aa",
		Usage:        &usage,
		Selector:     &selector,
		MatchingType: &matchingType,
	})
	require.NoError(t, err)

	assert.Equal(t, float64(3), payload["usage"])
	assert.Equal(t, float64(1), payload["selector"])
	assert.Equal(t, float64(1), payload["matching_type"])
	assert.NotContains(t, payload, "weight", "SRV fields must be omitted for other types")

	require.NotNil(t, rec.MatchingType)
	assert.Equal(t, 1, *rec.MatchingType)
}

func TestListRecordsByDomainEscapesPath(t *testing.T) {
	var gotPath string
	client := newTestServer(t, func(w http.ResponseWriter, r *http.Request) {
		gotPath = r.URL.EscapedPath()
		_, _ = io.WriteString(w, `{"success":true,"code":0,"response":[{"id":1,"name":"example.com.","type":"A","data":"10.0.0.1"}]}`)
	})

	records, err := client.ListRecordsByDomain(context.Background(), "../../etc/passwd")
	require.NoError(t, err)
	require.Len(t, records, 1)
	assert.Equal(t, "/dns/..%2F..%2Fetc%2Fpasswd/rr", gotPath, "path segments must be escaped")
}

func TestAPIErrorCarriesEnvelope(t *testing.T) {
	client := newTestServer(t, func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusExpectationFailed)
		_, _ = io.WriteString(w, `{"success":false,"code":15003,"error":"Record already exists (please use the UI to manage RR load balancers)"}`)
	})

	_, err := client.AddRecord(context.Background(), Record{Name: "www.example.com.", Type: RecordTypeA, Data: "10.0.0.1"})
	require.Error(t, err)

	var apiErr *APIError
	require.ErrorAs(t, err, &apiErr)
	assert.Equal(t, http.StatusExpectationFailed, apiErr.StatusCode)
	assert.Equal(t, CodeResourceRecordAlreadyExists, apiErr.Code)
	assert.Contains(t, apiErr.Detail, "Record already exists")
	assert.Contains(t, err.Error(), "15003")

	assert.Equal(t, CodeResourceRecordAlreadyExists, ErrorCode(err))
	assert.Equal(t, http.StatusExpectationFailed, StatusCode(err))
	assert.False(t, IsNotFound(err))
}

func TestAPIErrorHelpers(t *testing.T) {
	for _, tc := range []struct {
		status int
		check  func(error) bool
	}{
		{http.StatusNotFound, IsNotFound},
		{http.StatusUnauthorized, IsUnauthorized},
		{http.StatusForbidden, IsForbidden},
		{http.StatusTooManyRequests, IsRateLimited},
	} {
		client := newTestServer(t, func(w http.ResponseWriter, r *http.Request) {
			w.WriteHeader(tc.status)
			_, _ = io.WriteString(w, `{"success":false,"message":"nope"}`)
		})
		_, err := client.GetRecordByRRID(context.Background(), 1)
		require.Error(t, err)
		assert.True(t, tc.check(err), "helper must match status %d", tc.status)
	}
}

func TestNonJSONErrorBodyIsPreserved(t *testing.T) {
	client := newTestServer(t, func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusBadGateway)
		_, _ = io.WriteString(w, "<html>gateway down</html>")
	})

	_, err := client.ListDNSZones(context.Background())
	var apiErr *APIError
	require.ErrorAs(t, err, &apiErr)
	assert.Equal(t, http.StatusBadGateway, apiErr.StatusCode)
	assert.Contains(t, string(apiErr.Body), "gateway down")
}

func TestDeleteRecordByRRID(t *testing.T) {
	client := newTestServer(t, func(w http.ResponseWriter, r *http.Request) {
		assert.Equal(t, http.MethodDelete, r.Method)
		assert.Equal(t, "/dns/rr/7", r.URL.Path)
		body, _ := io.ReadAll(r.Body)
		assert.Empty(t, body, "DELETE must not send a body")
		_, _ = io.WriteString(w, `{"success":true,"code":0,"error":"Record successfully deleted"}`)
	})

	// The API reports the deletion in the "error" field on success; that must
	// not be mistaken for a failure.
	require.NoError(t, client.DeleteRecordByRRID(context.Background(), 7))
}

func TestListDomainsQuery(t *testing.T) {
	var gotQuery string
	client := newTestServer(t, func(w http.ResponseWriter, r *http.Request) {
		gotQuery = r.URL.RawQuery
		_, _ = io.WriteString(w, `{"success":true,"code":0,"response":{"domains":[{"domain":"example.com"}],"total_items":1,"total_pages":1,"page":1,"page_size":25}}`)
	})

	list, err := client.ListDomains(context.Background(), &ListDomainsOptions{
		Search:    "example",
		Filters:   []string{DomainFilterCancelled, DomainFilterDNSSECInactive},
		SortBy:    DomainSortByExpiresAt,
		SortOrder: SortDesc,
		Page:      1,
		PageSize:  25,
	})
	require.NoError(t, err)
	require.Len(t, list.Domains, 1)
	assert.Equal(t, "example.com", list.Domains[0].Domain)

	q, err := url.ParseQuery(gotQuery)
	require.NoError(t, err)
	assert.Equal(t, "example", q.Get("search"))
	assert.Equal(t, "cancelled,dnssec-inactive", q.Get("filter"))
	assert.Equal(t, "expires_at", q.Get("sortBy"))
	assert.Equal(t, "desc", q.Get("sortOrder"))
	assert.Equal(t, "25", q.Get("pageSize"))
}

func TestListDomainsNilOptions(t *testing.T) {
	client := newTestServer(t, func(w http.ResponseWriter, r *http.Request) {
		assert.Empty(t, r.URL.RawQuery)
		_, _ = io.WriteString(w, `{"success":true,"code":0,"response":{"domains":[]}}`)
	})
	_, err := client.ListDomains(context.Background(), nil)
	require.NoError(t, err)
}

func TestPutNameserversSendsExplicitNull(t *testing.T) {
	var raw map[string]json.RawMessage
	client := newTestServer(t, func(w http.ResponseWriter, r *http.Request) {
		assert.Equal(t, http.MethodPut, r.Method)
		require.NoError(t, json.NewDecoder(r.Body).Decode(&raw))
		_, _ = io.WriteString(w, `{"success":true,"code":0,"response":{"domain":"example.com","mode":"standard","current":["ns1.regfish.de"],"vanity_set_id":null,"vanity_sets":[]}}`)
	})

	ns, err := client.PutNameserversByDomain(context.Background(), "example.com", nil)
	require.NoError(t, err)
	assert.Equal(t, NameserverModeStandard, ns.Mode)
	assert.Nil(t, ns.VanitySetID)
	assert.Equal(t, "null", string(raw["vanity_set_id"]), "reverting to standard NS requires an explicit null")
}

func TestGetDNSZoneByDomainFlattensSummary(t *testing.T) {
	client := newTestServer(t, func(w http.ResponseWriter, r *http.Request) {
		assert.Equal(t, "/dns/zones/example.com", r.URL.Path)
		_, _ = io.WriteString(w, `{"success":true,"code":0,"response":{
			"domain":"example.com","origin":"example.com.","active":true,"signed":true,
			"using_regfish_nameservers":true,"delegation_nameservers":[{"host":"ns1.regfish.de.","ipv4":null}],
			"soa":{"primary_nameserver":"ns1.regfish.de.","mailbox":"hostmaster.regfish.de.","serial":2026080101,
			"refresh":10800,"retry":3600,"expire":604800,"minimum":3600,"ttl":3600},
			"record_count":2,"dnssec_state":"active",
			"counts":{"records_total":2,"records_active":2,"records_auto":1,"records_manual":1,"by_type":{"A":1,"NS":1}},
			"dnssec":{"configured":true,"dnssec_state":"active","mode":"regfish"},
			"records":[
				{"id":1,"name":"example.com.","type":"A","data":"10.0.0.1","ttl":600,"auto":false,"active":true,"ts_created":1,"ts_updated":2},
				{"id":2,"name":"_sip._tcp.example.com.","type":"SRV","data":"sip.example.com.","priority":10,"weight":5,"port":5060,"ttl":600,"auto":false,"active":true,"ts_created":1,"ts_updated":2},
				{"id":3,"name":"_443._tcp.www.example.com.","type":"TLSA","data":"ab12","usage":3,"selector":1,"matching_type":1,"ttl":600,"auto":false,"active":true,"ts_created":1,"ts_updated":2}]}}`)
	})

	zone, err := client.GetDNSZoneByDomain(context.Background(), "example.com")
	require.NoError(t, err)
	assert.Equal(t, "example.com", zone.Domain)
	assert.Equal(t, int64(2026080101), zone.SOA.Serial)
	assert.Equal(t, DNSSECDisplayActive, zone.DNSSECState)
	assert.Equal(t, DNSSECModeRegfish, zone.DNSSEC.Mode)
	assert.Equal(t, 1, zone.Counts.ByType["A"])
	require.Len(t, zone.Records, 3)
	// The API names the apex fully qualified, not "@".
	assert.Equal(t, "example.com.", zone.Records[0].Name)

	srv := zone.Records[1]
	require.NotNil(t, srv.Priority)
	require.NotNil(t, srv.Weight)
	require.NotNil(t, srv.Port)
	assert.Equal(t, []int{10, 5, 5060}, []int{*srv.Priority, *srv.Weight, *srv.Port})
	assert.Equal(t, "sip.example.com.", srv.Data)

	tlsa := zone.Records[2]
	require.NotNil(t, tlsa.Usage)
	require.NotNil(t, tlsa.Selector)
	require.NotNil(t, tlsa.MatchingType)
	assert.Equal(t, []int{3, 1, 1}, []int{*tlsa.Usage, *tlsa.Selector, *tlsa.MatchingType})
}

func TestExportZoneReturnsRawBody(t *testing.T) {
	client := newTestServer(t, func(w http.ResponseWriter, r *http.Request) {
		assert.Equal(t, "/dns/zones/example.com/export", r.URL.Path)
		w.Header().Set("Content-Type", "text/plain")
		_, _ = io.WriteString(w, "$ORIGIN example.com.\n")
	})

	body, err := client.ExportDNSZoneBindByDomain(context.Background(), "example.com")
	require.NoError(t, err)
	assert.Contains(t, string(body), "$ORIGIN example.com.")
}

func TestDownloadCertificateMetadata(t *testing.T) {
	client := newTestServer(t, func(w http.ResponseWriter, r *http.Request) {
		assert.Equal(t, "/tls/certificate/7K9QW3M2ZT8HJ/download/pem", r.URL.Path)
		w.Header().Set("Content-Type", "text/plain")
		w.Header().Set("Content-Disposition", `attachment; filename="example.com.pem"`)
		_, _ = io.WriteString(w, "-----BEGIN CERTIFICATE-----\n")
	})

	dl, err := client.DownloadCertificate(context.Background(), "7K9QW3M2ZT8HJ", TLSDownloadFormatPEM)
	require.NoError(t, err)
	assert.Equal(t, "example.com.pem", dl.Filename)
	assert.Equal(t, "text/plain", dl.ContentType)
	assert.Contains(t, string(dl.Body), "BEGIN CERTIFICATE")
}

func TestOptionalTLSBodyIsOmitted(t *testing.T) {
	var hadBody bool
	client := newTestServer(t, func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		hadBody = len(body) > 0
		_, _ = io.WriteString(w, `{"success":true,"code":0,"response":{"id":"7K9QW3M2ZT8HJ","status":"cancelled"}}`)
	})

	cert, err := client.CancelCertificate(context.Background(), "7K9QW3M2ZT8HJ", nil)
	require.NoError(t, err)
	assert.Equal(t, TLSStatusCancelled, cert.Status)
	assert.False(t, hadBody, "a nil request must not serialize to JSON null")
}

func TestTokenInfoPermissions(t *testing.T) {
	client := newTestServer(t, func(w http.ResponseWriter, r *http.Request) {
		assert.Equal(t, "/meta/token", r.URL.Path)
		_, _ = io.WriteString(w, `{"success":true,"code":0,"response":{"key_id":"abc","token_l4":"7f2a","permissions":["dns:read"],"scope":null,"customer_id":42}}`)
	})

	info, err := client.GetTokenInfo(context.Background())
	require.NoError(t, err)
	assert.Equal(t, 42, info.CustomerID)
	assert.True(t, info.HasPermission(PermissionDNSRead))
	assert.False(t, info.HasPermission(PermissionDNSWrite))

	legacy := TokenInfo{Permissions: nil}
	assert.True(t, legacy.HasPermission(PermissionTLSWrite), "legacy keys have full access")
}

func TestContextCancellation(t *testing.T) {
	client := newTestServer(t, func(w http.ResponseWriter, r *http.Request) {
		<-r.Context().Done()
	})

	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	_, err := client.ListDNSZones(ctx)
	assert.ErrorIs(t, err, context.Canceled)
}

func TestSuccessFalseOnHTTP200IsAnError(t *testing.T) {
	client := newTestServer(t, func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.WriteString(w, `{"success":false,"code":1,"error":"Blocked by Domain Guardian"}`)
	})

	_, err := client.GetRecordByRRID(context.Background(), 1)
	require.Error(t, err)
	assert.Equal(t, CodeFailed, ErrorCode(err))
}

// A success envelope without the record must not come back as a record: its
// empty type and data would act as wildcards in a later delete.
func TestSuccessWithoutRecordIsAnError(t *testing.T) {
	bodies := map[string]string{
		"no response member": `{"success":true}`,
		"null response":      `{"success":true,"code":0,"response":null}`,
		"empty object":       `{"success":true,"code":0,"response":{}}`,
		"record without id":  `{"success":true,"code":0,"response":{"name":"www.example.com.","type":"A","data":"10.0.0.1"}}`,
	}
	record := Record{Name: "www.example.com.", Type: RecordTypeA, Data: "10.0.0.1"}
	calls := map[string]func(*Client) (Record, error){
		"GetRecordByRRID":   func(c *Client) (Record, error) { return c.GetRecordByRRID(context.Background(), 1) },
		"AddRecord":         func(c *Client) (Record, error) { return c.AddRecord(context.Background(), record) },
		"PatchRecord":       func(c *Client) (Record, error) { return c.PatchRecord(context.Background(), record) },
		"PatchRecordByRRID": func(c *Client) (Record, error) { return c.PatchRecordByRRID(context.Background(), 1, record) },
	}

	for bodyName, body := range bodies {
		for callName, call := range calls {
			body, call := body, call
			t.Run(callName+"/"+bodyName, func(t *testing.T) {
				client := newTestServer(t, func(w http.ResponseWriter, r *http.Request) {
					_, _ = io.WriteString(w, body)
				})
				rec, err := call(client)
				require.ErrorIs(t, err, ErrIncompleteResponse)
				assert.Equal(t, Record{}, rec)
			})
		}
	}
}

// The API key must never follow a redirect to another host.
func TestRedirectIsNotFollowed(t *testing.T) {
	var leakedKey string
	other := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		leakedKey = r.Header.Get("x-api-key")
		_, _ = io.WriteString(w, `{"success":true,"code":0,"response":[]}`)
	}))
	defer other.Close()

	for _, status := range []int{http.StatusMovedPermanently, http.StatusFound, http.StatusTemporaryRedirect, http.StatusPermanentRedirect} {
		status := status
		t.Run(http.StatusText(status), func(t *testing.T) {
			leakedKey = ""
			client := newTestServer(t, func(w http.ResponseWriter, r *http.Request) {
				http.Redirect(w, r, other.URL+r.URL.Path, status)
			})

			_, err := client.ListDNSZones(context.Background())
			require.Error(t, err)
			assert.Equal(t, status, StatusCode(err))
			assert.Empty(t, leakedKey, "the redirect target must not be contacted")
		})
	}
}

// The default HTTP client and a nil client get the same protection.
func TestRedirectIsNotFollowedWithoutOwnClient(t *testing.T) {
	contacted := false
	other := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		contacted = true
	}))
	defer other.Close()
	origin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, other.URL, http.StatusFound)
	}))
	defer origin.Close()

	clients := map[string]*Client{
		"nil client":       {BaseURL: origin.URL, APIKey: "test-key"},
		"plain own client": NewClient("test-key", WithBaseURL(origin.URL), WithHTTPClient(&http.Client{})),
	}
	for name, client := range clients {
		client := client
		t.Run(name, func(t *testing.T) {
			_, err := client.ListDNSZones(context.Background())
			require.Error(t, err)
			assert.Equal(t, http.StatusFound, StatusCode(err))
		})
	}
	assert.False(t, contacted)
	assert.Nil(t, http.DefaultClient.CheckRedirect, "the shared default client must stay untouched")
}

// A caller that sets a redirect policy of its own keeps it.
func TestOwnRedirectPolicyIsKept(t *testing.T) {
	other := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.WriteString(w, `{"success":true,"code":0,"response":[]}`)
	}))
	defer other.Close()
	origin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, other.URL+r.URL.Path, http.StatusFound)
	}))
	defer origin.Close()

	followed := 0
	own := &http.Client{CheckRedirect: func(*http.Request, []*http.Request) error {
		followed++
		return nil
	}}
	client := NewClient("test-key", WithBaseURL(origin.URL), WithHTTPClient(own))

	_, err := client.ListDNSZones(context.Background())
	require.NoError(t, err)
	assert.Equal(t, 1, followed)
}

func TestResponseBodyIsCapped(t *testing.T) {
	previous := maxResponseBytes
	maxResponseBytes = 64
	t.Cleanup(func() { maxResponseBytes = previous })

	padding := make([]byte, 200)
	for i := range padding {
		padding[i] = ' '
	}
	client := newTestServer(t, func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write(padding)
		_, _ = io.WriteString(w, `{"success":true,"code":0,"response":[]}`)
	})

	_, err := client.ListDNSZones(context.Background())
	require.ErrorIs(t, err, ErrResponseTooLarge)

	// An answer at the cap is still read in full.
	exact := `{"success":true,"code":0,"response":[]}`
	maxResponseBytes = int64(len(exact))
	client = newTestServer(t, func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.WriteString(w, exact)
	})
	_, err = client.ListDNSZones(context.Background())
	require.NoError(t, err)
}

func TestAccountLockIsNotAMissingPermission(t *testing.T) {
	client := newTestServer(t, func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusForbidden)
		_, _ = io.WriteString(w, `{"success":false,"code":21001,"error":"Account locked: write access is suspended.","message":"Account locked: write access is suspended."}`)
	})

	_, err := client.AddRecord(context.Background(), Record{Name: "www.example.com.", Type: RecordTypeA, Data: "10.0.0.1"})
	require.Error(t, err)
	assert.Equal(t, DenialAccountLocked, DenialOf(err))
	assert.Equal(t, "account-locked", DenialOf(err).String())
	assert.False(t, IsPermissionDenied(err), "a locked account is no missing permission")
	assert.True(t, IsPermanent(err))
	assert.False(t, IsRetryable(err))
	_, named := MissingPermission(err)
	assert.False(t, named)
}

// Blocked access refuses reads as well, and no permission lifts it.
func TestAccessBlockedIsItsOwnDenial(t *testing.T) {
	client := newTestServer(t, func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusForbidden)
		_, _ = io.WriteString(w, `{"success":false,"code":21002,"error":"Access suspended. Please contact support.","message":"Access suspended. Please contact support."}`)
	})

	_, err := client.ListDNSZones(context.Background())
	require.Error(t, err)
	assert.Equal(t, CodeCustomerAccessBlocked, ErrorCode(err))
	assert.Equal(t, DenialAccessBlocked, DenialOf(err))
	assert.Equal(t, "access-blocked", DenialOf(err).String())
	assert.False(t, IsPermissionDenied(err), "blocked access is no missing permission")
	assert.True(t, IsPermanent(err))
	assert.False(t, IsRetryable(err))
}

func TestQuotaCodeDecidesWhateverTheStatus(t *testing.T) {
	client := newTestServer(t, func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusInternalServerError)
		_, _ = io.WriteString(w, `{"success":false,"code":16011,"error":"Daily certificate order limit reached."}`)
	})

	_, err := client.CreateCertificate(context.Background(), TLSCertificateRequest{SKU: "x", CommonName: "example.com"})
	require.Error(t, err)
	assert.Equal(t, DenialQuota, DenialOf(err))
	assert.False(t, IsPermanent(err))
	assert.False(t, IsRetryable(err), "a daily budget cannot be cleared by a retry")
}

func TestRetryAfter(t *testing.T) {
	cases := map[string]struct {
		header string
		want   time.Duration
		ok     bool
	}{
		"seconds":  {"30", 30 * time.Second, true},
		"absent":   {"", 0, false},
		"garbage":  {"soon", 0, false},
		"negative": {"-5", 0, false},
	}
	for name, tc := range cases {
		tc := tc
		t.Run(name, func(t *testing.T) {
			client := newTestServer(t, func(w http.ResponseWriter, r *http.Request) {
				if tc.header != "" {
					w.Header().Set("Retry-After", tc.header)
				}
				w.WriteHeader(http.StatusTooManyRequests)
				_, _ = io.WriteString(w, `{"success":false,"code":1,"error":"Too many failed sign-ins"}`)
			})
			_, err := client.ListDNSZones(context.Background())
			wait, ok := RetryAfter(err)
			assert.Equal(t, tc.ok, ok)
			assert.Equal(t, tc.want, wait)
			assert.True(t, IsRetryable(err))
		})
	}

	t.Run("http date", func(t *testing.T) {
		client := newTestServer(t, func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Retry-After", time.Now().Add(time.Hour).UTC().Format(http.TimeFormat))
			w.WriteHeader(http.StatusTooManyRequests)
		})
		_, err := client.ListDNSZones(context.Background())
		wait, ok := RetryAfter(err)
		require.True(t, ok)
		assert.Greater(t, wait, 58*time.Minute)
	})
}

func TestIsRetryable(t *testing.T) {
	cases := []struct {
		name   string
		status int
		body   string
		want   bool
	}{
		{"bad request", http.StatusBadRequest, `{"success":false,"code":14001,"error":"invalid"}`, false},
		{"not found", http.StatusNotFound, `{"success":false,"code":15001,"error":"not found"}`, false},
		{"conflict", http.StatusConflict, `{"success":false,"code":18003,"error":"not allowed"}`, false},
		{"already exists", http.StatusExpectationFailed, `{"success":false,"code":15003,"error":"Record already exists"}`, false},
		{"missing permission", http.StatusForbidden, `{"success":false,"message":"API key lacks permission 'dns:write'."}`, false},
		{"server fault", http.StatusInternalServerError, `{"success":false,"code":1,"error":"Could not save record"}`, true},
		{"domain guardian, API 1.14.0", http.StatusForbidden, `{"success":false,"code":18002,"error":"Blocked by Domain Guardian: confirm in the dash."}`, false},
		{"domain guardian", http.StatusInternalServerError, `{"success":false,"code":1,"error":"Blocked by Domain Guardian: confirm in the dash."}`, false},
		{"bad gateway", http.StatusBadGateway, `<html>proxy</html>`, true},
		{"unavailable", http.StatusServiceUnavailable, ``, true},
		{"gateway timeout", http.StatusGatewayTimeout, ``, true},
		{"daily budget", http.StatusTooManyRequests, `{"success":false,"code":18004,"error":"limit"}`, false},
		{"minute limiter", http.StatusTooManyRequests, `{"success":false,"code":1,"error":"slow down"}`, true},
	}
	for _, tc := range cases {
		tc := tc
		t.Run(tc.name, func(t *testing.T) {
			client := newTestServer(t, func(w http.ResponseWriter, r *http.Request) {
				w.WriteHeader(tc.status)
				_, _ = io.WriteString(w, tc.body)
			})
			_, err := client.ListDNSZones(context.Background())
			require.Error(t, err)
			assert.Equal(t, tc.want, IsRetryable(err))
		})
	}

	t.Run("no answer", func(t *testing.T) {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {}))
		base := srv.URL
		srv.Close()
		_, err := NewClient("k", WithBaseURL(base)).ListDNSZones(context.Background())
		require.Error(t, err)
		assert.True(t, IsRetryable(err))
	})

	t.Run("not an answer problem", func(t *testing.T) {
		assert.False(t, IsRetryable(nil))
		assert.False(t, IsRetryable(context.Canceled))
		assert.False(t, IsRetryable(ErrIncompleteResponse))
		assert.False(t, IsRetryable(ErrInvalidEndpoint))
	})
}

func TestRequestContextRejectsEndpointsWithoutSlash(t *testing.T) {
	contacted := false
	client := newTestServer(t, func(w http.ResponseWriter, r *http.Request) { contacted = true })

	for _, endpoint := range []string{"@other.example/x", ".other.example/x", "dns/zones", ""} {
		_, err := client.RequestContext(context.Background(), http.MethodGet, endpoint, nil, nil)
		require.ErrorIs(t, err, ErrInvalidEndpoint, endpoint)
	}
	assert.False(t, contacted)

	_, err := client.RequestContext(context.Background(), http.MethodGet, "/dns/zones", nil, nil)
	require.NoError(t, err)
	assert.True(t, contacted)
}

func TestFilenameFromContentDisposition(t *testing.T) {
	cases := map[string]string{
		`attachment; filename="certificate-example.com.pem"`: "certificate-example.com.pem",
		`attachment; filename=plain.zip`:                     "plain.zip",
		`attachment; filename="../../etc/passwd"`:            "passwd",
		`attachment; filename="..\\..\\boot.ini"`:            "boot.ini",
		`attachment; filename="/"`:                           "",
		`attachment; filename=".."`:                          "",
		`attachment; filename=""`:                            "",
		`attachment`:                                         "",
		`garbage;;=`:                                         "",
		``:                                                   "",
	}
	for header, want := range cases {
		assert.Equal(t, want, filenameFromContentDisposition(header), header)
	}
}

func TestZeroClientHasTimeoutAndUserAgent(t *testing.T) {
	var gotUA string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotUA = r.Header.Get("User-Agent")
		_, _ = io.WriteString(w, `{"success":true,"code":0,"response":[]}`)
	}))
	defer srv.Close()

	client := &Client{BaseURL: srv.URL, APIKey: "k"}
	_, err := client.ListDNSZones(context.Background())
	require.NoError(t, err)
	assert.Equal(t, DefaultUserAgent, gotUA)
	assert.NotZero(t, client.httpClient().Timeout, "a zero Client must not wait forever")
}

func TestPrintingAClientHidesTheKey(t *testing.T) {
	client := NewClient("kAbC.secret-part-1234")
	for _, out := range []string{
		fmt.Sprintf("%v", client), fmt.Sprintf("%+v", client), fmt.Sprintf("%#v", client),
		fmt.Sprintf("%v", *client), fmt.Sprintf("%+v", *client), fmt.Sprint(client),
	} {
		assert.NotContains(t, out, "secret-part", out)
		assert.Contains(t, out, "1234", out)
	}
}

func TestTokenInfoKindAndAudience(t *testing.T) {
	info, err := ParseTokenInfo([]byte(`{"key_id":"k","token_l4":"abcd","permissions":["dns:read"],"scope":null,"customer_id":7,"token_kind":"oauth","audience":"https://mcp.example"}`))
	require.NoError(t, err)
	assert.Equal(t, TokenKindOAuth, info.TokenKind)
	require.NotNil(t, info.Audience)
	assert.Equal(t, "https://mcp.example", *info.Audience)

	info, err = ParseTokenInfo([]byte(`{"key_id":"k","token_l4":"abcd","permissions":null,"scope":null,"customer_id":7,"token_kind":"api_key","audience":null}`))
	require.NoError(t, err)
	assert.Equal(t, TokenKindAPIKey, info.TokenKind)
	assert.Nil(t, info.Audience)
}
