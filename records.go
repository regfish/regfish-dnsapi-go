package regfishapi

import (
	"context"
	"fmt"
)

// Record type constants accepted by the API.
const (
	RecordTypeA     = "A"
	RecordTypeAAAA  = "AAAA"
	RecordTypeCNAME = "CNAME"
	RecordTypeCAA   = "CAA"
	RecordTypeALIAS = "ALIAS"
	RecordTypeTXT   = "TXT"
	RecordTypeMX    = "MX"
	RecordTypeSRV   = "SRV"
	RecordTypeTLSA  = "TLSA"
)

// Record represents a DNS record with common fields.
//
// Name is fully qualified and ends with a period ("www.example.com.", the
// apex as "example.com."). AddRecord and PatchRecord require that form, because
// the API finds the zone from the name. Responses return every name in it, the
// apex included.
//
// Priority is required for MX records; Flags and Tag are required for CAA
// records. SRV records require Priority, Weight and Port, with Data holding
// the target host. TLSA records require Usage, Selector and MatchingType, with
// Data holding the certificate association data as hexadecimal digits. Targets
// in Data (MX, SRV, CNAME, ALIAS) must be fully qualified and end with a period.
// The fields below the write set (Auto, Active, TSCreated, TSUpdated) are
// read-only and ignored when a Record is sent to the API.
type Record struct {
	ID         int     `json:"id"`
	Name       string  `json:"name"`
	Type       string  `json:"type"`
	Data       string  `json:"data"`
	TTL        int     `json:"ttl,omitempty"`
	Priority   *int    `json:"priority,omitempty"`
	Annotation *string `json:"annotation,omitempty"`
	Tag        *string `json:"tag,omitempty"`
	Flags      *int    `json:"flags,omitempty"`

	// Weight and Port belong to SRV records.
	Weight *int `json:"weight,omitempty"`
	Port   *int `json:"port,omitempty"`

	// Usage, Selector and MatchingType belong to TLSA records.
	Usage        *int `json:"usage,omitempty"`
	Selector     *int `json:"selector,omitempty"`
	MatchingType *int `json:"matching_type,omitempty"`

	// Auto reports whether the record is managed automatically by regfish.
	// Read-only.
	Auto bool `json:"auto"`
	// Active reports whether the record is currently active. Read-only.
	Active bool `json:"active"`
	// TSCreated is the Unix timestamp of the record's creation. Read-only.
	TSCreated int64 `json:"ts_created"`
	// TSUpdated is the Unix timestamp of the record's last update. Read-only.
	TSUpdated int64 `json:"ts_updated"`
}

// recordPayload is the write projection of Record. Sending the read-only
// fields back to the API would not corrupt anything, but the request schema
// does not define them, so they are stripped here.
type recordPayload struct {
	Name       string  `json:"name"`
	Type       string  `json:"type"`
	Data       string  `json:"data"`
	TTL        int     `json:"ttl,omitempty"`
	Priority   *int    `json:"priority,omitempty"`
	Annotation *string `json:"annotation,omitempty"`
	Tag        *string `json:"tag,omitempty"`
	Flags      *int    `json:"flags,omitempty"`

	// Weight and Port belong to SRV records.
	Weight *int `json:"weight,omitempty"`
	Port   *int `json:"port,omitempty"`

	// Usage, Selector and MatchingType belong to TLSA records.
	Usage        *int `json:"usage,omitempty"`
	Selector     *int `json:"selector,omitempty"`
	MatchingType *int `json:"matching_type,omitempty"`
}

func (r Record) payload() recordPayload {
	return recordPayload{
		Name:         r.Name,
		Type:         r.Type,
		Data:         r.Data,
		TTL:          r.TTL,
		Priority:     r.Priority,
		Annotation:   r.Annotation,
		Tag:          r.Tag,
		Flags:        r.Flags,
		Weight:       r.Weight,
		Port:         r.Port,
		Usage:        r.Usage,
		Selector:     r.Selector,
		MatchingType: r.MatchingType,
	}
}

// doRecord performs a request whose answer is a single record. The API sends
// the stored record with every successful read, create and update; an answer
// without a record ID is therefore rejected as ErrIncompleteResponse instead
// of being handed on as a record with empty fields.
func (c *Client) doRecord(ctx context.Context, method, endpoint string, body interface{}) (Record, error) {
	var out Record
	if err := c.doJSON(ctx, method, endpoint, body, &out); err != nil {
		return Record{}, err
	}
	if out.ID == 0 {
		return Record{}, fmt.Errorf("%s %s: %w", method, endpoint, ErrIncompleteResponse)
	}
	return out, nil
}

// GetRecordByRRID retrieves details about a specific DNS record by RRID.
func (c *Client) GetRecordByRRID(ctx context.Context, rrid int) (Record, error) {
	return c.doRecord(ctx, "GET", "/dns/rr/"+itoa(rrid), nil)
}

// AddRecord creates a new DNS record. The zone is detected automatically from
// the record's Name, which must be fully qualified and end with a period.
//
// A create is not idempotent for customer keys. If the answer was lost (a
// timeout, a reset connection, an HTTP 502 or 504 from a proxy), the record may
// exist: a repeated AddRecord then fails with CodeResourceRecordAlreadyExists,
// which after a retry means the first attempt succeeded.
//
// With an ordinary customer key, re-creating an existing record fails with
// CodeResourceRecordAlreadyExists. With a capability-scoped ACME credential the
// same call is idempotent: an identical _acme-challenge TXT record that is
// already present is returned as a success, with its existing ID.
//
// That difference is the only recovery path an ACME integration has. Such a
// credential may not call any read operation, so a solver that loses the rrid
// of a challenge record (a process restart between publish and cleanup)
// cannot look it up. Re-posting the identical name and value returns the record
// with its ID so it can then be deleted.
func (c *Client) AddRecord(ctx context.Context, record Record) (Record, error) {
	return c.doRecord(ctx, "POST", "/dns/rr", record.payload())
}

// PatchRecord updates a DNS record identified by its name and type and, for
// every type except A and AAAA, its current data. For those types the data is
// part of the match (for SRV, CAA and TLSA every field is), so PatchRecord can
// change the TTL and the annotation, the priority of an MX and the address of
// an A or AAAA record, but not the value of any other type. Use
// PatchRecordByRRID for that, to change a name or a type, or when several
// records share the same name and type: this endpoint requires a unique match
// and answers CodeResourceRecordNotFound (HTTP 404) when it finds none or more
// than one.
//
// Both patch methods turn a record regfish manages (Auto) into a manual one.
func (c *Client) PatchRecord(ctx context.Context, record Record) (Record, error) {
	return c.doRecord(ctx, "PATCH", "/dns/rr", record.payload())
}

// PatchRecordByRRID updates the DNS record with the given RRID. Unlike
// PatchRecord this can also change the record's name and type.
func (c *Client) PatchRecordByRRID(ctx context.Context, rrid int, record Record) (Record, error) {
	return c.doRecord(ctx, "PATCH", "/dns/rr/"+itoa(rrid), record.payload())
}

// DeleteRecordByRRID deletes the DNS record with the given RRID.
func (c *Client) DeleteRecordByRRID(ctx context.Context, rrid int) error {
	return c.doJSON(ctx, "DELETE", "/dns/rr/"+itoa(rrid), nil, nil)
}

// ListRecordsByDomain retrieves all DNS records stored in the zone of the
// given domain. NS records are not part of the result; use GetDNSZoneByDomain
// for a view that includes the zone's delegation.
func (c *Client) ListRecordsByDomain(ctx context.Context, domain string) ([]Record, error) {
	var out []Record
	err := c.doJSON(ctx, "GET", "/dns/"+pathSegment(domain)+"/rr", nil, &out)
	return out, err
}

//
// Backwards compatible wrappers.
//

// GetRecord retrieves details about a specific DNS record by RRID.
//
// Deprecated: use GetRecordByRRID.
func (c *Client) GetRecord(rrid int) (Record, error) {
	return c.GetRecordByRRID(context.Background(), rrid)
}

// CreateRecord creates a new DNS record.
//
// Deprecated: use AddRecord.
func (c *Client) CreateRecord(record Record) (Record, error) {
	return c.AddRecord(context.Background(), record)
}

// UpdateRecord updates a DNS record by the records' name
//
// Deprecated: use PatchRecord.
func (c *Client) UpdateRecord(record Record) (Record, error) {
	return c.PatchRecord(context.Background(), record)
}

// UpdateRecordById updates a DNS record by RRID.
//
// Deprecated: use PatchRecordByRRID.
func (c *Client) UpdateRecordById(rrid int, record Record) (Record, error) {
	return c.PatchRecordByRRID(context.Background(), rrid, record)
}

// DeleteRecord deletes a DNS record by RRID.
//
// Deprecated: use DeleteRecordByRRID.
func (c *Client) DeleteRecord(rrid int) error {
	return c.DeleteRecordByRRID(context.Background(), rrid)
}

// GetRecordsByDomain retrieves all DNS records for a given domain.
//
// Deprecated: use ListRecordsByDomain.
func (c *Client) GetRecordsByDomain(domain string) ([]Record, error) {
	return c.ListRecordsByDomain(context.Background(), domain)
}
