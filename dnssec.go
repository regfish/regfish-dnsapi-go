package regfishapi

import "context"

// DNSSEC operating modes.
const (
	// DNSSECModeNone leaves no registry DNSSEC active.
	DNSSECModeNone = "none"
	// DNSSECModeRegfish lets regfish sign the zone and manage the registry
	// trust anchors. Only valid while the domain uses regfish nameservers.
	DNSSECModeRegfish = "regfish"
	// DNSSECModeExternal expects the caller to supply the DNSSEC records of
	// external authoritative nameservers.
	DNSSECModeExternal = "external"
)

// Desired DNSSEC states accepted by PutDNSSECByDomain.
const (
	DNSSECStateEnabled  = "enabled"
	DNSSECStateDisabled = "disabled"
)

// Fine-grained registry DNSSEC states reported in DNSSEC.DesiredState and
// DNSSEC.LiveState.
const (
	DNSSECStatePendingEnable  = "pending_enable"
	DNSSECStatePendingDisable = "pending_disable"
	DNSSECStateError          = "error"
	DNSSECStateDrift          = "drift"
	DNSSECStateUnknown        = "unknown"
)

// High-level DNSSEC states reported in DNSSEC.DNSSECState.
const (
	DNSSECDisplayActive   = "active"
	DNSSECDisplayPending  = "pending"
	DNSSECDisplayInactive = "inactive"
)

// DNSSEC record kinds.
const (
	DNSSECRecordKindDS     = "ds"
	DNSSECRecordKindDNSKEY = "dnskey"
)

// DNSSECRecord is a DS or DNSKEY record used as a registry trust anchor.
type DNSSECRecord struct {
	// Kind is DNSSECRecordKindDS or DNSSECRecordKindDNSKEY.
	Kind       string `json:"kind"`
	KeyTag     *int   `json:"key_tag,omitempty"`
	Flags      *int   `json:"flags,omitempty"`
	Protocol   *int   `json:"protocol,omitempty"`
	Algorithm  int    `json:"algorithm"`
	DigestType *int   `json:"digest_type,omitempty"`
	Digest     string `json:"digest,omitempty"`
	PublicKey  string `json:"public_key,omitempty"`
	Comment    string `json:"comment,omitempty"`
}

// DNSSECCapabilities reports what the registry of a domain supports.
type DNSSECCapabilities struct {
	Supported bool `json:"supported"`
	// Provider is empty since API version 1.13.0.
	//
	// Deprecated: the API no longer sends it.
	Provider              string   `json:"provider"`
	ModeRegfishAvailable  bool     `json:"mode_regfish_available"`
	ModeExternalAvailable bool     `json:"mode_external_available"`
	AcceptedRecordKinds   []string `json:"accepted_record_kinds"`
	MinRecords            int      `json:"min_records"`
	MaxRecords            *int     `json:"max_records"`
	AcceptedAlgorithms    []int    `json:"accepted_algorithms"`
	ReasonUnavailable     string   `json:"reason_unavailable,omitempty"`
}

// DNSSECJob is a registry DNSSEC transition job.
type DNSSECJob struct {
	ID     int    `json:"id"`
	Action string `json:"action"`
	// Mode is upper case here ("REGFISH"), unlike DNSSEC.Mode; compare it
	// with strings.EqualFold.
	Mode string `json:"mode"`
	// Status is one of PENDING, RUNNING, WAITING, OK, ERROR or CANCELLED.
	Status string `json:"status"`
	Source string `json:"source"`
	// RegistryName is nil since API version 1.13.0.
	//
	// Deprecated: the API no longer sends it.
	RegistryName      *string `json:"registry_name"`
	RegistryReference *string `json:"registry_reference"`
	ErrorCode         *string `json:"error_code"`
	ErrorText         *string `json:"error_text"`
	TSCreated         int64   `json:"ts_created"`
	TSUpdated         int64   `json:"ts_updated"`
	TSStarted         *int64  `json:"ts_started"`
	TSFinished        *int64  `json:"ts_finished"`
}

// DNSSEC is the DNSSEC configuration and status of a domain.
//
// DNSSEC changes can be asynchronous, so DesiredState and LiveState may differ
// temporarily; PendingJob is set while a transition is still in progress.
type DNSSEC struct {
	Configured bool `json:"configured"`
	// DNSSECState is the high-level status: "active", "pending" or "inactive".
	DNSSECState string `json:"dnssec_state"`
	// Mode is one of the DNSSECMode* constants.
	Mode string `json:"mode"`
	// DesiredState is the target registry state.
	DesiredState string `json:"desired_state"`
	// LiveState is the last state observed from the registry and delegation
	// checks.
	LiveState      string             `json:"live_state"`
	Capabilities   DNSSECCapabilities `json:"capabilities"`
	DesiredRecords []DNSSECRecord     `json:"desired_records"`
	LiveRecords    []DNSSECRecord     `json:"live_records"`
	LastErrorCode  *string            `json:"last_error_code"`
	LastError      *string            `json:"last_error"`
	// LastRegistryName is nil since API version 1.13.0.
	//
	// Deprecated: the API no longer sends it.
	LastRegistryName   *string     `json:"last_registry_name"`
	LastRegistryRef    *string     `json:"last_registry_reference"`
	LastRegistryStatus *string     `json:"last_registry_status"`
	LastVerifiedAt     *int64      `json:"last_verified_at"`
	LastAppliedAt      *int64      `json:"last_applied_at"`
	PendingJob         *DNSSECJob  `json:"pending_job"`
	UsingRegfishNS     bool        `json:"using_regfish_nameservers"`
	LegacyMode         bool        `json:"legacy_mode"`
	ZoneSigned         bool        `json:"zone_signed"`
	ZonePendingDisable bool        `json:"zone_pending_disable"`
	ZonePropagatedAt   *int64      `json:"zone_propagated_at"`
	Jobs               []DNSSECJob `json:"jobs,omitempty"`
}

// DNSSECRequest is the payload of PutDNSSECByDomain.
type DNSSECRequest struct {
	// Mode is one of the DNSSECMode* constants.
	Mode string `json:"mode"`
	// State is DNSSECStateEnabled or DNSSECStateDisabled. Use
	// DNSSECModeNone together with DNSSECStateDisabled to switch registry
	// DNSSEC off.
	State string `json:"state"`
	// VerifyAfterApply makes the API refresh the registry state and check the
	// DNS delegation right after the update. Defaults to true when nil.
	VerifyAfterApply *bool `json:"verify_after_apply,omitempty"`
	// Records is required for Mode DNSSECModeExternal with State
	// DNSSECStateEnabled and ignored otherwise.
	Records []DNSSECRecord `json:"records,omitempty"`
}

// GetDNSSECByDomain retrieves the DNSSEC configuration and status of a domain.
func (c *Client) GetDNSSECByDomain(ctx context.Context, domain string) (DNSSEC, error) {
	var out DNSSEC
	err := c.doJSON(ctx, "GET", "/dns/"+pathSegment(domain)+"/dnssec", nil, &out)
	return out, err
}

// PutDNSSECByDomain enables, disables or updates registry DNSSEC for a domain.
//
// The response may already be final, or it may carry a PendingJob while the
// registry or the DNS delegation is still converging.
func (c *Client) PutDNSSECByDomain(ctx context.Context, domain string, req DNSSECRequest) (DNSSEC, error) {
	var out DNSSEC
	err := c.doJSON(ctx, "PUT", "/dns/"+pathSegment(domain)+"/dnssec", req, &out)
	return out, err
}

// CancelDNSSECByDomain cancels a pending DNSSEC activation or, for
// regfish-managed nameservers, a pending deactivation. The API answers 409
// when no cancellable transition exists.
func (c *Client) CancelDNSSECByDomain(ctx context.Context, domain string) (DNSSEC, error) {
	var out DNSSEC
	err := c.doJSON(ctx, "POST", "/dns/"+pathSegment(domain)+"/dnssec/cancel", nil, &out)
	return out, err
}

// VerifyDNSSECByDomain refreshes the registry DNSSEC state and checks whether
// the delegation is visible. A successful response can still report "pending"
// when the target state has not propagated completely yet.
func (c *Client) VerifyDNSSECByDomain(ctx context.Context, domain string) (DNSSEC, error) {
	var out DNSSEC
	err := c.doJSON(ctx, "POST", "/dns/"+pathSegment(domain)+"/dnssec/verify", nil, &out)
	return out, err
}

// ListDNSSECJobsByDomain retrieves the recent registry DNSSEC jobs of a domain.
func (c *Client) ListDNSSECJobsByDomain(ctx context.Context, domain string) ([]DNSSECJob, error) {
	var out []DNSSECJob
	err := c.doJSON(ctx, "GET", "/dns/"+pathSegment(domain)+"/dnssec/jobs", nil, &out)
	return out, err
}
