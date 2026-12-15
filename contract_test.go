package regfishapi

import (
	"os"
	"reflect"
	"sort"
	"strings"
	"testing"

	"gopkg.in/yaml.v3"
)

// The contract tests hold the client against testdata/openapi.yaml, a copy of
// the specification the API serves (DownloadOpenAPISpec). Refresh the copy
// when the API changes, and the tests name what the client misses.

// specOperations maps every operationId of the specification to the method
// that implements it. An empty value marks an operation the client does not
// cover yet; the README lists them.
var specOperations = map[string]string{
	"GetTokenInfo":                 "GetTokenInfo",
	"DownloadOpenAPISpec":          "DownloadOpenAPISpec",
	"ListDomains":                  "ListDomains",
	"GetDomainByName":              "GetDomainByName",
	"GetNameserversByDomain":       "GetNameserversByDomain",
	"PutNameserversByDomain":       "PutNameserversByDomain",
	"RequestAuthinfoByDomain":      "RequestAuthinfoByDomain",
	"GetRecordsByDomain":           "ListRecordsByDomain",
	"GetRecordByRRID":              "GetRecordByRRID",
	"AddRecord":                    "AddRecord",
	"PatchRecord":                  "PatchRecord",
	"PatchRecordByRRID":            "PatchRecordByRRID",
	"DeleteRecordByRRID":           "DeleteRecordByRRID",
	"ListDNSZones":                 "ListDNSZones",
	"GetDNSZoneByDomain":           "GetDNSZoneByDomain",
	"ExportDNSZoneBindByDomain":    "ExportDNSZoneBindByDomain",
	"GetDNSSECByDomain":            "GetDNSSECByDomain",
	"PutDNSSECByDomain":            "PutDNSSECByDomain",
	"CancelDNSSECByDomain":         "CancelDNSSECByDomain",
	"VerifyDNSSECByDomain":         "VerifyDNSSECByDomain",
	"ListDNSSECJobsByDomain":       "ListDNSSECJobsByDomain",
	"ListHostingPackages":          "ListHostingPackages",
	"GetHostingPackage":            "GetHostingPackage",
	"ListHostingAliases":           "ListHostingAliases",
	"ListHostingDatabases":         "ListHostingDatabases",
	"ListTLSProducts":              "ListTLSProducts",
	"ListCertificates":             "ListCertificates",
	"CreateCertificate":            "CreateCertificate",
	"GetCertificateByID":           "GetCertificateByID",
	"CompleteCertificate":          "CompleteCertificate",
	"CancelCertificate":            "CancelCertificate",
	"RevokeCertificate":            "RevokeCertificate",
	"CancelIssuedCertificateOrder": "CancelIssuedCertificateOrder",
	"ReissueCertificate":           "ReissueCertificate",
	"DownloadCertificate":          "DownloadCertificate",
	"ListOrganizations":            "ListOrganizations",
	"CreateOrganization":           "CreateOrganization",
	"GetOrganizationByID":          "GetOrganizationByID",
	"PatchOrganizationByID":        "PatchOrganizationByID",

	"CheckDomainAvailability":      "",
	"PrepareOrder":                 "",
	"SearchHelp":                   "",
	"GetDnsReturnByDomain":         "",
	"StartDnsReturnByDomain":       "",
	"UpdateDnsReturnByDomain":      "",
	"CancelDnsReturnByDomain":      "",
	"ImportCloudflareZoneByDomain": "",
	"ListWebForwardsByDomain":      "",
}

// specSchemas maps schemas of the specification to the types that decode or
// encode them. Every property of the schema must have a field.
var specSchemas = map[string]interface{}{
	"recordResponse":              Record{},
	"dnsZoneRecordResponse":       ZoneRecord{},
	"dnsZoneSOA":                  ZoneSOA{},
	"dnsZoneCounts":               ZoneCounts{},
	"dnsZoneDelegationNameserver": ZoneDelegationNameserver{},
	"dnsZoneSummaryResponse":      ZoneSummary{},
	"dnsZoneDetailResponse":       ZoneDetail{},
	"tokenInfoResponse":           TokenInfo{},
	"domainResponse":              Domain{},
	"domainDetailsResponse":       DomainDetails{},
	"nameserversResponse":         Nameservers{},
	"authinfoResponse":            Authinfo{},
	"hostingPackage":              HostingPackage{},
	"hostingAlias":                HostingAlias{},
	"hostingDatabase":             HostingDatabase{},
	"dnssecResponse":              DNSSEC{},
	"dnssecJobResponse":           DNSSECJob{},
	"dnssecRecord":                DNSSECRecord{},
	"dnssecCapabilities":          DNSSECCapabilities{},
	"dnssecRequest":               DNSSECRequest{},
	"tlsProductResponse":          TLSProduct{},
	"tlsProductSpecs":             TLSProductSpecs{},
	"tlsOrganizationResponse":     TLSOrganization{},
	"tlsCertificateResponse":      TLSCertificate{},
	"tlsCertificateRequest":       TLSCertificateRequest{},
}

type specDocument struct {
	Paths      map[string]map[string]yaml.Node `yaml:"paths"`
	Components struct {
		Schemas map[string]*specSchema `yaml:"schemas"`
	} `yaml:"components"`
}

type specOperation struct {
	OperationID string `yaml:"operationId"`
}

type specSchema struct {
	Ref        string                 `yaml:"$ref"`
	AllOf      []*specSchema          `yaml:"allOf"`
	Properties map[string]*specSchema `yaml:"properties"`
}

func loadSpec(t *testing.T) specDocument {
	t.Helper()
	raw, err := os.ReadFile("testdata/openapi.yaml")
	if err != nil {
		t.Fatalf("read specification: %v", err)
	}
	var doc specDocument
	if err := yaml.Unmarshal(raw, &doc); err != nil {
		t.Fatalf("parse specification: %v", err)
	}
	return doc
}

func TestEveryOperationIsAccountedFor(t *testing.T) {
	doc := loadSpec(t)
	clientType := reflect.TypeOf(&Client{})

	seen := map[string]bool{}
	httpMethods := map[string]bool{"get": true, "put": true, "post": true, "delete": true, "patch": true, "head": true, "options": true}
	for path, item := range doc.Paths {
		for method, node := range item {
			if !httpMethods[method] {
				continue
			}
			var op specOperation
			if err := node.Decode(&op); err != nil {
				t.Fatalf("%s %s: %v", method, path, err)
			}
			if op.OperationID == "" {
				continue
			}
			seen[op.OperationID] = true
			goMethod, known := specOperations[op.OperationID]
			if !known {
				t.Errorf("%s %s: operation %s is not in specOperations", strings.ToUpper(method), path, op.OperationID)
				continue
			}
			if goMethod == "" {
				continue
			}
			if _, ok := clientType.MethodByName(goMethod); !ok {
				t.Errorf("operation %s: Client has no method %s", op.OperationID, goMethod)
			}
		}
	}
	for operation := range specOperations {
		if !seen[operation] {
			t.Errorf("specOperations lists %s, which the specification no longer has", operation)
		}
	}
}

func TestTypesCoverTheirSchemas(t *testing.T) {
	doc := loadSpec(t)
	for name, value := range specSchemas {
		schema, ok := doc.Components.Schemas[name]
		if !ok {
			t.Errorf("schema %s is not in the specification", name)
			continue
		}
		want := schemaProperties(doc, schema, map[string]bool{})
		have := jsonFields(reflect.TypeOf(value))
		var missing []string
		for property := range want {
			if !have[property] {
				missing = append(missing, property)
			}
		}
		sort.Strings(missing)
		if len(missing) > 0 {
			t.Errorf("%T lacks fields for %s properties %v", value, name, missing)
		}
	}
}

// schemaProperties collects the properties of a schema, following $ref and
// allOf.
func schemaProperties(doc specDocument, schema *specSchema, visiting map[string]bool) map[string]bool {
	out := map[string]bool{}
	if schema == nil {
		return out
	}
	if schema.Ref != "" {
		name := strings.TrimPrefix(schema.Ref, "#/components/schemas/")
		if visiting[name] {
			return out
		}
		visiting[name] = true
		return schemaProperties(doc, doc.Components.Schemas[name], visiting)
	}
	for property := range schema.Properties {
		out[property] = true
	}
	for _, part := range schema.AllOf {
		for property := range schemaProperties(doc, part, visiting) {
			out[property] = true
		}
	}
	return out
}

// jsonFields lists the JSON names a struct type decodes, embedded structs
// included.
func jsonFields(typ reflect.Type) map[string]bool {
	out := map[string]bool{}
	for i := 0; i < typ.NumField(); i++ {
		field := typ.Field(i)
		tag := field.Tag.Get("json")
		if field.Anonymous && tag == "" {
			for name := range jsonFields(field.Type) {
				out[name] = true
			}
			continue
		}
		name := strings.Split(tag, ",")[0]
		if name == "" || name == "-" {
			continue
		}
		out[name] = true
	}
	return out
}
