package gwserve

import (
	"encoding/json"

	"github.com/Nirmitee-tech/fhirctl/internal/mcp"
)

// NoPHISentence is in every tool description (R-P1, R-C12).
const NoPHISentence = "This gateway is a preview for synthetic or de-identified data only and must not be used with protected health information (PHI)."

// Tool names.
const (
	ToolSearch  = "fhir_search"
	ToolRead    = "fhir_read"
	ToolCount   = "fhir_count"
	ToolExplain = "fhir_explain_policy"
)

// Fixed messages. A tool result never carries any other text (R-B7).
const (
	MsgArgs         = "The arguments do not match the tool's input schema."
	MsgType         = "This resource type is not readable by this agent."
	MsgParam        = "A search parameter is not allowed by the policy."
	MsgPatientParam = "A search must name the bound patient through a patient parameter of this type."
	MsgNotFound     = "Not found, or not available to this session."
	MsgLimit        = "Over the call limit for this agent. Try again later."
	MsgCountCap     = "This count would read too many records, so it is refused."
	MsgTooLarge     = "The result is larger than the gateway returns in one call. Ask for fewer records."
	MsgBusy         = "Too many calls are running at once in this session. Wait for one to finish."
	MsgUpstream     = "The FHIR server did not answer this request."
	MsgRevoked      = "Access revoked."
	MsgNoBinding    = "This agent has no active binding."
	MsgInbox        = "The inbox service is not running, so the gateway is not serving calls."
	MsgLogFailed    = "The gateway could not record this call, so it returned nothing."
	MsgAttestation  = "The data attestation for this gateway has expired or cannot be read, so it is not serving calls."
	MsgCursor       = "This cursor is not known for this search. Run the search again without a cursor."
)

const envelopeSchema = `{"type":"object","properties":{` +
	`"resources":{"type":"array","items":{"type":"object"}},` +
	`"total":{"type":"integer"},"fewer_than":{"type":"integer"},` +
	`"next":{"type":["string","null"]},"masked":{"type":"boolean"}},` +
	`"required":["resources","next","masked"],"additionalProperties":false}`

// tools is fixed in the binary. Descriptions and schemas never depend on
// the policy (R-C12, T58).
var tools = []mcp.Tool{
	{
		Name: ToolSearch,
		Description: "Search one FHIR resource type for the bound patient. The query must name the bound patient through a patient parameter, such as patient=123. " +
			"Results are filtered, masked and scrubbed by the gateway policy. When next is set, call again with the same resourceType and query and cursor set to next for the following page. " + NoPHISentence,
		InputSchema: json.RawMessage(`{"type":"object","properties":{` +
			`"resourceType":{"type":"string"},"query":{"type":"string"},"count":{"type":"integer","minimum":1},` +
			`"cursor":{"type":"string","description":"The next value from the previous page of this same search."}},` +
			`"required":["resourceType","query"],"additionalProperties":false}`),
		OutputSchema: json.RawMessage(envelopeSchema),
	},
	{
		Name:        ToolRead,
		Description: "Read one FHIR resource by type and id, if it belongs to the bound patient. Results are filtered, masked and scrubbed by the gateway policy. " + NoPHISentence,
		InputSchema: json.RawMessage(`{"type":"object","properties":{` +
			`"resourceType":{"type":"string"},"id":{"type":"string"}},` +
			`"required":["resourceType","id"],"additionalProperties":false}`),
		OutputSchema: json.RawMessage(envelopeSchema),
	},
	{
		Name: ToolCount,
		Description: "Count the records of one FHIR resource type for the bound patient that this agent would receive. The gateway adds the patient itself. " +
			"Small counts are reported as fewer than a minimum. " + NoPHISentence,
		InputSchema: json.RawMessage(`{"type":"object","properties":{` +
			`"resourceType":{"type":"string"},"query":{"type":"string"}},` +
			`"required":["resourceType"],"additionalProperties":false}`),
		OutputSchema: json.RawMessage(envelopeSchema),
	},
	{
		Name:        ToolExplain,
		Description: "Explain what this agent may read and search, and its limits. " + NoPHISentence,
		InputSchema: json.RawMessage(`{"type":"object","properties":{},"additionalProperties":false}`),
	},
}

// Tools returns the fixed tool list.
func Tools() []mcp.Tool { return append([]mcp.Tool(nil), tools...) }
