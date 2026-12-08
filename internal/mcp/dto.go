// The JSON-RPC 2.0 messages the endpoint reads and writes, the shape of a tool (name, purpose, arguments, the API key
// access it needs, whether it writes, and the function that runs it) and the caller credentials a tool may pass on.
// Arguments arrive as JSON and are kept as strings so the shared paging and id readers can check them.

package mcp

import (
	"context"
	"encoding/json"

	"github.com/EntrypointLabs/ultrafinance-kit/audit"
	"github.com/EntrypointLabs/ultrafinance-kit/httperror"
	"github.com/google/uuid"

	"github.com/EntrypointLabs/ultrafinance-vendoring-service/internal/authn"
	"github.com/EntrypointLabs/ultrafinance-vendoring-service/internal/httpapi"
	"github.com/EntrypointLabs/ultrafinance-vendoring-service/internal/model"
)

// These are the JSON-RPC error codes the endpoint sends.
const (
	codeParseError     = -32700
	codeInvalidRequest = -32600
	codeMethodNotFound = -32601
	codeInvalidParams  = -32602
	codeInternalError  = -32603
)

// Tool is one action an agent can call, with the API key access it needs; Write marks a tool that changes something and is safe to retry, and ServerSecret one only a live secret server key may call.
type Tool struct {
	Name         string
	Description  string
	Params       []Param
	Scope        string
	Secret       bool
	ServerSecret bool
	Write        bool
	Call         func(ctx context.Context, app model.App, args Args) (any, error)
}

// Param is one argument a tool takes; Enum lists the only values it accepts, when there is such a list.
type Param struct {
	Name        string
	Description string
	Type        string
	Required    bool
	Enum        []string
}

// Credentials are what a tool passes on so another service checks the caller's own key: the Authorization header, the website, the mobile app and the caller's address.
type Credentials struct {
	Authorization string
	Origin        string
	BundleID      string
	IP            string
}

// credentialsKey is the private key under which a tool call's caller credentials are saved on its context.
type credentialsKey struct{}

// WithCredentials saves the caller credentials a tool call may pass on to its context.
func WithCredentials(ctx context.Context, c Credentials) context.Context {
	return context.WithValue(ctx, credentialsKey{}, c)
}

// CredentialsFrom returns the caller credentials saved on a tool call's context.
func CredentialsFrom(ctx context.Context) (Credentials, bool) {
	c, ok := ctx.Value(credentialsKey{}).(Credentials)
	return c, ok
}

// Actor names the API key, or the agent holding it, that called a tool, for the audit trail.
func Actor(ctx context.Context) audit.Actor {
	k, _ := authn.KeyFromContext(ctx)
	return authn.KeyActor(k)
}

// Setting builds a settings change tool: only a live secret server key with the scope may call it, and calling it again with the same arguments changes nothing more.
func Setting(name, description, scope string, params []Param, call func(ctx context.Context, app model.App, args Args) (any, error)) Tool {
	return Tool{Name: name, Description: description, Params: params, Scope: scope, ServerSecret: true, Write: true, Call: call}
}

// OnID builds a settings change tool that acts on the record whose id the named argument holds.
func OnID[T any](name, description, scope, idParam string, params []Param, run func(ctx context.Context, app model.App, id uuid.UUID, args Args) (T, error)) Tool {
	params = append([]Param{{Name: idParam, Description: "Id of the record to change", Required: true}}, params...)
	return Setting(name, description, scope, params, func(ctx context.Context, app model.App, args Args) (any, error) {
		id, err := args.ID(idParam)
		if err != nil {
			return nil, err
		}
		return run(ctx, app, id, args)
	})
}

// PageParams are the paging arguments every list tool takes.
var PageParams = []Param{
	{Name: "limit", Type: "integer", Description: "Page size, 1 to 200 (default 50)"},
	{Name: "after", Type: "string", Description: "The next value of the previous page"},
}

// Args holds a tool call's arguments as strings.
type Args map[string]string

// Query returns the named argument, or an empty string when it was not sent.
func (a Args) Query(name string) string {
	return a[name]
}

// ID reads a required id argument and returns a bad request error when it is missing or not an id.
func (a Args) ID(name string) (uuid.UUID, error) {
	if a[name] == "" {
		return uuid.Nil, httperror.BadRequest(name + " is required")
	}
	return httpapi.QueryID(a, name)
}

// request is one JSON-RPC message from the client; a message without an id is a notification.
type request struct {
	JSONRPC string          `json:"jsonrpc"`
	ID      json.RawMessage `json:"id,omitempty"`
	Method  string          `json:"method"`
	Params  json.RawMessage `json:"params,omitempty"`
}

// response is the JSON-RPC reply to one request.
type response struct {
	JSONRPC string          `json:"jsonrpc"`
	ID      json.RawMessage `json:"id"`
	Result  any             `json:"result,omitempty"`
	Error   *rpcError       `json:"error,omitempty"`
}

// rpcError is a JSON-RPC error.
type rpcError struct {
	Code    int    `json:"code"`
	Message string `json:"message"`
}

// initializeParams is the part of an initialize request the server reads.
type initializeParams struct {
	ProtocolVersion string     `json:"protocolVersion"`
	ClientInfo      clientInfo `json:"clientInfo"`
}

// clientInfo is the name and version an MCP client gives in initialize.
type clientInfo struct {
	Name    string `json:"name"`
	Version string `json:"version"`
}

// callParams names the tool to run and carries its arguments.
type callParams struct {
	Name      string                     `json:"name"`
	Arguments map[string]json.RawMessage `json:"arguments"`
}

// toolInfo is a tool as tools/list shows it.
type toolInfo struct {
	Name        string      `json:"name"`
	Description string      `json:"description"`
	InputSchema inputSchema `json:"inputSchema"`
	Annotations annotations `json:"annotations"`
}

// inputSchema is the JSON Schema of a tool's arguments.
type inputSchema struct {
	Type       string                    `json:"type"`
	Properties map[string]propertySchema `json:"properties"`
	Required   []string                  `json:"required,omitempty"`
}

// propertySchema is the JSON Schema of one argument.
type propertySchema struct {
	Type        string   `json:"type"`
	Description string   `json:"description,omitempty"`
	Enum        []string `json:"enum,omitempty"`
}

// annotations tell the client whether the tool only reads, and that a write is safe to repeat with the same idempotency key.
type annotations struct {
	ReadOnly   bool `json:"readOnlyHint"`
	Idempotent bool `json:"idempotentHint,omitempty"`
}

// content is one block of a tool result.
type content struct {
	Type string `json:"type"`
	Text string `json:"text"`
}

// callResult is what a tool call answers, with isError set when the tool failed.
type callResult struct {
	Content []content `json:"content"`
	IsError bool      `json:"isError"`
}

// toInfo turns a tool into its tools/list entry.
func toInfo(t Tool) toolInfo {
	schema := inputSchema{Type: "object", Properties: map[string]propertySchema{}}
	for _, p := range t.Params {
		kind := p.Type
		if kind == "" {
			kind = "string"
		}
		schema.Properties[p.Name] = propertySchema{Type: kind, Description: p.Description, Enum: p.Enum}
		if p.Required {
			schema.Required = append(schema.Required, p.Name)
		}
	}
	return toolInfo{Name: t.Name, Description: t.Description, InputSchema: schema, Annotations: annotations{ReadOnly: !t.Write, Idempotent: t.Write}}
}

// toArgs turns JSON arguments into strings, keeping strings as they are and other values as their JSON text.
func toArgs(raw map[string]json.RawMessage) Args {
	args := Args{}
	for name, value := range raw {
		if string(value) == "null" {
			continue
		}
		var s string
		if json.Unmarshal(value, &s) == nil {
			args[name] = s
			continue
		}
		args[name] = string(value)
	}
	return args
}
