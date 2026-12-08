// Tests for the MCP endpoint: each one posts a JSON-RPC message to the handler on a bare router, with no database or
// API key, and checks the reply for initialize, tools/list, an unknown method and an unknown tool. Also checks a write
// tool's schema and hints, how tool errors read to an agent, that caller credentials round-trip on a context, that
// a settings tool needs a live secret server key, and that test keys may call read tools but no write tool.

package mcp

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/EntrypointLabs/ultrafinance-kit/apikey"
	"github.com/EntrypointLabs/ultrafinance-kit/httperror"
	"github.com/gin-gonic/gin"
	"github.com/google/uuid"
	"github.com/stretchr/testify/require"
	"go.uber.org/zap"

	"github.com/EntrypointLabs/ultrafinance-vendoring-service/internal/authn"
	"github.com/EntrypointLabs/ultrafinance-vendoring-service/internal/httpapi"
	"github.com/EntrypointLabs/ultrafinance-vendoring-service/internal/model"
)

// post sends one JSON-RPC message to a router serving one sample tool and returns the decoded reply.
func post(t *testing.T, body string) (int, map[string]any) {
	t.Helper()
	gin.SetMode(gin.TestMode)
	h := &handler{
		d: httpapi.Deps{Log: zap.NewNop(), Errors: httpapi.NewErrorMapper()},
		tools: []Tool{{
			Name:        "list_customers",
			Description: "Lists customers.",
			Params:      append([]Param{{Name: "status"}}, PageParams...),
			Scope:       "customers:read",
			Call: func(context.Context, model.App, Args) (any, error) {
				return nil, nil
			},
		}},
	}
	r := gin.New()
	r.POST(Path, h.serve)
	w := httptest.NewRecorder()
	r.ServeHTTP(w, httptest.NewRequest(http.MethodPost, Path, strings.NewReader(body)))
	var reply map[string]any
	if w.Body.Len() > 0 {
		require.NoError(t, json.Unmarshal(w.Body.Bytes(), &reply))
	}
	return w.Code, reply
}

// errorCode returns the JSON-RPC error code of a reply.
func errorCode(t *testing.T, reply map[string]any) float64 {
	t.Helper()
	e, ok := reply["error"].(map[string]any)
	require.True(t, ok, "reply has no error: %v", reply)
	return e["code"].(float64)
}

// TestInitialize checks that initialize agrees a known version, falls back to the newest and names the server.
func TestInitialize(t *testing.T) {
	status, reply := post(t, `{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-06-18"}}`)
	require.Equal(t, http.StatusOK, status)
	result := reply["result"].(map[string]any)
	require.Equal(t, "2025-06-18", result["protocolVersion"])
	require.Equal(t, serverName, result["serverInfo"].(map[string]any)["name"])
	require.Contains(t, result["capabilities"], "tools")

	_, reply = post(t, `{"jsonrpc":"2.0","id":2,"method":"initialize","params":{"protocolVersion":"1999-01-01"}}`)
	require.Equal(t, protocolVersions[0], reply["result"].(map[string]any)["protocolVersion"])

	status, _ = post(t, `{"jsonrpc":"2.0","method":"notifications/initialized"}`)
	require.Equal(t, http.StatusAccepted, status)
}

// TestToolsList checks that tools/list shows each tool with its argument schema and the read-only hint.
func TestToolsList(t *testing.T) {
	_, reply := post(t, `{"jsonrpc":"2.0","id":"a","method":"tools/list"}`)
	require.Equal(t, "a", reply["id"])
	tools := reply["result"].(map[string]any)["tools"].([]any)
	require.Len(t, tools, 1)
	tool := tools[0].(map[string]any)
	require.Equal(t, "list_customers", tool["name"])
	props := tool["inputSchema"].(map[string]any)["properties"].(map[string]any)
	require.Equal(t, "integer", props["limit"].(map[string]any)["type"])
	require.Equal(t, "string", props["status"].(map[string]any)["type"])
	require.Equal(t, true, tool["annotations"].(map[string]any)["readOnlyHint"])
}

// TestUnknownMethod checks that an unknown method, a bad body and a request without jsonrpc 2.0 get JSON-RPC errors.
func TestUnknownMethod(t *testing.T) {
	_, reply := post(t, `{"jsonrpc":"2.0","id":3,"method":"resources/list"}`)
	require.Equal(t, float64(codeMethodNotFound), errorCode(t, reply))
	_, reply = post(t, `not json`)
	require.Equal(t, float64(codeParseError), errorCode(t, reply))
	require.Nil(t, reply["id"])
	_, reply = post(t, `{"id":4,"method":"ping"}`)
	require.Equal(t, float64(codeInvalidRequest), errorCode(t, reply))
}

// TestUnknownTool checks that calling a tool that does not exist is an invalid params error, and a known tool without an API key is refused.
func TestUnknownTool(t *testing.T) {
	_, reply := post(t, `{"jsonrpc":"2.0","id":5,"method":"tools/call","params":{"name":"place_order","arguments":{}}}`)
	require.Equal(t, float64(codeInvalidParams), errorCode(t, reply))
	_, reply = post(t, `{"jsonrpc":"2.0","id":6,"method":"tools/call","params":{"name":"list_customers","arguments":{"limit":10}}}`)
	result := reply["result"].(map[string]any)
	require.Equal(t, true, result["isError"])
	require.Contains(t, result["content"].([]any)[0].(map[string]any)["text"], "customers:read")
}

// TestWriteToolSchema checks a write tool is not marked read-only, is marked safe to repeat, and lists the values an argument accepts.
func TestWriteToolSchema(t *testing.T) {
	info := toInfo(Tool{Name: "place_order", Write: true, Params: []Param{{Name: "side", Required: true, Enum: []string{"buy", "sell"}}, {Name: "reduce_only", Type: "boolean"}}})
	raw, err := json.Marshal(info)
	require.NoError(t, err)
	require.JSONEq(t, `{"name":"place_order","description":"","inputSchema":{"type":"object","properties":{"side":{"type":"string","enum":["buy","sell"]},"reduce_only":{"type":"boolean"}},"required":["side"]},"annotations":{"readOnlyHint":false,"idempotentHint":true}}`, string(raw))
}

// TestToolErrorMessages checks an agent sees the code and message of client and upstream errors but never the cause of an internal error.
func TestToolErrorMessages(t *testing.T) {
	h := &handler{d: httpapi.Deps{Log: zap.NewNop(), Errors: httpapi.NewErrorMapper()}}
	require.Equal(t, "test_key_read_only: test keys cannot trade", h.message(httperror.New(http.StatusForbidden, "test_key_read_only", "test keys cannot trade")))
	require.Equal(t, "upstream_error: routing service: send request", h.message(httperror.New(http.StatusBadGateway, "upstream_error", "routing service: send request")))
	require.Equal(t, http.StatusText(http.StatusInternalServerError), h.message(errors.New("pq: secret detail")))
}

// TestCredentialsOnContext checks credentials saved on a context are read back, and a bare context has none.
func TestCredentialsOnContext(t *testing.T) {
	_, ok := CredentialsFrom(context.Background())
	require.False(t, ok)
	want := Credentials{Authorization: "Bearer uf_sk_live_a.b", Origin: "https://app.example", BundleID: "com.example.app", IP: "203.0.113.7"}
	got, ok := CredentialsFrom(WithCredentials(context.Background(), want))
	require.True(t, ok)
	require.Equal(t, want, got)
}

// TestSettingTools checks a settings tool takes its id argument first, is marked as a write, and is refused without a live secret server key.
func TestSettingTools(t *testing.T) {
	tool := OnID("pause_agent", "Pauses an agent.", "agents:write", "agent_id", []Param{{Name: "reason"}},
		func(context.Context, model.App, uuid.UUID, Args) (string, error) { return "done", nil })
	require.True(t, tool.ServerSecret)
	require.True(t, tool.Write)
	require.Equal(t, []string{"agent_id", "reason"}, []string{tool.Params[0].Name, tool.Params[1].Name})
	err := allowed(context.Background(), tool)
	require.ErrorContains(t, err, "secret server key")
	_, err = tool.Call(context.Background(), model.App{}, Args{"agent_id": "nope"})
	require.Error(t, err)
	out, err := tool.Call(context.Background(), model.App{}, Args{"agent_id": uuid.NewString()})
	require.NoError(t, err)
	require.Equal(t, "done", out)
}

// TestTestKeysMayOnlyRead checks a test secret or agent key may call a read tool but every write tool refuses it with test_key_read_only, while a live key passes.
func TestTestKeysMayOnlyRead(t *testing.T) {
	keyed := func(kind, keyID string) context.Context {
		key := model.APIKey{Kind: kind, KeyID: keyID, Scopes: []string{"copy:read", "copy:write", "agents:write"}}
		return authn.WithKey(context.Background(), authn.KeyCaller{Key: key})
	}
	read := Tool{Name: "list_copy_traders", Scope: "copy:read"}
	write := Tool{Name: "place_order", Scope: "copy:write", Secret: true, Write: true}
	setting := Setting("pause_all_agents", "Pauses agents.", "agents:write", nil, func(context.Context, model.App, Args) (any, error) { return nil, nil })
	live := keyed(apikey.KindSecret, "uf_sk_live_abcdefghijklmnop")
	for _, tool := range []Tool{read, write, setting} {
		require.NoError(t, allowed(live, tool), tool.Name)
	}
	agentID := uuid.New()
	for _, ctx := range []context.Context{
		keyed(apikey.KindSecret, "uf_sk_test_abcdefghijklmnop"),
		authn.WithKey(context.Background(), authn.KeyCaller{Key: model.APIKey{Kind: apikey.KindAgent, KeyID: "uf_ak_test_abcdefghijklmnop", AgentID: &agentID, Scopes: []string{"copy:read", "copy:write"}}}),
	} {
		require.NoError(t, allowed(ctx, read))
		var he *httperror.Error
		require.ErrorAs(t, allowed(ctx, write), &he)
		require.Equal(t, http.StatusForbidden, he.Status)
		require.Equal(t, authn.CodeTestKeyReadOnly, he.Code)
	}
	var he *httperror.Error
	require.ErrorAs(t, allowed(keyed(apikey.KindSecret, "uf_sk_test_abcdefghijklmnop"), setting), &he)
	require.Equal(t, authn.CodeTestKeyReadOnly, he.Code)
}
