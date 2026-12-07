// Tests for the MCP endpoint: each one posts a JSON-RPC message to the handler on a bare router, with no
// database or API key, and checks the reply for initialize, tools/list, an unknown method and an unknown tool.

package mcp

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/gin-gonic/gin"
	"github.com/stretchr/testify/require"
	"go.uber.org/zap"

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
