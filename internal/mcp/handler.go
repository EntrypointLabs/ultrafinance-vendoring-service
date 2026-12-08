// Package mcp serves the Model Context Protocol endpoint. It reads one JSON-RPC message and answers it: initialize agrees
// a protocol version and records the client, ping answers empty, tools/list shows every tool the app has on and
// tools/call checks the tool is on and the key's access and runs it for the key's app. Notifications get 202 with no body.
package mcp

import (
	"context"
	"encoding/json"
	"net/http"
	"slices"

	"github.com/EntrypointLabs/ultrafinance-kit/apikey"
	"github.com/EntrypointLabs/ultrafinance-kit/httperror"
	"github.com/gin-gonic/gin"
	"go.uber.org/zap"

	"github.com/EntrypointLabs/ultrafinance-vendoring-service/internal/authn"
	"github.com/EntrypointLabs/ultrafinance-vendoring-service/internal/httpapi"
)

// These name the server to the client.
const (
	serverName    = "ultrafinance"
	serverVersion = "1.0.0"
)

// protocolVersions are the MCP versions the server speaks, newest first.
var protocolVersions = []string{"2025-11-25", "2025-06-18", "2025-03-26", "2024-11-05"}

// handler answers MCP messages with the tools it was given.
type handler struct {
	d     httpapi.Deps
	tools []Tool
}

// serve reads one JSON-RPC message and writes its reply.
func (h *handler) serve(c *gin.Context) {
	var req request
	if err := json.NewDecoder(c.Request.Body).Decode(&req); err != nil {
		c.JSON(http.StatusOK, failure(nil, codeParseError, "the body is not one JSON-RPC message"))
		return
	}
	if req.JSONRPC != "2.0" || req.Method == "" {
		c.JSON(http.StatusOK, failure(req.ID, codeInvalidRequest, "not a JSON-RPC 2.0 request"))
		return
	}
	if len(req.ID) == 0 {
		c.Status(http.StatusAccepted)
		return
	}
	c.JSON(http.StatusOK, h.answer(c, req))
}

// answer runs the method a request names and returns its reply.
func (h *handler) answer(c *gin.Context, req request) response {
	switch req.Method {
	case "initialize":
		var params initializeParams
		_ = json.Unmarshal(req.Params, &params)
		h.remember(c, params.ClientInfo)
		return success(req.ID, initializeResult(params.ProtocolVersion))
	case "ping":
		return success(req.ID, struct{}{})
	case "tools/list":
		off, err := h.switchedOff(c)
		if err != nil {
			h.d.Log.Error("mcp tool switches unreadable", zap.Error(err))
			return failure(req.ID, codeInternalError, http.StatusText(http.StatusInternalServerError))
		}
		infos := make([]toolInfo, 0, len(h.tools))
		for _, t := range h.tools {
			if !off[t.Name] {
				infos = append(infos, toInfo(t))
			}
		}
		return success(req.ID, map[string]any{"tools": infos})
	case "tools/call":
		return h.call(c, req)
	default:
		return failure(req.ID, codeMethodNotFound, "method not found: "+req.Method)
	}
}

// call runs the named tool and returns its result, or a JSON-RPC error when the tool or its arguments are unknown.
func (h *handler) call(c *gin.Context, req request) response {
	var params callParams
	if err := json.Unmarshal(req.Params, &params); err != nil {
		return failure(req.ID, codeInvalidParams, "params must name a tool and its arguments")
	}
	i := slices.IndexFunc(h.tools, func(t Tool) bool { return t.Name == params.Name })
	if i < 0 {
		return failure(req.ID, codeInvalidParams, "unknown tool: "+params.Name)
	}
	body, err := h.run(c, h.tools[i], toArgs(params.Arguments))
	if err != nil {
		return success(req.ID, callResult{Content: []content{{Type: "text", Text: h.message(err)}}, IsError: true})
	}
	return success(req.ID, callResult{Content: []content{{Type: "text", Text: string(body)}}})
}

// run checks that the key may use the tool, runs it for the key's app with the key's own token on the context, never an MCP access token, and returns its result as JSON.
func (h *handler) run(c *gin.Context, t Tool, args Args) ([]byte, error) {
	ctx := c.Request.Context()
	if err := allowed(ctx, t); err != nil {
		return nil, err
	}
	app, ok := authn.App(c)
	if !ok {
		return nil, httperror.Unauthorized("unauthorized")
	}
	off, err := h.switchedOff(c)
	if err != nil {
		return nil, err
	}
	if off[t.Name] {
		return nil, toolDisabled()
	}
	key, _ := authn.Key(c)
	ctx = WithCredentials(ctx, Credentials{
		Authorization: "Bearer " + key.Token,
		Origin:        c.GetHeader("Origin"),
		BundleID:      c.GetHeader(apikey.BundleIDHeader),
		IP:            c.ClientIP(),
	})
	out, err := t.Call(ctx, app, args)
	if err != nil {
		return nil, err
	}
	return json.Marshal(out)
}

// allowed returns a forbidden error unless the request's key holds the tool's scope, is secret where needed, and is live for a tool that changes something.
func allowed(ctx context.Context, t Tool) error {
	if t.Secret {
		if err := authn.RequireSecret(ctx); err != nil {
			return err
		}
	}
	if t.ServerSecret {
		if err := authn.RequireServerSecret(ctx); err != nil {
			return err
		}
	}
	if t.Write {
		if err := authn.RequireLiveKey(ctx); err != nil {
			return err
		}
	}
	if err := authn.RequireScope(ctx, t.Scope); err != nil {
		return err
	}
	return nil
}

// message turns a tool's error into text for the agent, logging server-side failures and hiding the cause of internal errors.
func (h *handler) message(err error) string {
	he := h.d.Errors.Map(err)
	if he.Status >= http.StatusInternalServerError {
		h.d.Log.Error("mcp tool failed", zap.Error(err))
	}
	if he.Status == http.StatusInternalServerError {
		return http.StatusText(he.Status)
	}
	return he.Code + ": " + he.Message
}

// switchedOff returns the tools the calling key's app switched off, or none when the request has no app.
func (h *handler) switchedOff(c *gin.Context) (map[string]bool, error) {
	app, ok := authn.App(c)
	if !ok {
		return map[string]bool{}, nil
	}
	return disabled(c.Request.Context(), h.d.DB.DB, app.AppID)
}

// initializeResult agrees the protocol version the client asked for when the server speaks it, otherwise the newest.
func initializeResult(asked string) map[string]any {
	version := protocolVersions[0]
	if slices.Contains(protocolVersions, asked) {
		version = asked
	}
	return map[string]any{
		"protocolVersion": version,
		"capabilities":    map[string]any{"tools": map[string]bool{"listChanged": false}},
		"serverInfo":      map[string]string{"name": serverName, "version": serverVersion},
	}
}

// success wraps a result in a JSON-RPC reply.
func success(id json.RawMessage, result any) response {
	return response{JSONRPC: "2.0", ID: id, Result: result}
}

// failure wraps an error in a JSON-RPC reply; a reply to an unreadable message carries a null id.
func failure(id json.RawMessage, code int, message string) response {
	if len(id) == 0 {
		id = json.RawMessage("null")
	}
	return response{JSONRPC: "2.0", ID: id, Error: &rpcError{Code: code, Message: message}}
}
