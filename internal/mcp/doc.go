// Package mcp serves the Model Context Protocol endpoint that agents such as Claude, Claude Code and Cursor
// connect to. It speaks JSON-RPC 2.0 over Streamable HTTP at POST /v1/mcp, behind the same API key checks as
// the rest of /v1, and answers initialize, ping, tools/list and tools/call with plain JSON replies.
//
// # How it works
//
// The tools are read-only. Each domain package hands over its own tools, and each tool calls that package's
// service in process, with the API key scope the matching REST route needs. A tool the key may not use, or
// one that fails, answers with an error result the agent can read; an unknown method or tool is a JSON-RPC
// error. There are no write or money-moving tools.
package mcp
