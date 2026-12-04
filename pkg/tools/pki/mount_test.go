// Copyright IBM Corp. 2025, 2026
// SPDX-License-Identifier: MPL-2.0

package pki

import (
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/hashicorp/vault/api"
	"github.com/mark3labs/mcp-go/mcp"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// Every PKI tool checks its mount with checkPKIMount. The mock Vault forbids
// sys/mounts, like for a token whose policy covers only its own mounts.
func TestCheckPKIMount(t *testing.T) {
	mux := http.NewServeMux()
	mux.HandleFunc("/v1/sys/mounts", func(w http.ResponseWriter, r *http.Request) {
		http.Error(w, `{"errors":["permission denied"]}`, http.StatusForbidden)
	})
	mux.HandleFunc("/v1/sys/internal/ui/mounts/team-pki", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"data":{"path":"team-pki/","type":"pki","options":null}}`))
	})
	mux.HandleFunc("/v1/sys/internal/ui/mounts/team-kv", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"data":{"path":"team-kv/","type":"kv","options":{"version":"2"}}}`))
	})
	mux.HandleFunc("/v1/sys/internal/ui/mounts/other", func(w http.ResponseWriter, r *http.Request) {
		http.Error(w, `{"errors":["preflight capability check returned 403"]}`, http.StatusForbidden)
	})
	srv := httptest.NewServer(mux)
	defer srv.Close()

	vault, err := api.NewClient(&api.Config{Address: srv.URL})
	require.NoError(t, err)
	vault.SetToken("test-token")

	assert.Nil(t, checkPKIMount(vault, "team-pki"))

	res := checkPKIMount(vault, "team-kv")
	require.NotNil(t, res)
	assert.True(t, res.IsError)
	assert.Contains(t, res.Content[0].(mcp.TextContent).Text, "not a 'pki' mount")

	res = checkPKIMount(vault, "other")
	require.NotNil(t, res)
	assert.True(t, res.IsError)
	assert.Contains(t, res.Content[0].(mcp.TextContent).Text, "does not exist or the token has no access to it")
}
