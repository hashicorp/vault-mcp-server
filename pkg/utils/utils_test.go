// Copyright IBM Corp. 2025, 2026
// SPDX-License-Identifier: MPL-2.0

package utils

import (
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/hashicorp/vault/api"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestGetMount(t *testing.T) {
	tests := []struct {
		name      string
		mount     string
		status    int
		body      string
		wantType  string
		wantOpts  map[string]string
		wantNil   bool
		wantError bool
	}{
		{
			name:     "kv v2",
			mount:    "secret",
			status:   http.StatusOK,
			body:     `{"data":{"path":"secret/","type":"kv","options":{"version":"2"}}}`,
			wantType: "kv",
			wantOpts: map[string]string{"version": "2"},
		},
		{
			name:     "nested kv v1 with trailing slash",
			mount:    "team/kv/",
			status:   http.StatusOK,
			body:     `{"data":{"path":"team/kv/","type":"kv","options":{"version":"1"}}}`,
			wantType: "kv",
			wantOpts: map[string]string{"version": "1"},
		},
		{
			name:     "pki without options",
			mount:    "pki",
			status:   http.StatusOK,
			body:     `{"data":{"path":"pki/","type":"pki","options":null}}`,
			wantType: "pki",
			wantOpts: map[string]string{},
		},
		{
			name:    "path inside another mount",
			mount:   "secret/foo",
			status:  http.StatusOK,
			body:    `{"data":{"path":"secret/","type":"kv","options":{"version":"2"}}}`,
			wantNil: true,
		},
		{
			name:    "missing mount or no access",
			mount:   "nope",
			status:  http.StatusForbidden,
			body:    `{"errors":["preflight capability check returned 403, please ensure client's policies grant access to path \"nope/\""]}`,
			wantNil: true,
		},
		{
			name:      "server error",
			mount:     "secret",
			status:    http.StatusInternalServerError,
			body:      `{"errors":["internal error"]}`,
			wantError: true,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			mux := http.NewServeMux()
			mux.HandleFunc("/v1/sys/mounts", func(w http.ResponseWriter, r *http.Request) {
				t.Error("GetMount must not call sys/mounts")
				w.WriteHeader(http.StatusForbidden)
			})
			mux.HandleFunc("/v1/sys/internal/ui/mounts/", func(w http.ResponseWriter, r *http.Request) {
				w.Header().Set("Content-Type", "application/json")
				w.WriteHeader(tt.status)
				_, _ = w.Write([]byte(tt.body))
			})
			srv := httptest.NewServer(mux)
			defer srv.Close()

			vault, err := api.NewClient(&api.Config{Address: srv.URL})
			require.NoError(t, err)
			vault.SetToken("test-token")

			m, err := GetMount(vault, tt.mount)
			if tt.wantError {
				assert.Error(t, err)
				return
			}
			require.NoError(t, err)
			if tt.wantNil {
				assert.Nil(t, m)
				return
			}
			require.NotNil(t, m)
			assert.Equal(t, tt.wantType, m.Type)
			assert.Equal(t, tt.wantOpts, m.Options)
		})
	}
}
