// Copyright IBM Corp. 2025, 2026
// SPDX-License-Identifier: MPL-2.0

package pki

import (
	"fmt"

	"github.com/hashicorp/vault-mcp-server/pkg/utils"
	"github.com/hashicorp/vault/api"
	"github.com/mark3labs/mcp-go/mcp"
)

// checkPKIMount returns an error result unless mount is a PKI mount the token can see.
func checkPKIMount(vault *api.Client, mount string) *mcp.CallToolResult {
	m, err := utils.GetMount(vault, mount)
	if err != nil {
		return mcp.NewToolResultError(err.Error())
	}
	if m == nil {
		return mcp.NewToolResultError(fmt.Sprintf("mount path '%s' does not exist or the token has no access to it, you should use 'enable_pki' if you want enable pki on this mount.", mount))
	}
	if m.Type != "pki" {
		return mcp.NewToolResultError(fmt.Sprintf("mount path '%s' is a '%s' mount, not a 'pki' mount.", mount, m.Type))
	}
	return nil
}
