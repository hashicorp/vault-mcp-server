// Copyright IBM Corp. 2025, 2026
// SPDX-License-Identifier: MPL-2.0

package utils

import (
	"errors"
	"fmt"
	"net/http"
	"strings"

	"github.com/hashicorp/vault/api"
)

func ExtractMountPath(args map[string]any) (string, error) {
	mount, ok := args["mount"].(string)
	if !ok || mount == "" || mount == "/" {
		return "", fmt.Errorf("missing or invalid 'mount' parameter")
	}

	// Remove trailing slash if present
	mount = strings.TrimSuffix(mount, "/")

	return mount, nil
}

// GetMount returns the type and options of the mount at exactly `mount`.
//
// It reads sys/internal/ui/mounts/<mount>, which any token with access to the
// mount can call, unlike sys/mounts. It returns nil, nil when the mount does
// not exist or the token has no access to it: Vault answers 403 for both, so
// that the endpoint cannot be used to discover mounts.
func GetMount(vault *api.Client, mount string) (*api.MountOutput, error) {
	mount = strings.Trim(mount, "/")

	secret, err := vault.Logical().Read("sys/internal/ui/mounts/" + mount)
	if err != nil {
		var respErr *api.ResponseError
		if errors.As(err, &respErr) && respErr.StatusCode == http.StatusForbidden {
			return nil, nil
		}
		return nil, fmt.Errorf("failed to read mount '%s': %w", mount, err)
	}

	// The endpoint also accepts a path inside a mount and answers with the
	// mount that contains it, so only an exact match counts.
	if secret == nil || secret.Data["path"] != mount+"/" {
		return nil, nil
	}

	out := &api.MountOutput{Options: map[string]string{}}
	out.Type, _ = secret.Data["type"].(string)
	if options, ok := secret.Data["options"].(map[string]interface{}); ok {
		for k, v := range options {
			if s, ok := v.(string); ok {
				out.Options[k] = s
			}
		}
	}

	return out, nil
}

func ToBoolPtr(b bool) *bool {
	return &b
}
