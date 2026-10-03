/*
 * Copyright (c) 2025 Fabricators and Mirko Brombin <brombin94@gmail.com>
 * SPDX-License-Identifier: LGPL-2.1-only
 */
package systembroker

import (
	"testing"

	"github.com/mirkobrombin/cpak/pkg/types"
)

func TestCpakHostActionsAreLimitedByCapability(t *testing.T) {
	tests := []struct {
		name         string
		capabilities map[string]bool
		request      CpakRequest
		allowed      bool
	}{
		{
			name:         "read catalog",
			capabilities: map[string]bool{types.HostActionCpakRead: true},
			request:      CpakRequest{Arguments: []string{"discover", "list"}},
			allowed:      true,
		},
		{
			name:         "install requires manage",
			capabilities: map[string]bool{types.HostActionCpakRead: true},
			request:      CpakRequest{Arguments: []string{"discover", "install", "github.com/containerpak/ubuntu"}},
		},
		{
			name:         "create environment",
			capabilities: map[string]bool{types.HostActionCpakManage: true},
			request:      CpakRequest{Arguments: []string{"environment", "create", "--name", "Ubuntu", "--origin", "github.com/containerpak/ubuntu", "--json"}},
			allowed:      true,
		},
		{
			name:         "list application exports",
			capabilities: map[string]bool{types.HostActionCpakRead: true},
			request:      CpakRequest{Arguments: []string{"environment", "application-exports", "--environment", "env-id", "--json"}},
			allowed:      true,
		},
		{
			name:         "export application",
			capabilities: map[string]bool{types.HostActionCpakManage: true},
			request:      CpakRequest{Arguments: []string{"environment", "export-application", "--environment", "env-id", "--application", "/usr/share/applications/demo.desktop", "--application-data", "-", "--json"}},
			allowed:      true,
		},
		{
			name:         "application export requires manage",
			capabilities: map[string]bool{types.HostActionCpakRead: true},
			request:      CpakRequest{Arguments: []string{"environment", "export-application", "--environment", "env-id", "--application", "/usr/share/applications/demo.desktop", "--application-data", "-", "--json"}},
		},
		{
			name:         "unexport application",
			capabilities: map[string]bool{types.HostActionCpakManage: true},
			request:      CpakRequest{Arguments: []string{"environment", "unexport-application", "--environment", "env-id", "--application", "/usr/share/applications/demo.desktop", "--json"}},
			allowed:      true,
		},
		{
			name:         "noninteractive shell",
			capabilities: map[string]bool{types.HostActionCpakExec: true},
			request:      CpakRequest{Arguments: []string{"environment", "shell", "--environment", "env-id", "--command", "/bin/bash"}},
			allowed:      true,
		},
		{
			name:         "terminal flag requires an interactive request",
			capabilities: map[string]bool{types.HostActionCpakExec: true},
			request:      CpakRequest{Arguments: []string{"environment", "shell", "--environment", "env-id", "--terminal", "--command", "/bin/bash"}},
		},
		{
			name:         "interactive shell",
			capabilities: map[string]bool{types.HostActionCpakExec: true},
			request:      CpakRequest{Arguments: []string{"environment", "shell", "--environment", "env-id", "--command", "/bin/bash"}, Interactive: true},
			allowed:      true,
		},
		{
			name:         "interactive terminal shell with arguments",
			capabilities: map[string]bool{types.HostActionCpakExec: true},
			request:      CpakRequest{Arguments: []string{"environment", "shell", "--environment", "env-id", "--terminal", "--command", "/bin/bash", "--", "-i"}, Interactive: true, Rows: 41, Columns: 132},
			allowed:      true,
		},
		{
			name:         "terminal size requires an interactive request",
			capabilities: map[string]bool{types.HostActionCpakRead: true},
			request:      CpakRequest{Arguments: []string{"discover", "list"}, Rows: 41, Columns: 132},
		},
		{
			name:         "terminal size requires both dimensions",
			capabilities: map[string]bool{types.HostActionCpakExec: true},
			request:      CpakRequest{Arguments: []string{"environment", "shell", "--environment", "env-id", "--command", "/bin/bash"}, Interactive: true, Rows: 41},
		},
		{
			name:         "shell arguments require a separator",
			capabilities: map[string]bool{types.HostActionCpakExec: true},
			request:      CpakRequest{Arguments: []string{"environment", "shell", "--environment", "env-id", "--terminal", "--command", "/bin/bash", "-i"}, Interactive: true},
		},
		{
			name:         "arbitrary cpak command",
			capabilities: map[string]bool{types.HostActionCpakExec: true},
			request:      CpakRequest{Arguments: []string{"run", "github.com/example/app"}, Interactive: true},
		},
		{
			name:         "flag injection",
			capabilities: map[string]bool{types.HostActionCpakManage: true},
			request:      CpakRequest{Arguments: []string{"discover", "install", "--version"}},
		},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			_, err := validateCpakRequest(test.capabilities, "", test.request)
			if test.allowed && err != nil {
				t.Fatal(err)
			}
			if !test.allowed && err == nil {
				t.Fatal("cpak host action was accepted")
			}
		})
	}
}

func TestCpakSignalRequiresAPositivePID(t *testing.T) {
	request := CpakRequest{Arguments: []string{
		"environment", "signal", "--environment", "env-id", "--pid", "0", "--signal", "TERM",
	}}
	if _, err := validateCpakRequest(map[string]bool{types.HostActionCpakManage: true}, "", request); err == nil {
		t.Fatal("a non-positive process ID was accepted")
	}
}

func TestCpakPermissionsRequireTheirOwnCapability(t *testing.T) {
	const caller = "github.com/example/pakseal"
	permissions := map[string]bool{types.HostActionCpakPermissions: true}
	everythingElse := map[string]bool{types.HostActionCpakRead: true, types.HostActionCpakManage: true, types.HostActionCpakExec: true}
	tests := []struct {
		name         string
		capabilities map[string]bool
		request      CpakRequest
		allowed      bool
	}{
		{
			name:         "list",
			capabilities: permissions,
			request:      CpakRequest{Arguments: []string{"permissions", "list", "--json"}},
			allowed:      true,
		},
		{
			name:         "set another application",
			capabilities: permissions,
			request:      CpakRequest{Arguments: []string{"permissions", "set", "--origin", "github.com/example/app", "--package-version", "main", "--policy", "-", "--json"}},
			allowed:      true,
		},
		{
			name:         "reset another application",
			capabilities: permissions,
			request:      CpakRequest{Arguments: []string{"permissions", "reset", "--origin", "github.com/example/app", "--package-version", "main", "--json"}},
			allowed:      true,
		},
		{
			name:         "read manage and exec do not imply permissions",
			capabilities: everythingElse,
			request:      CpakRequest{Arguments: []string{"permissions", "list", "--json"}},
		},
		{
			name:         "set the caller",
			capabilities: permissions,
			request:      CpakRequest{Arguments: []string{"permissions", "set", "--origin", caller, "--package-version", "main", "--policy", "-", "--json"}},
		},
		{
			name:         "reset the caller in another case",
			capabilities: permissions,
			request:      CpakRequest{Arguments: []string{"permissions", "reset", "--origin", "GitHub.com/Example/Pakseal", "--package-version", "main", "--json"}},
		},
		{
			name:         "policy from a host file",
			capabilities: permissions,
			request:      CpakRequest{Arguments: []string{"permissions", "set", "--origin", "github.com/example/app", "--package-version", "main", "--policy", "/etc/passwd", "--json"}},
		},
		{
			name:         "flag injection",
			capabilities: permissions,
			request:      CpakRequest{Arguments: []string{"permissions", "reset", "--origin", "--json", "--package-version", "main", "--json"}},
		},
		{
			name:         "interactive",
			capabilities: permissions,
			request:      CpakRequest{Arguments: []string{"permissions", "list", "--json"}, Interactive: true},
		},
		{
			name:         "unknown operation",
			capabilities: permissions,
			request:      CpakRequest{Arguments: []string{"permissions", "edit", "--origin", "github.com/example/app"}},
		},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			_, err := validateCpakRequest(test.capabilities, caller, test.request)
			if test.allowed && err != nil {
				t.Fatal(err)
			}
			if !test.allowed && err == nil {
				t.Fatal("cpak permissions request was accepted")
			}
		})
	}
}

func TestCpakPermissionChangesRequireAKnownCaller(t *testing.T) {
	request := CpakRequest{Arguments: []string{"permissions", "reset", "--origin", "github.com/example/app", "--package-version", "main", "--json"}}
	if _, err := validateCpakRequest(map[string]bool{types.HostActionCpakPermissions: true}, "", request); err == nil {
		t.Fatal("a permission change without a caller origin was accepted")
	}
}
