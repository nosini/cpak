/*
 * Copyright (c) 2025 Fabricators and Mirko Brombin <brombin94@gmail.com>
 * SPDX-License-Identifier: LGPL-2.1-only
 */
package cmd

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/mirkobrombin/cpak/pkg/cpak"
	"github.com/mirkobrombin/cpak/pkg/types"
)

func TestInstalledVersionMatchesOriginAndVersionExactly(t *testing.T) {
	apps := []types.Application{
		{Origin: "github.com/example/app", Version: "main"},
		{Origin: "github.com/example/app", Version: "v2"},
	}
	app, err := installedVersion(apps, "GitHub.com/Example/App", "v2")
	if err != nil || app.Version != "v2" {
		t.Fatalf("selected %+v, %v", app, err)
	}
	for _, missing := range [][2]string{
		{"github.com/example/app", "v3"},
		{"github.com/example/app.git", "main"},
		{"app", "main"},
	} {
		if _, err := installedVersion(apps, missing[0], missing[1]); err == nil {
			t.Fatalf("selected an application for %v", missing)
		}
	}
}

func TestApplicationPermissionsReportTheUserOverride(t *testing.T) {
	t.Setenv("HOME", t.TempDir())
	app := types.Application{
		Origin:         "github.com/example/app",
		Name:           "Example",
		Version:        "main",
		ParsedOverride: types.Override{Network: true},
	}
	entry := applicationPermissions(app)
	if entry.Override != nil || entry.OverrideError != "" || !entry.Manifest.Network {
		t.Fatalf("permissions without an override: %+v", entry)
	}

	if err := cpak.SaveOverride(types.Override{SocketWayland: true}, app.Origin, app.Version); err != nil {
		t.Fatal(err)
	}
	entry = applicationPermissions(app)
	if entry.Override == nil || !entry.Override.SocketWayland || entry.Override.Network {
		t.Fatalf("permissions with an override: %+v", entry)
	}

	if err := cpak.RemoveOverride(app.Origin, app.Version); err != nil {
		t.Fatal(err)
	}
	if entry = applicationPermissions(app); entry.Override != nil {
		t.Fatalf("override survived a reset: %+v", entry)
	}
	if err := cpak.RemoveOverride(app.Origin, app.Version); err != nil {
		t.Fatalf("resetting twice: %v", err)
	}
}

func TestApplicationPermissionsReportAnUnreadableOverride(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	directory := filepath.Join(home, ".config/cpak/overrides/github.com/example/app/main")
	if err := os.MkdirAll(directory, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(directory, "cpak.json"), []byte(`{"unknown":true}`), 0o600); err != nil {
		t.Fatal(err)
	}
	entry := applicationPermissions(types.Application{Origin: "github.com/example/app", Version: "main"})
	if entry.Override != nil || entry.OverrideError == "" {
		t.Fatalf("unreadable override: %+v", entry)
	}
}

func TestReadPolicyJSONNamesThePolicy(t *testing.T) {
	path := filepath.Join(t.TempDir(), "policy.json")
	if err := os.WriteFile(path, []byte(`{"network":true} {}`), 0o600); err != nil {
		t.Fatal(err)
	}
	_, err := readPolicyJSON(path, "permission policy")
	if err == nil || err.Error() != "permission policy contains multiple JSON values" {
		t.Fatalf("policy error: %v", err)
	}
}
