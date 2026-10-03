/*
 * Copyright (c) 2025 Fabricators and Mirko Brombin <brombin94@gmail.com>
 * SPDX-License-Identifier: LGPL-2.1-only
 */
package cmd

import (
	"errors"
	"fmt"
	"os"
	"strings"
	"sync"

	"github.com/mirkobrombin/cpak/pkg/cpak"
	"github.com/mirkobrombin/cpak/pkg/logger"
	"github.com/mirkobrombin/cpak/pkg/tools"
	"github.com/mirkobrombin/cpak/pkg/types"
	"github.com/mirkobrombin/go-cli-builder/v3/pkg/cli"
)

// PermissionsCmd is the structured form of override for permission managers.
// It reads and replaces whole policies and never resolves aliases, so the
// origin a caller names is the origin that changes.
type PermissionsCmd struct {
	Action         string `arg:"action" help:"Action: list, set or reset"`
	Origin         string `cli:"origin,o" help:"Installed package origin"`
	PackageVersion string `cli:"package-version" help:"Installed package version"`
	Policy         string `cli:"policy" help:"Policy JSON file, or - for standard input"`
	JSON           bool   `cli:"json,j" help:"Print output in JSON format"`

	cli.Base
}

// ApplicationPermissions describes the policy of one installed version.
//
// Override is null when the owner has not written one, and then the manifest
// policy applies. OverrideError names an override that exists but cannot be
// read; a launch ignores such a file and uses the manifest policy as well.
type ApplicationPermissions struct {
	Origin        string          `json:"origin"`
	Name          string          `json:"name"`
	Version       string          `json:"version"`
	Branch        string          `json:"branch,omitempty"`
	Release       string          `json:"release,omitempty"`
	Commit        string          `json:"commit,omitempty"`
	PulledIn      bool            `json:"pulled_in,omitempty"`
	Manifest      types.Override  `json:"manifest"`
	Override      *types.Override `json:"override"`
	OverrideError string          `json:"override_error,omitempty"`
}

func (c *PermissionsCmd) Run() error {
	if c.JSON {
		logger.MachineOutputMode()
	}
	action := strings.ToLower(c.Action)
	switch action {
	case "list", "set", "reset":
	default:
		return fmt.Errorf("unknown permissions action %q", c.Action)
	}
	if action != "list" && (c.Origin == "" || c.PackageVersion == "") {
		return fmt.Errorf("%s requires --origin and --package-version", action)
	}
	if action != "set" && c.Policy != "" {
		return fmt.Errorf("%s does not accept --policy", action)
	}

	cpk, err := cpak.NewCpak()
	if err != nil {
		return err
	}
	store, err := cpak.NewStore(cpk.Options.StorePath)
	if err != nil {
		return err
	}
	// Re-enrolment opens the store itself, so the handle is released before it.
	releaseStore := sync.OnceFunc(func() { store.Close() })
	defer releaseStore()
	apps, err := store.GetApplications()
	if err != nil {
		return err
	}

	if action == "list" {
		releaseStore()
		entries := make([]ApplicationPermissions, 0, len(apps))
		for _, app := range apps {
			entries = append(entries, applicationPermissions(app))
		}
		return c.printList(entries)
	}

	app, err := installedVersion(apps, c.Origin, c.PackageVersion)
	if err != nil {
		return err
	}
	switch action {
	case "set":
		if c.Policy == "" {
			return errors.New("set requires --policy")
		}
		policy, err := readPolicyJSON(c.Policy, "permission policy")
		if err != nil {
			return err
		}
		if err = validateOverride(policy); err != nil {
			return err
		}
		if err = saveOverrideAndEnrol(cpk, policy, app.Origin, app, releaseStore); err != nil {
			return err
		}
	case "reset":
		if err = cpak.RemoveOverride(app.Origin, app.Version); err != nil {
			return err
		}
		if err = enrolOverrideChange(cpk, app.Origin, app, releaseStore); err != nil {
			return err
		}
	}
	if c.JSON {
		return printEnvironmentJSON(applicationPermissions(app))
	}
	if action == "set" {
		c.Logger.Success("Permissions saved for %s (%s)", app.Origin, app.Version)
	} else {
		c.Logger.Success("Permissions reset for %s (%s)", app.Origin, app.Version)
	}
	return nil
}

func (c *PermissionsCmd) printList(entries []ApplicationPermissions) error {
	if c.JSON {
		return printEnvironmentJSON(entries)
	}
	rows := make([][]string, 0, len(entries))
	for _, entry := range entries {
		policy := "manifest"
		if entry.Override != nil {
			policy = "user"
		} else if entry.OverrideError != "" {
			policy = "manifest (unreadable override)"
		}
		rows = append(rows, []string{entry.Name, entry.Origin, entry.Version, policy})
	}
	tools.ShowTable([]string{"Name", "Origin", "Version", "Policy"}, rows)
	return nil
}

// installedVersion selects one installed version by its exact origin.
func installedVersion(apps []types.Application, origin, version string) (types.Application, error) {
	origin = strings.ToLower(origin)
	for _, app := range apps {
		if app.Origin == origin && app.Version == version {
			return app, nil
		}
	}
	return types.Application{}, fmt.Errorf("application %s (%s) is not installed", origin, version)
}

func applicationPermissions(app types.Application) ApplicationPermissions {
	entry := ApplicationPermissions{
		Origin:   app.Origin,
		Name:     app.Name,
		Version:  app.Version,
		Branch:   app.Branch,
		Release:  app.Release,
		Commit:   app.Commit,
		PulledIn: app.PulledIn,
		Manifest: app.ParsedOverride,
	}
	override, err := cpak.LoadOverride(app.Origin, app.Version)
	switch {
	case err == nil:
		entry.Override = &override
	case !errors.Is(err, os.ErrNotExist):
		entry.OverrideError = err.Error()
	}
	return entry
}
