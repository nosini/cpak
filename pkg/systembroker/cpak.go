/*
 * Copyright (c) 2025 Fabricators and Mirko Brombin <brombin94@gmail.com>
 * SPDX-License-Identifier: LGPL-2.1-only
 */
package systembroker

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"

	"github.com/mirkobrombin/cpak/pkg/types"
)

const maxCpakArgumentsSize = 64 << 10

const TerminalRowsEnvironment = "CPAK_TERMINAL_ROWS"
const TerminalColumnsEnvironment = "CPAK_TERMINAL_COLUMNS"

func executeCpak(ctx context.Context, capabilities map[string]bool, caller string, request CpakRequest, stdin io.Reader, stdout, stderr io.Writer) (int, error) {
	arguments, err := validateCpakRequest(capabilities, caller, request)
	if err != nil {
		return 0, err
	}
	binary, err := os.Executable()
	if err != nil {
		return 0, fmt.Errorf("locate cpak executable: %w", err)
	}
	binary, err = filepath.EvalSymlinks(binary)
	if err != nil {
		return 0, fmt.Errorf("resolve cpak executable: %w", err)
	}
	command := exec.CommandContext(ctx, binary, arguments...)
	command.Stdin = stdin
	command.Stdout = stdout
	command.Stderr = stderr
	if request.Rows != 0 {
		command.Env = mergeEnvironment(os.Environ(), []string{
			TerminalRowsEnvironment + "=" + strconv.Itoa(int(request.Rows)),
			TerminalColumnsEnvironment + "=" + strconv.Itoa(int(request.Columns)),
		})
	}
	if err = command.Run(); err != nil {
		var exitErr *exec.ExitError
		if errors.As(err, &exitErr) {
			return exitErr.ExitCode(), nil
		}
		return 0, fmt.Errorf("run cpak host action: %w", err)
	}
	return 0, nil
}

// validateCpakRequest admits one of the closed argument shapes below. caller is
// the origin of the requesting application.
func validateCpakRequest(capabilities map[string]bool, caller string, request CpakRequest) ([]string, error) {
	if (request.Rows == 0) != (request.Columns == 0) || (!request.Interactive && request.Rows != 0) {
		return nil, errors.New("invalid cpak terminal size")
	}
	arguments := request.Arguments
	if len(arguments) < 2 || len(arguments) > 64 {
		return nil, errors.New("invalid cpak host action")
	}
	total := 0
	for _, argument := range arguments {
		total += len(argument)
		if argument == "" || strings.ContainsAny(argument, "\x00\r\n") {
			return nil, errors.New("invalid cpak host action")
		}
	}
	if total > maxCpakArgumentsSize {
		return nil, errors.New("invalid cpak host action")
	}

	var capability string
	switch arguments[0] {
	case "discover":
		if request.Interactive {
			return nil, errors.New("cpak discovery is not interactive")
		}
		switch arguments[1] {
		case "list":
			if len(arguments) != 2 {
				return nil, errors.New("invalid cpak discovery request")
			}
			capability = types.HostActionCpakRead
		case "install":
			if len(arguments) != 3 || !validCpakValue(arguments[2], 512) {
				return nil, errors.New("invalid cpak discovery request")
			}
			capability = types.HostActionCpakManage
		default:
			return nil, errors.New("unsupported cpak discovery request")
		}
	case "environment":
		var err error
		capability, err = validateCpakEnvironmentArguments(arguments, request.Interactive)
		if err != nil {
			return nil, err
		}
	case "permissions":
		var err error
		capability, err = validateCpakPermissionsArguments(arguments, request.Interactive, caller)
		if err != nil {
			return nil, err
		}
	default:
		return nil, errors.New("unsupported cpak host action")
	}
	if !capabilities[capability] {
		return nil, fmt.Errorf("cpak %s actions are not permitted", capability)
	}
	return append([]string{}, arguments...), nil
}

func validateCpakEnvironmentArguments(arguments []string, interactive bool) (string, error) {
	switch arguments[1] {
	case "list":
		if interactive || !equalArguments(arguments[2:], "--json") {
			return "", errors.New("invalid cpak environment request")
		}
		return types.HostActionCpakRead, nil
	case "permissions", "processes", "application-exports":
		if interactive || len(arguments) != 5 || arguments[2] != "--environment" || !validCpakValue(arguments[3], 160) || arguments[4] != "--json" {
			return "", errors.New("invalid cpak environment request")
		}
		return types.HostActionCpakRead, nil
	case "signals":
		if interactive || !equalArguments(arguments[2:], "--json") {
			return "", errors.New("invalid cpak environment request")
		}
		return types.HostActionCpakRead, nil
	case "create":
		if interactive || len(arguments) != 7 || arguments[2] != "--name" || !validCpakValue(arguments[3], 80) || arguments[4] != "--origin" || !validCpakValue(arguments[5], 512) || arguments[6] != "--json" {
			return "", errors.New("invalid cpak environment request")
		}
		return types.HostActionCpakManage, nil
	case "policy":
		if interactive || len(arguments) != 7 || arguments[2] != "--environment" || !validCpakValue(arguments[3], 160) || arguments[4] != "--policy" || arguments[5] != "-" || arguments[6] != "--json" {
			return "", errors.New("invalid cpak environment request")
		}
		return types.HostActionCpakManage, nil
	case "stop", "delete":
		if interactive || len(arguments) != 4 || arguments[2] != "--environment" || !validCpakValue(arguments[3], 160) {
			return "", errors.New("invalid cpak environment request")
		}
		return types.HostActionCpakManage, nil
	case "export-application":
		if interactive || len(arguments) != 9 || arguments[2] != "--environment" || !validCpakValue(arguments[3], 160) || arguments[4] != "--application" || !validCpakValue(arguments[5], 4096) || arguments[6] != "--application-data" || arguments[7] != "-" || arguments[8] != "--json" {
			return "", errors.New("invalid cpak environment request")
		}
		return types.HostActionCpakManage, nil
	case "unexport-application":
		if interactive || len(arguments) != 7 || arguments[2] != "--environment" || !validCpakValue(arguments[3], 160) || arguments[4] != "--application" || !validCpakValue(arguments[5], 4096) || arguments[6] != "--json" {
			return "", errors.New("invalid cpak environment request")
		}
		return types.HostActionCpakManage, nil
	case "signal":
		if interactive || len(arguments) != 8 || arguments[2] != "--environment" || !validCpakValue(arguments[3], 160) || arguments[4] != "--pid" || arguments[6] != "--signal" || !validCpakValue(arguments[7], 32) {
			return "", errors.New("invalid cpak environment request")
		}
		pid, err := strconv.Atoi(arguments[5])
		if err != nil || pid <= 0 {
			return "", errors.New("invalid cpak environment process")
		}
		return types.HostActionCpakManage, nil
	case "shell":
		commandOption := 4
		terminal := len(arguments) > commandOption && arguments[commandOption] == "--terminal"
		if terminal {
			commandOption++
		}
		if (terminal && !interactive) || len(arguments) < commandOption+2 || arguments[2] != "--environment" || !validCpakValue(arguments[3], 160) || arguments[commandOption] != "--command" || !validCpakValue(arguments[commandOption+1], 4096) {
			return "", errors.New("invalid cpak environment request")
		}
		extra := arguments[commandOption+2:]
		if len(extra) > 0 && (len(extra) < 2 || extra[0] != "--") {
			return "", errors.New("invalid cpak environment request")
		}
		return types.HostActionCpakExec, nil
	default:
		return "", errors.New("unsupported cpak environment request")
	}
}

// validateCpakPermissionsArguments admits the permission manager operations.
//
// Changing another application's policy is as strong as the widest policy it
// could be given, which is why this is a capability of its own. The one thing
// the broker can still refuse is a change to the caller's own policy: without
// that, a permission manager could widen its own sandbox with one request.
func validateCpakPermissionsArguments(arguments []string, interactive bool, caller string) (string, error) {
	if interactive {
		return "", errors.New("cpak permission requests are not interactive")
	}
	switch arguments[1] {
	case "list":
		if !equalArguments(arguments[2:], "--json") {
			return "", errors.New("invalid cpak permissions request")
		}
	case "set":
		if len(arguments) != 9 || arguments[2] != "--origin" || !validCpakValue(arguments[3], 512) || arguments[4] != "--package-version" || !validCpakValue(arguments[5], 160) || arguments[6] != "--policy" || arguments[7] != "-" || arguments[8] != "--json" {
			return "", errors.New("invalid cpak permissions request")
		}
	case "reset":
		if len(arguments) != 7 || arguments[2] != "--origin" || !validCpakValue(arguments[3], 512) || arguments[4] != "--package-version" || !validCpakValue(arguments[5], 160) || arguments[6] != "--json" {
			return "", errors.New("invalid cpak permissions request")
		}
	default:
		return "", errors.New("unsupported cpak permissions request")
	}
	if arguments[1] != "list" && (caller == "" || strings.EqualFold(arguments[3], caller)) {
		return "", errors.New("an application cannot change its own permissions")
	}
	return types.HostActionCpakPermissions, nil
}

func validCpakValue(value string, limit int) bool {
	return value != "" && len(value) <= limit && !strings.HasPrefix(value, "-") && !strings.ContainsAny(value, "\x00\r\n")
}

func equalArguments(arguments []string, expected ...string) bool {
	if len(arguments) != len(expected) {
		return false
	}
	for index := range arguments {
		if arguments[index] != expected[index] {
			return false
		}
	}
	return true
}
