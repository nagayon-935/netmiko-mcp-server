"""MCP tool definitions for the netmiko MCP server."""

import json
import logging
from collections.abc import Callable
from concurrent.futures import ThreadPoolExecutor, as_completed
from typing import Any

from mcp.server.fastmcp import FastMCP
from netmiko import exceptions
from paramiko.ssh_exception import AuthenticationException, SSHException

import output_store
from audit import (
    OUTCOME_CONNECTION_ERROR,
    OUTCOME_SUCCESS,
    log_command_attempt,
    log_connection_outcome,
)
from inventory import (
    Device,
    TargetNotFoundError,
    get_device_names,
    load_config_toml,
    load_inventory,
)
from security import (
    CommandPolicy,
    ValidationResult,
    validate_command,
    validate_config_command,
)
from tool_results import DeviceResults, ToolFailure, structured_tool

logger = logging.getLogger("netmiko-mcp-server")

# netmiko's exception hierarchy is inconsistent: most of its exceptions derive
# from NetmikoBaseException, but NetmikoTimeoutException and
# NetmikoAuthenticationException derive from paramiko's SSHException instead
# (kept that way for backwards compatibility with paramiko-based code). Catch
# both hierarchies together so device-unreachable and bad-credential errors
# surface as a clean "Connection Error" response instead of an unhandled
# exception.
CONNECTION_ERRORS = (exceptions.NetmikoBaseException, SSHException, OSError)

# Errors raised while reading or validating the inventory file.
INVENTORY_ERRORS = (OSError, ValueError, TypeError, RuntimeError)

# Set by main() at startup from CLI arguments.
enable_config: bool = False
command_policy: CommandPolicy = CommandPolicy()
config_command_policy: CommandPolicy = CommandPolicy()
output_save_threshold: int = 1000
max_workers: int = 10

mcp = FastMCP("netmiko server", dependencies=["netmiko"])


def _inventory_failure() -> ToolFailure:
    return ToolFailure(
        "Inventory Error: device inventory or credentials could not be loaded.",
        code="INVENTORY_UNAVAILABLE",
        next_action="Check the inventory file, device types, group references, and inventory encryption key on the server.",
    )


def _target_not_found(exc: TargetNotFoundError) -> ToolFailure:
    return ToolFailure(
        f"Inventory Error: {exc}",
        code="TARGET_NOT_FOUND",
        next_action="Select an exact registered device or group, and check its members.",
    )


def _command_denied_failure(kind: str, reason: str, next_action: str) -> ToolFailure:
    return ToolFailure(
        f"Security Error: {kind} is not permitted ({reason}).",
        code=reason,
        next_action=next_action,
    )


def _show_command_denied(reason: str) -> ToolFailure:
    return _command_denied_failure(
        "command",
        reason,
        "Ask the server operator to review the command policy; do not bypass the deny rules.",
    )


def _device_not_found(name: str, context: str) -> ToolFailure:
    message = f"Error: no device named '{name}'"
    logger.warning("%s: %s", context, message)
    return ToolFailure(
        message,
        code="DEVICE_NOT_FOUND",
        next_action="Use get_network_device_list and select an exact registered device name.",
    )


def _connection_failure(exc: Exception, *, configuration: bool = False) -> ToolFailure:
    if isinstance(exc, AuthenticationException):
        code = "AUTHENTICATION_FAILED"
        action = (
            "Check the device account, password or SSH key, and enable credentials."
        )
        retryable = False
    elif isinstance(
        exc, (exceptions.NetmikoTimeoutException, exceptions.ReadTimeout, TimeoutError)
    ):
        code = "CONNECTION_TIMEOUT"
        action = (
            "Check device reachability and server connection/read timeout settings."
        )
        retryable = True
    else:
        code = "CONNECTION_FAILED"
        action = "Check device reachability, SSH/Telnet settings, and key-file access."
        retryable = True
    if configuration:
        action += " Inspect the device configuration before retrying; some commands may already have been applied."
        retryable = False
    return ToolFailure(
        "Connection Error: " + code.lower().replace("_", " "),
        code=code,
        next_action=action,
        retryable=retryable,
        execution_state="unknown" if configuration else "not_completed",
    )


@structured_tool(mcp, json_string=True)
def get_network_device_list() -> str:
    """
    List all network devices that are controllable through this netmiko MCP server.
    """
    logger.info("device list requested")
    try:
        snapshot = load_inventory()
        return json.dumps(snapshot.describe_devices())
    except INVENTORY_ERRORS:
        return _inventory_failure()


@structured_tool(mcp)
def get_network_group_list() -> dict[str, Any]:
    """List groups and their exact registered device names without connecting.

    Use these exact names with execution tools. The special target 'all'
    selects every device and is not a registered group.
    """
    try:
        return load_inventory().describe_groups()
    except INVENTORY_ERRORS:
        return {"error": _inventory_failure()}


@structured_tool(mcp)
def find_network_devices(
    query: str = "",
    site: str | None = None,
    role: str | None = None,
    environment: str | None = None,
    group: str | None = None,
    tag: str | None = None,
    limit: int = 20,
) -> dict[str, Any]:
    """Search device candidates by public inventory metadata without executing.

    query is a case-insensitive substring across public fields and group/tag
    names. Other filters are case-insensitive exact matches and combine with
    AND. limit must be 1-100. If requires_selection is true, present choices
    to the user; never automatically execute on a fuzzy or ambiguous name.
    Use the exact registered name from a selected match for execution.
    """
    if not 1 <= limit <= 100:
        return {
            "error": ToolFailure(
                "Error: limit must be between 1 and 100.",
                code="INVALID_SEARCH_LIMIT",
                next_action="Use a limit between 1 and 100.",
            )
        }
    try:
        snapshot = load_inventory()
        matches = snapshot.find_devices(
            query, site=site, role=role, environment=environment, group=group, tag=tag
        )
    except INVENTORY_ERRORS:
        return {"error": _inventory_failure()}
    return {
        "matches": matches[:limit],
        "total": len(matches),
        "truncated": len(matches) > limit,
        "requires_selection": len(matches) > 1,
        "executed": False,
    }


def _audit_validation(
    tool: str, device: str, command: str, result: ValidationResult
) -> None:
    """Record a policy decision; call before acting on it, even when denied."""
    log_command_attempt(
        tool=tool,
        device=device,
        command=command,
        verdict="ALLOWED" if result.allowed else "DENIED",
        reason=result.reason,
    )


def _run_audited(
    tool: str,
    device_name: str,
    command: str,
    operation: Callable[[], Any],
    *,
    configuration: bool = False,
) -> Any:
    """Run a device operation and record its outcome.

    Returns the operation's output, or a ToolFailure on a connection error.
    """
    try:
        output = operation()
        log_connection_outcome(
            tool=tool, device=device_name, command=command, outcome=OUTCOME_SUCCESS
        )
        return output
    except CONNECTION_ERRORS as exc:
        log_connection_outcome(
            tool=tool,
            device=device_name,
            command=command,
            outcome=OUTCOME_CONNECTION_ERROR,
            detail=type(exc).__name__,
        )
        return _connection_failure(exc, configuration=configuration)


def _maybe_save_output(
    device_name: str, command: str, output: Any, save_output: bool
) -> Any:
    """Persist output to disk when explicitly requested or when it exceeds
    output_save_threshold lines, returning a short pointer message instead of
    the raw output in either case. Otherwise returns output unchanged.
    """
    if save_output:
        saved_name = output_store.save_output(device_name, command, output)
        return f"Output saved as '{saved_name}'."

    as_str = output_store.format_output(output)
    line_count = len(as_str.splitlines())
    if line_count > output_save_threshold:
        saved_name = output_store.save_output(device_name, command, output)
        return (
            f"Output too large to return inline ({line_count:,} lines, exceeds "
            f"output_save_threshold of {output_save_threshold:,}). Automatically "
            f"saved as '{saved_name}'. Use read_device_output to retrieve it."
        )
    return output


def _execute_show_command(
    tool: str,
    device_name: str,
    device: Device,
    normalized_command: str,
    original_command: str,
    use_textfsm: bool,
    save_output: bool,
) -> Any:
    """Run normalized_command on device and return its (possibly saved) output.

    Shared by send_command_and_get_output and send_command_to_group so both
    tools apply the same connection-error handling, audit logging, and
    output-size policy.
    """
    output = _run_audited(
        tool,
        device_name,
        original_command,
        lambda: device.send_command(normalized_command, use_textfsm=use_textfsm),
    )
    if isinstance(output, ToolFailure):
        return output

    try:
        return _maybe_save_output(device_name, original_command, output, save_output)
    except (OSError, ValueError):
        return ToolFailure(
            "Error: device command completed but its output could not be saved.",
            code="OUTPUT_SAVE_FAILED",
            next_action="Check the output directory permissions and safe device paths. The command has already completed.",
            execution_state="completed",
        )


@structured_tool(mcp)
def send_command_and_get_output(
    name: str, command: str, use_textfsm: bool = False, save_output: bool = False
) -> Any:
    """
    Connect to a network device and execute a single command.

    Args:
        name: The exact device name from the inventory.
        command: The CLI command to execute.
        use_textfsm: If True, attempt to parse the output into structured JSON
            data using ntc-templates. Falls back to raw text if no template matches.
        save_output: If True, always save output to disk and return the filename
            instead of the raw output.

    If save_output is False and the output exceeds output_save_threshold lines
    (default 1000), it is automatically saved to disk instead. Use
    list_device_outputs and read_device_output to retrieve saved content.
    """
    result = validate_command(command, command_policy)
    _audit_validation("send_command_and_get_output", name, command, result)
    if not result.allowed:
        logger.warning("blocked command for %s: %s (%s)", name, command, result.reason)
        return _show_command_denied(result.reason)

    try:
        devs = load_config_toml()
    except INVENTORY_ERRORS:
        return _inventory_failure()
    if name not in devs:
        return _device_not_found(name, "get_output")

    return _execute_show_command(
        tool="send_command_and_get_output",
        device_name=name,
        device=devs[name],
        normalized_command=result.normalized_command,
        original_command=command,
        use_textfsm=use_textfsm,
        save_output=save_output,
    )


@structured_tool(mcp)
def send_command_to_group(
    device_or_group: str,
    command: str,
    use_textfsm: bool = False,
    save_output: bool = False,
) -> dict[str, Any]:
    """
    Execute a command concurrently across a group of devices.

    Args:
        device_or_group: A device name, a group name defined in the inventory's
            [groups] table, or 'all' for every device in the inventory.
        command: The CLI command to execute on each device.
        use_textfsm: If True, attempt to return parsed structured JSON data.
        save_output: If True, save per-device output to files instead of
            returning raw output.

    Returns:
        A dict mapping each device name to its output (or an error string).
    """
    result = validate_command(command, command_policy)
    _audit_validation(
        "send_command_to_group", f"GROUP:{device_or_group}", command, result
    )
    if not result.allowed:
        return {"error": _show_command_denied(result.reason)}

    try:
        inventory = load_inventory()
    except INVENTORY_ERRORS:
        return {"error": _inventory_failure()}
    try:
        device_names = inventory.get_device_names(device_or_group)
    except TargetNotFoundError as exc:
        return {"error": _target_not_found(exc)}

    devs = inventory.devices
    results = DeviceResults()

    with ThreadPoolExecutor(max_workers=max_workers) as executor:
        future_to_name = {
            executor.submit(
                _execute_show_command,
                "send_command_to_group",
                device_name,
                devs[device_name],
                result.normalized_command,
                command,
                use_textfsm,
                save_output,
            ): device_name
            for device_name in device_names
        }
        for future in as_completed(future_to_name):
            device_name = future_to_name[future]
            results[device_name] = future.result()

    return results


@structured_tool(mcp, json_string=True)
def list_device_outputs(device_or_group: str) -> str:
    """
    List saved output files for a device, group, or 'all'.

    Returns a JSON object mapping each device name to a list of saved
    filenames (newest first).
    """
    try:
        device_names = get_device_names(device_or_group)
    except TargetNotFoundError as exc:
        return _target_not_found(exc)
    except INVENTORY_ERRORS:
        return _inventory_failure()
    try:
        outputs = {name: output_store.list_outputs(name) for name in device_names}
    except ValueError as e:
        return ToolFailure(
            str(e),
            code="UNSAFE_OUTPUT_PATH",
            next_action="Use a safe device directory inside the configured output directory.",
        )
    except OSError:
        return ToolFailure(
            "Error: saved outputs cannot be listed.",
            code="OUTPUT_READ_FAILED",
            next_action="Check output directory permissions.",
        )
    return json.dumps(outputs)


@structured_tool(mcp)
def read_device_output(
    device_name: str, filename: str, offset: int = 0, limit: int = 500
) -> str:
    """
    Read a previously saved output file for a device, with pagination.

    Args:
        device_name: The device name whose output directory to read from.
        filename: The exact filename as returned by list_device_outputs.
        offset: Line number to start reading from (0-indexed). Defaults to 0.
        limit: Maximum number of lines to return. Defaults to 500.
    """
    return output_store.read_output(device_name, filename, offset, limit)


@structured_tool(mcp)
def set_config_commands_and_commit_or_save(name: str, commands: list[str]) -> str:
    """
    Send configuration commands to a network device specified by the name.

    Disabled by default; start the server with --enable-config to allow this
    tool. Each command is validated against config_allowed_commands /
    config_denied_commands (from --commands-file) before anything is sent to
    the device; if any single command is denied, none of them are sent.
    Certain state-changing commands (interface shutdown, clear)
    are always denied regardless of configuration.
    """
    tool = "set_config_commands_and_commit_or_save"
    joined_commands = "; ".join(commands)

    if not enable_config:
        log_command_attempt(
            tool=tool,
            device=name,
            command=joined_commands,
            verdict="DENIED",
            reason="CONFIG_MODE_DISABLED",
        )
        return ToolFailure(
            "Error: configuration changes are disabled by default. Start the server with --enable-config to allow this tool.",
            code="CONFIG_MODE_DISABLED",
            next_action="Ask the server operator whether configuration changes should be enabled.",
        )

    if not commands:
        log_command_attempt(
            tool=tool,
            device=name,
            command=joined_commands,
            verdict="DENIED",
            reason="EMPTY_CONFIG_COMMANDS",
        )
        return ToolFailure(
            "Security Error: at least one configuration command is required.",
            code="EMPTY_CONFIG_COMMANDS",
            next_action="Supply the intended configuration commands for review.",
        )

    normalized_commands: list[str] = []
    for cmd in commands:
        result = validate_config_command(cmd, config_command_policy)
        _audit_validation(tool, name, cmd, result)
        if not result.allowed:
            logger.warning(
                "blocked config command for %s: %s (%s)", name, cmd, result.reason
            )
            return _command_denied_failure(
                "config command",
                result.reason,
                "Review the complete batch with the server operator; no commands were sent.",
            )
        normalized_commands.append(result.normalized_command)

    try:
        devs = load_config_toml()
    except INVENTORY_ERRORS:
        return _inventory_failure()
    if name not in devs:
        return _device_not_found(name, "set_config")

    ret = _run_audited(
        tool,
        name,
        joined_commands,
        lambda: devs[name].send_config_set_and_commit_and_save(normalized_commands),
        configuration=True,
    )

    logger.info("set: name=%s commands=%s", name, commands)

    return ret
