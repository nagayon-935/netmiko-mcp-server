"""Device inventory: the Device model and TOML-based inventory loading."""

import logging
import tomllib
from collections.abc import Iterator
from contextlib import contextmanager
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from netmiko import ConnectHandler
from netmiko.ssh_dispatcher import platforms, telnet_platforms

from credential_crypto import decrypt_value, is_encrypted

logger = logging.getLogger("netmiko-mcp-server")

# TOML keys that are not device definitions and must be skipped when parsing
# device entries out of the inventory file. inventory_builder imports this so
# the two modules cannot drift apart.
RESERVED_KEYS = frozenset({"default", "groups"})

# Every platform name netmiko accepts, shared with inventory_builder.
VALID_DEVICE_TYPES: tuple[str, ...] = tuple(platforms) + tuple(telnet_platforms)

# Optional free-text device fields that are safe to expose to clients.
METADATA_FIELDS = ("site", "role", "environment", "description")

# Device fields that may hold an encrypted (`enc:`-prefixed) value.
_ENCRYPTABLE_FIELDS = ("password", "secret")

# Set by main() from the CLI's positional tomlpath argument before the first
# tool call. load_config_toml() re-reads this file on every call so config
# changes take effect without a server restart.
tomlpath: str | None = None


@dataclass
class Device:
    name: str
    hostname: str
    device_type: str
    username: str | None
    password: str | None
    port: int
    secret: str | None
    use_keys: bool
    key_file: str | None
    pre_commands: list[str]
    ansi_escape_codes: bool
    conn_timeout: int
    read_timeout_override: int
    site: str | None
    role: str | None
    environment: str | None
    description: str | None
    tags: list[str]

    def __init__(
        self,
        name: str = "",
        hostname: str = "",
        device_type: str = "",
        username: str | None = None,
        password: str | None = None,
        port: int | None = None,
        secret: str | None = None,
        use_keys: bool = False,
        key_file: str | None = None,
        pre_commands: list[str] | None = None,
        ansi_escape_codes: bool = False,
        conn_timeout: int = 5,
        read_timeout_override: int = 20,
        site: str | None = None,
        role: str | None = None,
        environment: str | None = None,
        description: str | None = None,
        tags: list[str] | None = None,
    ) -> None:
        if name == "all":
            raise ValueError("'all' is reserved for targeting every device")
        for field, value in {
            "site": site,
            "role": role,
            "environment": environment,
            "description": description,
        }.items():
            if value is not None and not isinstance(value, str):
                raise ValueError(f"'{field}' must be a string")
        if tags is not None and (
            not isinstance(tags, list)
            or not all(isinstance(tag, str) and tag.strip() for tag in tags)
        ):
            raise ValueError("'tags' must be an array of non-empty strings")
        if pre_commands is not None and (
            not isinstance(pre_commands, list)
            or not all(isinstance(cmd, str) and cmd.strip() for cmd in pre_commands)
        ):
            raise ValueError("'pre_commands' must be an array of non-empty strings")
        if device_type not in VALID_DEVICE_TYPES:
            raise ValueError(f"name:{name}, invalid device_type: '{device_type}'")

        if port is None:
            port = 23 if device_type in telnet_platforms else 22

        self.name = name
        self.hostname = hostname
        self.device_type = device_type
        self.username = username
        self.password = password
        self.port = port
        self.secret = secret
        self.use_keys = use_keys
        self.key_file = key_file
        self.pre_commands = pre_commands or []
        self.ansi_escape_codes = ansi_escape_codes
        self.conn_timeout = conn_timeout
        self.read_timeout_override = read_timeout_override
        self.site = site
        self.role = role
        self.environment = environment
        self.description = description
        self.tags = list(dict.fromkeys(tags or []))

    def json(self) -> dict[str, Any]:
        result: dict[str, Any] = {
            "name": self.name,
            "hostname": self.hostname,
            "device_type": self.device_type,
            "port": self.port,
        }
        for field in METADATA_FIELDS:
            value = getattr(self, field)
            if value:
                result[field] = value
        if self.tags:
            result["tags"] = list(self.tags)
        return result

    @property
    def connect_kwargs(self) -> dict[str, Any]:
        kwargs: dict[str, Any] = {
            "host": self.hostname,
            "device_type": self.device_type,
            "port": self.port,
            "conn_timeout": self.conn_timeout,
            "read_timeout_override": self.read_timeout_override,
        }
        if self.username is not None:
            kwargs["username"] = self.username
        if self.password is not None:
            kwargs["password"] = self.password
        if self.secret is not None:
            kwargs["secret"] = self.secret
        if self.use_keys:
            kwargs["use_keys"] = True
        if self.key_file:
            kwargs["key_file"] = self.key_file
        return kwargs

    def _maybe_enable(self, conn: Any) -> None:
        if self.secret:
            try:
                conn.enable()
            except Exception as exc:  # pragma: no cover - vendor/device-specific
                logger.warning("enable() failed for %s: %s", self.name, exc)

    def _apply_session_options(self, conn: Any) -> None:
        if self.ansi_escape_codes:
            conn.ansi_escape_codes = True

    def _run_pre_commands(self, conn: Any) -> None:
        for cmd in self.pre_commands:
            try:
                conn.send_command(cmd, expect_string=r"#")
            except Exception as exc:
                logger.warning(
                    "pre_command failed for %s (%s): %s", self.name, cmd, exc
                )

    @contextmanager
    def _open_session(self) -> Iterator[Any]:
        with ConnectHandler(**self.connect_kwargs) as conn:
            self._apply_session_options(conn)
            self._maybe_enable(conn)
            self._run_pre_commands(conn)
            yield conn

    def send_command(self, cmd: str, use_textfsm: bool = False) -> Any:
        with self._open_session() as conn:
            output = conn.send_command(cmd, use_textfsm=use_textfsm)
        return output if isinstance(output, (list, dict)) else str(output)

    def send_config_set_and_commit_and_save(self, cmds: list[str]) -> str:
        with self._open_session() as conn:
            output = conn.send_config_set(cmds)
            try:
                output += conn.commit()
            except AttributeError:
                pass

            try:
                output += conn.save_config()
            except NotImplementedError:
                pass

        return output


def _read_toml(path: str | Path) -> dict[str, Any]:
    with open(path, "rb") as f:
        return tomllib.load(f)


def _load_toml() -> dict[str, Any]:
    if not tomlpath:
        raise RuntimeError("config toml is not specified")
    return _read_toml(tomlpath)


def _parse_devices(data: dict[str, Any]) -> dict[str, Device]:
    devs: dict[str, Device] = {}
    default_args = data.get("default", {})
    if not isinstance(default_args, dict):
        raise ValueError("'default' must be a table of device defaults")

    for name, v in data.items():
        if name in RESERVED_KEYS:
            continue
        if not isinstance(v, dict):
            raise ValueError(f"unexpected value in toml: {v}")

        v = {**default_args, **v}
        if "name" in v and v["name"] != name:
            raise ValueError(f"device '{name}' cannot override its registered name")
        v.setdefault("name", name)

        for field in _ENCRYPTABLE_FIELDS:
            value = v.get(field)
            if isinstance(value, str) and is_encrypted(value):
                v[field] = decrypt_value(value)

        devs[name] = Device(**v)

    return devs


def _parse_groups(data: dict[str, Any]) -> dict[str, list[str]]:
    groups = data.get("groups", {})
    if not isinstance(groups, dict):
        raise ValueError("'groups' must be a table of group_name = [device names]")
    for name, members in groups.items():
        if not isinstance(members, list) or not all(
            isinstance(member, str) for member in members
        ):
            raise ValueError(f"group '{name}' must be an array of device names")
    return groups


class TargetNotFoundError(ValueError):
    """A device or group name does not resolve against a readable inventory."""


@dataclass(frozen=True)
class Inventory:
    """Devices and groups parsed from one version of the inventory file."""

    devices: dict[str, Device]
    groups: dict[str, list[str]]

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> "Inventory":
        """Build an inventory from already-parsed TOML data."""
        return cls(devices=_parse_devices(data), groups=_parse_groups(data))

    def describe_groups(self) -> dict[str, list[str]]:
        """Validate group names and return deduplicated member device names."""
        resolved: dict[str, list[str]] = {}
        for group in self.groups:
            if group == "all" or group in self.devices:
                raise ValueError(
                    f"group '{group}' conflicts with a device or reserved target"
                )
            resolved[group] = self.get_device_names(group)
        return resolved

    def describe_devices(self) -> list[dict[str, Any]]:
        """Expose public metadata and memberships, never connection credentials."""
        memberships: dict[str, list[str]] = {name: [] for name in self.devices}
        for group, members in self.describe_groups().items():
            for name in members:
                memberships[name].append(group)
        return [
            {**device.json(), "groups": memberships[name]}
            for name, device in self.devices.items()
        ]

    def find_devices(
        self,
        query: str = "",
        *,
        site: str | None = None,
        role: str | None = None,
        environment: str | None = None,
        group: str | None = None,
        tag: str | None = None,
    ) -> list[dict[str, Any]]:
        """Return candidates by public metadata; never resolve fuzzy execution targets."""
        needle = query.strip().casefold()
        exact_filters = tuple(
            (field, value.strip().casefold())
            for field, value in (
                ("site", site),
                ("role", role),
                ("environment", environment),
            )
            if value is not None
        )
        group_filter = group.strip().casefold() if group is not None else None
        tag_filter = tag.strip().casefold() if tag is not None else None

        matches = []
        for device in self.describe_devices():
            if any(
                device.get(field, "").casefold() != expected
                for field, expected in exact_filters
            ):
                continue
            if group_filter is not None and not any(
                name.casefold() == group_filter for name in device["groups"]
            ):
                continue
            if tag_filter is not None and not any(
                name.casefold() == tag_filter for name in device.get("tags", [])
            ):
                continue
            searchable = [
                str(device.get(field, ""))
                for field in ("name", "hostname", "device_type", *METADATA_FIELDS)
            ]
            searchable.extend(device["groups"])
            searchable.extend(device.get("tags", []))
            if not needle or any(needle in value.casefold() for value in searchable):
                matches.append(device)
        return matches

    def get_device_names(self, device_or_group: str) -> list[str]:
        if device_or_group == "all":
            return list(self.devices)
        if device_or_group in self.devices:
            return [device_or_group]
        if device_or_group in self.groups:
            names = self.groups[device_or_group]
            unknown = [name for name in names if name not in self.devices]
            if unknown:
                raise TargetNotFoundError(
                    f"group '{device_or_group}' references unknown device(s): {unknown}"
                )
            return list(dict.fromkeys(names))
        raise TargetNotFoundError(f"no device or group named '{device_or_group}'")


def load_inventory(path: str | Path | None = None) -> Inventory:
    """Re-read the inventory once, keeping device and group resolution consistent.

    Reads the server's configured tomlpath unless another path is given.
    """
    return Inventory.from_dict(_load_toml() if path is None else _read_toml(path))


def load_config_toml() -> dict[str, Device]:
    return _parse_devices(_load_toml())


def load_groups() -> dict[str, list[str]]:
    """Return the `[groups]` table mapping group name to a list of device names."""
    return _parse_groups(_load_toml())


def get_device_names(device_or_group: str) -> list[str]:
    """Resolve a device name, group name, or 'all' to a list of device names.

    Raises TargetNotFoundError if device_or_group is none of the above, or if a group
    references a device name that is not defined in the inventory.
    """
    return load_inventory().get_device_names(device_or_group)
