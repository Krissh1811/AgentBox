"""Policy loading and the per-call decision. Everything fails closed."""
import math
from dataclasses import dataclass

import yaml

from . import shellparse

TOOLS = {"read_file": ("path",), "write_file": ("path", "content"), "shell": ("command",)}
MAX_ARG_CHARS = 1_000_000


class PolicyError(ValueError):
    pass


@dataclass
class Policy:
    allowed: tuple
    allowed_commands: tuple
    require_approval: tuple
    max_tool_calls: int = 20
    max_seconds: float = 120.0


@dataclass
class Decision:
    decision: str  # allowed | blocked | needs_approval
    reason: str
    parsed: list = None  # parsed shell command, for the executor


def _section(parent, key):
    value = parent.get(key)
    if value is None:
        return {}
    if not isinstance(value, dict):
        raise PolicyError(f"'{key}' must be a mapping")
    return value


def _names(parent, key):
    value = parent.get(key)
    if value is None:
        return ()
    if not isinstance(value, list) or not all(isinstance(v, str) for v in value):
        raise PolicyError(f"'{key}' must be a list of strings")
    return tuple(value)


def _number(parent, key, default, integer=False):
    value = parent.get(key, default)
    if isinstance(value, bool) or not isinstance(value, (int, float)) \
            or not math.isfinite(value) or value < 0 or (integer and int(value) != value):
        raise PolicyError(f"'{key}' must be a non-negative {'integer' if integer else 'number'}")
    return int(value) if integer else float(value)


def load(path):
    try:
        with open(path, encoding="utf-8") as f:
            data = yaml.safe_load(f)
    except (OSError, UnicodeError, yaml.YAMLError, RecursionError) as e:
        raise PolicyError(f"cannot read policy: {e}") from None
    if not isinstance(data, dict):
        raise PolicyError("policy must be a mapping")
    tools, budget = _section(data, "tools"), _section(data, "budget")
    return Policy(
        allowed=_names(tools, "allowed"),
        allowed_commands=_names(_section(tools, "shell"), "allowed_commands"),
        require_approval=_names(tools, "require_approval"),
        max_tool_calls=_number(budget, "max_tool_calls", 20, integer=True),
        max_seconds=_number(budget, "max_seconds", 120),
    )


def check(policy, name, args):
    if name not in TOOLS:
        return Decision("blocked", f"unknown tool {name!r}")
    if name not in policy.allowed:
        return Decision("blocked", f"tool '{name}' is not in tools.allowed")
    if not isinstance(args, dict):
        return Decision("blocked", "args must be an object")
    for key in TOOLS[name]:
        value = args.get(key)
        if not isinstance(value, str):
            return Decision("blocked", f"argument '{key}' must be a string")
        if len(value) > MAX_ARG_CHARS:
            return Decision("blocked", f"argument '{key}' is too long")
    parsed = None
    if name == "shell":
        try:
            parsed = shellparse.parse(args["command"])
        except shellparse.ShellError as e:
            return Decision("blocked", f"shell syntax rejected: {e}")
        for cmd in shellparse.command_names(parsed):
            if "/" in cmd or cmd not in policy.allowed_commands:
                return Decision("blocked", f"command {cmd!r} is not in shell.allowed_commands")
    if name in policy.require_approval:
        return Decision("needs_approval", f"'{name}' is in require_approval", parsed)
    return Decision("allowed", "tool and arguments satisfy the policy", parsed)
