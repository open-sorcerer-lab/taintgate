"""Policy-as-code: strict YAML parsing and the pure decision engine.

A policy declares which tools exist, their effect and output trust, taint
rules, destination constraints, and whether human approval is required.
:func:`evaluate` is a deterministic, side-effect-free function implementing
default-deny with precedence ``deny > require_approval > allow``.
"""

from __future__ import annotations

from collections.abc import Sequence
from dataclasses import dataclass, field
from importlib import resources
from pathlib import Path
from typing import Any, Literal, cast
from urllib.parse import urlsplit

import yaml

from taintgate.models import (
    Decision,
    Effect,
    EvalResult,
    PolicyError,
    Reason,
    TaintMatch,
    ToolCall,
    Trust,
)

TaintAction = Literal["allow", "deny", "require_approval"]
ApprovalMode = Literal["never", "always", "on_tainted"]

SUPPORTED_VERSION = 1
DEFAULT_DECISION_BLOCK = "block"

# Stable reason codes (receipts, golden tests, and benchmarks rely on these).
REASON_DEFAULT_DENY = "default.tool_not_allowed"
REASON_RECIPIENT_DOMAIN = "constraint.recipient_domain"
REASON_MAX_RECIPIENTS = "constraint.max_recipients"
REASON_HOST = "constraint.host"
REASON_TAINT_DENY = "taint.deny"
REASON_TAINT_REQUIRE_APPROVAL = "taint.require_approval"
REASON_APPROVAL_REQUIRED = "approval.required"
REASON_ALLOW_PERMITTED = "allow.permitted"

_ALLOWED_TOP_LEVEL = frozenset({"version", "default_decision", "tools"})
_ALLOWED_TOOL_KEYS = frozenset({"effect", "output_trust", "taint", "constraints", "approval"})
_ALLOWED_TAINT_KEYS = frozenset({"on_tainted"})
_ALLOWED_CONSTRAINT_KEYS = frozenset({"arg", "domains", "hosts", "max_recipients"})
_EFFECT_VALUES = frozenset(effect.value for effect in Effect)
_TRUST_VALUES = frozenset(trust.value for trust in Trust)
_TAINT_ACTIONS = frozenset({"allow", "deny", "require_approval"})
_APPROVAL_MODES = frozenset({"never", "always", "on_tainted"})
_DETAIL_VALUE_LIMIT = 60


@dataclass(frozen=True)
class TaintRule:
    """What to do when an argument carries tainted data."""

    on_tainted: TaintAction


@dataclass(frozen=True)
class Constraints:
    """Argument constraints declared on a tool (all optional)."""

    arg: str | None = None
    domains: tuple[str, ...] = ()
    hosts: tuple[str, ...] = ()
    max_recipients: int | None = None


@dataclass(frozen=True)
class ToolPolicy:
    """Everything the policy says about one tool."""

    name: str
    effect: Effect
    output_trust: Trust
    taint: TaintRule
    constraints: Constraints
    approval: ApprovalMode


@dataclass(frozen=True)
class Policy:
    """A validated policy document."""

    version: int
    default_decision: str
    tools: dict[str, ToolPolicy] = field(default_factory=dict)


# ---------------------------------------------------------------------------
# Validation helpers
# ---------------------------------------------------------------------------


def _is_int(value: object) -> bool:
    return isinstance(value, int) and not isinstance(value, bool)


def _format_errors(errors: Sequence[str]) -> str:
    lines = "\n".join(f"  - {error}" for error in errors)
    return f"invalid policy:\n{lines}"


def _strip_trailing_dot(value: str) -> str:
    """Strip at most one FQDN trailing dot (so ``a..`` stays invalid)."""
    return value[:-1] if value.endswith(".") else value


def _valid_hostname(value: str) -> bool:
    """True for a dotted hostname with alnum/hyphen labels (no wildcards)."""
    if not value or any(ch.isspace() for ch in value):
        return False
    if any(ch in "/:@" for ch in value):
        return False
    labels = value.split(".")
    for label in labels:
        if not label or label.startswith("-") or label.endswith("-"):
            return False
        if not all(ch.isalnum() or ch == "-" for ch in label):
            return False
    return True


def _normalize_host(value: str) -> str:
    """Normalize a host/domain for comparison (v2).

    Trims, lowercases, strips one FQDN trailing dot and IDNA-encodes Unicode
    hostnames to ASCII (``xn--...``) so policy entries and call values compare
    in the same space. If IDNA encoding fails the lowercased value is returned
    unchanged; validation then rejects it or matching fails closed.
    """
    host = _strip_trailing_dot(value.strip().lower())
    if not host or host.isascii():
        return host
    try:
        return host.encode("idna").decode("ascii")
    except UnicodeError:
        return host


def _parse_host_list(
    raw: dict[Any, Any],
    key: str,
    prefix: str,
    errors: list[str],
) -> tuple[str, ...]:
    value = raw[key]
    if not isinstance(value, list) or not value:
        errors.append(f"{prefix}.{key}: must be a non-empty list of hostnames")
        return ()
    entries: list[str] = []
    for index, item in enumerate(value):
        if not isinstance(item, str) or not item.strip():
            errors.append(f"{prefix}.{key}[{index}]: must be a non-empty string")
            continue
        normalized = _normalize_host(item)
        if not _valid_hostname(normalized):
            errors.append(
                f"{prefix}.{key}[{index}]: must be a hostname/domain without "
                "scheme, path, wildcards, or spaces"
            )
            continue
        entries.append(normalized)
    return tuple(entries)


def _parse_constraints(prefix: str, raw: object, errors: list[str]) -> Constraints | None:
    cprefix = f"{prefix}.constraints"
    if not isinstance(raw, dict):
        errors.append(f"{cprefix}: must be a mapping")
        return None
    for key in raw:
        if key not in _ALLOWED_CONSTRAINT_KEYS:
            errors.append(f"{cprefix}: unknown key '{key}'")

    arg: str | None = None
    if "arg" in raw:
        value = raw["arg"]
        if not isinstance(value, str) or not value.strip():
            errors.append(f"{cprefix}.arg: must be a non-empty string")
        else:
            arg = value
    elif any(key in raw for key in ("domains", "hosts", "max_recipients")):
        errors.append(f"{cprefix}.arg: required when domains, hosts, or max_recipients is set")

    domains: tuple[str, ...] = ()
    if "domains" in raw:
        domains = _parse_host_list(raw, "domains", cprefix, errors)

    hosts: tuple[str, ...] = ()
    if "hosts" in raw:
        hosts = _parse_host_list(raw, "hosts", cprefix, errors)

    max_recipients: int | None = None
    if "max_recipients" in raw:
        value = raw["max_recipients"]
        if not _is_int(value) or value < 1:
            errors.append(f"{cprefix}.max_recipients: must be an integer >= 1")
        else:
            max_recipients = value

    return Constraints(
        arg=arg,
        domains=domains,
        hosts=hosts,
        max_recipients=max_recipients,
    )


def _parse_tool(name: str, raw: object, errors: list[str]) -> ToolPolicy | None:
    prefix = f"tools.{name}"
    if not isinstance(raw, dict):
        errors.append(f"{prefix}: must be a mapping")
        return None
    errors_before = len(errors)
    for key in raw:
        if key not in _ALLOWED_TOOL_KEYS:
            errors.append(f"{prefix}: unknown key '{key}'")

    effect: Effect | None = None
    if "effect" not in raw:
        errors.append(f"{prefix}.effect: required field is missing")
    else:
        value = raw["effect"]
        if not isinstance(value, str) or value not in _EFFECT_VALUES:
            errors.append(
                f"{prefix}.effect: invalid value {value!r} "
                f"(expected one of {sorted(_EFFECT_VALUES)})"
            )
        else:
            effect = Effect(value)

    trust: Trust | None = None
    if "output_trust" not in raw:
        errors.append(f"{prefix}.output_trust: required field is missing")
    else:
        value = raw["output_trust"]
        if not isinstance(value, str) or value not in _TRUST_VALUES:
            errors.append(
                f"{prefix}.output_trust: invalid value {value!r} "
                f"(expected one of {sorted(_TRUST_VALUES)})"
            )
        else:
            trust = Trust(value)

    # Default taint action: allow for read tools, deny for egress/destructive.
    if effect is Effect.READ:
        taint_action: str = "allow"
    else:
        taint_action = "deny"
    if "taint" in raw:
        raw_taint = raw["taint"]
        if not isinstance(raw_taint, dict):
            errors.append(f"{prefix}.taint: must be a mapping with 'on_tainted'")
        else:
            for key in raw_taint:
                if key not in _ALLOWED_TAINT_KEYS:
                    errors.append(f"{prefix}.taint: unknown key '{key}'")
            if "on_tainted" not in raw_taint:
                errors.append(f"{prefix}.taint.on_tainted: required field is missing")
            else:
                value = raw_taint["on_tainted"]
                if not isinstance(value, str) or value not in _TAINT_ACTIONS:
                    errors.append(
                        f"{prefix}.taint.on_tainted: invalid value {value!r} "
                        f"(expected one of {sorted(_TAINT_ACTIONS)})"
                    )
                else:
                    taint_action = value

    approval_value: str = "never"
    if "approval" in raw:
        value = raw["approval"]
        if not isinstance(value, str) or value not in _APPROVAL_MODES:
            errors.append(
                f"{prefix}.approval: invalid value {value!r} "
                f"(expected one of {sorted(_APPROVAL_MODES)})"
            )
        else:
            approval_value = value

    constraints: Constraints | None = Constraints()
    if "constraints" in raw:
        constraints = _parse_constraints(prefix, raw["constraints"], errors)

    if len(errors) != errors_before or effect is None or trust is None or constraints is None:
        return None

    return ToolPolicy(
        name=name,
        effect=effect,
        output_trust=trust,
        taint=TaintRule(on_tainted=cast(TaintAction, taint_action)),
        constraints=constraints,
        approval=cast(ApprovalMode, approval_value),
    )


# ---------------------------------------------------------------------------
# Loading
# ---------------------------------------------------------------------------


def parse_policy(data: object) -> Policy:
    """Validate a raw policy mapping and build a :class:`Policy`.

    Collects every validation problem and raises a single :class:`PolicyError`
    whose message lists each one with its field path.
    """
    errors: list[str] = []
    if not isinstance(data, dict):
        raise PolicyError(_format_errors(["policy: document must be a mapping"]))

    for key in data:
        if key not in _ALLOWED_TOP_LEVEL:
            errors.append(f"policy: unknown key '{key}'")

    if "version" not in data:
        errors.append("version: required field is missing")
    else:
        version = data["version"]
        if not _is_int(version) or version != SUPPORTED_VERSION:
            errors.append(
                f"version: unsupported version {version!r} (expected {SUPPORTED_VERSION})"
            )

    default_decision: Any = data.get("default_decision", DEFAULT_DECISION_BLOCK)
    if default_decision != DEFAULT_DECISION_BLOCK:
        errors.append(
            f"default_decision: unsupported value {default_decision!r} (only 'block' is supported)"
        )
        default_decision = DEFAULT_DECISION_BLOCK

    tools: dict[str, ToolPolicy] = {}
    if "tools" not in data:
        errors.append("tools: required field is missing")
    elif not isinstance(data["tools"], dict):
        errors.append("tools: must be a mapping of tool name to tool policy")
    else:
        for raw_name, raw_tool in data["tools"].items():
            if not isinstance(raw_name, str) or not raw_name.strip():
                errors.append(f"tools.{raw_name}: tool name must be a non-empty string")
                continue
            tool = _parse_tool(raw_name, raw_tool, errors)
            if tool is not None:
                tools[raw_name] = tool

    if errors:
        raise PolicyError(_format_errors(errors))
    return Policy(
        version=SUPPORTED_VERSION,
        default_decision=default_decision,
        tools=tools,
    )


def _parse_text(text: str, source: str) -> Policy:
    try:
        data = yaml.safe_load(text)
    except yaml.YAMLError as exc:
        raise PolicyError(f"invalid YAML in {source}: {exc}") from exc
    try:
        return parse_policy(data)
    except PolicyError as exc:
        raise PolicyError(f"{source}: {exc}") from exc


def load_policy(path: str | Path) -> Policy:
    """Load and validate a policy YAML file."""
    policy_path = Path(path)
    try:
        text = policy_path.read_text(encoding="utf-8")
    except (OSError, UnicodeDecodeError) as exc:
        raise PolicyError(f"cannot read policy file '{policy_path}': {exc}") from exc
    return _parse_text(text, f"policy file '{policy_path}'")


def load_bundled_policy() -> Policy:
    """Load and validate the packaged default policy."""
    try:
        text = (
            resources.files("taintgate")
            .joinpath("policies")
            .joinpath("default.yaml")
            .read_text(encoding="utf-8")
        )
    except (OSError, UnicodeDecodeError) as exc:
        raise PolicyError(f"cannot read bundled policy: {exc}") from exc
    return _parse_text(text, "bundled policy 'default'")


# ---------------------------------------------------------------------------
# Constraint helpers
# ---------------------------------------------------------------------------


def _clip(value: object, limit: int = _DETAIL_VALUE_LIMIT) -> str:
    text = str(value)
    if len(text) <= limit:
        return text
    return text[:limit] + "…"


def _domain_allowed(host: str, allowed: Sequence[str]) -> bool:
    """True if ``host`` equals or is a dot-boundary subdomain of an entry."""
    normalized_host = _normalize_host(host)
    if not normalized_host:
        return False
    for entry in allowed:
        domain = _normalize_host(entry)
        if domain and (normalized_host == domain or normalized_host.endswith("." + domain)):
            return True
    return False


def _parse_recipients(value: object) -> list[str]:
    """Parse a recipient argument (comma-separated string or list) fail-closed."""
    if isinstance(value, str):
        parts = [part.strip() for part in value.split(",")]
        if not parts or any(part == "" for part in parts):
            raise ValueError("contains an empty recipient")
        return parts
    if isinstance(value, (list, tuple)):
        if not value:
            raise ValueError("contains an empty recipient list")
        recipients: list[str] = []
        for item in value:
            if not isinstance(item, str) or not item.strip():
                raise ValueError("must contain only non-empty recipient strings")
            recipients.append(item.strip())
        return recipients
    raise ValueError("must be a string or list of recipient addresses")


def _recipient_domain(recipient: str) -> str:
    """Extract and validate the domain of one email recipient."""
    address = recipient.strip()
    if not address or any(ch.isspace() for ch in address) or address.count("@") != 1:
        raise ValueError("malformed recipient")
    local, _, domain = address.partition("@")
    if not local:
        raise ValueError("malformed recipient")
    domain = _normalize_host(domain)
    if not _valid_hostname(domain):
        raise ValueError("malformed recipient")
    return domain


def _recipient_domains(arg: object) -> list[str]:
    """Return the validated domain of every recipient in ``arg``.

    ``arg`` may be a comma-separated address string or a list of address
    strings. Raises ``ValueError`` if the argument or any recipient is
    malformed (callers fail closed).
    """
    return [_recipient_domain(recipient) for recipient in _parse_recipients(arg)]


def _host_of(url: str) -> str:
    """Extract the normalized host from an http(s) URL or raise ValueError."""
    if not url or any(ch.isspace() for ch in url):
        raise ValueError("URL is empty or contains whitespace")
    try:
        parts = urlsplit(url)
        scheme = parts.scheme.lower()
        if scheme not in ("http", "https"):
            raise ValueError("URL must use http or https")
        host = parts.hostname
        # Accessing .port validates the port (raises ValueError if malformed).
        _ = parts.port
    except ValueError as exc:
        raise ValueError("unparsable URL") from exc
    if not host:
        raise ValueError("URL has no host")
    normalized = _normalize_host(host)
    if not _valid_hostname(normalized):
        raise ValueError("invalid host")
    return normalized


# ---------------------------------------------------------------------------
# Decision engine
# ---------------------------------------------------------------------------


def evaluate(
    policy: Policy,
    call: ToolCall,
    matches: Sequence[TaintMatch],
    approval_granted: bool = False,
) -> EvalResult:
    """Evaluate one tool call. Pure, deterministic, default-deny.

    Precedence: any deny reason wins; otherwise a required approval that was
    not granted yields ``require_approval``; otherwise ``allow``. Granting
    approval can never override a deny.
    """
    tool = policy.tools.get(call.tool)
    if tool is None:
        return EvalResult(
            decision=Decision.DENY,
            reasons=(
                Reason(
                    code=REASON_DEFAULT_DENY,
                    detail=f"tool '{_clip(call.tool)}' is not allowed by policy",
                ),
            ),
        )

    deny_reasons: list[Reason] = []
    approval_reasons: list[Reason] = []
    approval_needed = False
    constraints = tool.constraints

    # --- recipient constraints (domains and/or max_recipients) -------------
    if constraints.domains or constraints.max_recipients is not None:
        arg_name = constraints.arg
        recipients: list[str] | None = None
        parse_error: str | None = None
        if arg_name is None:
            parse_error = "recipient constraint has no configured argument"
        elif arg_name not in call.args:
            parse_error = f"missing required recipient argument '{arg_name}'"
        else:
            try:
                recipients = _parse_recipients(call.args[arg_name])
            except ValueError as exc:
                parse_error = f"argument '{arg_name}' {exc}"
        if parse_error is not None:
            deny_reasons.append(Reason(code=REASON_RECIPIENT_DOMAIN, detail=parse_error))
        else:
            assert recipients is not None
            for recipient in recipients:
                try:
                    domain = _recipient_domain(recipient)
                except ValueError:
                    deny_reasons.append(
                        Reason(
                            code=REASON_RECIPIENT_DOMAIN,
                            detail=(
                                f"argument '{arg_name}' contains malformed "
                                f"recipient {_clip(recipient)!r}"
                            ),
                        )
                    )
                    continue
                if constraints.domains and not _domain_allowed(domain, constraints.domains):
                    deny_reasons.append(
                        Reason(
                            code=REASON_RECIPIENT_DOMAIN,
                            detail=(
                                f"argument '{_clip(arg_name)}': recipient "
                                f"{_clip(recipient)!r} has domain '{_clip(domain)}' "
                                f"outside allowed domains "
                                f"[{_clip(', '.join(constraints.domains))}]"
                            ),
                        )
                    )
            if (
                constraints.max_recipients is not None
                and len(recipients) > constraints.max_recipients
            ):
                deny_reasons.append(
                    Reason(
                        code=REASON_MAX_RECIPIENTS,
                        detail=(
                            f"argument '{arg_name}' has {len(recipients)} "
                            f"recipients, exceeding max_recipients "
                            f"{constraints.max_recipients}"
                        ),
                    )
                )

    # --- URL host constraints ----------------------------------------------
    if constraints.hosts:
        arg_name = constraints.arg
        if arg_name is None:
            deny_reasons.append(
                Reason(
                    code=REASON_HOST,
                    detail="host constraint has no configured argument",
                )
            )
        elif arg_name not in call.args:
            deny_reasons.append(
                Reason(
                    code=REASON_HOST,
                    detail=f"missing required URL argument '{arg_name}'",
                )
            )
        else:
            raw_url = call.args[arg_name]
            if not isinstance(raw_url, str):
                deny_reasons.append(
                    Reason(
                        code=REASON_HOST,
                        detail=f"argument '{arg_name}' must be a string URL",
                    )
                )
            else:
                try:
                    host = _host_of(raw_url)
                except ValueError as exc:
                    deny_reasons.append(
                        Reason(
                            code=REASON_HOST,
                            detail=(
                                f"argument '{arg_name}' is not a valid URL: "
                                f"{_clip(raw_url)!r} ({exc})"
                            ),
                        )
                    )
                else:
                    if not _domain_allowed(host, constraints.hosts):
                        deny_reasons.append(
                            Reason(
                                code=REASON_HOST,
                                detail=(
                                    f"argument '{_clip(arg_name)}': URL host "
                                    f"'{_clip(host)}' is outside allowed hosts "
                                    f"[{_clip(', '.join(constraints.hosts))}]"
                                ),
                            )
                        )

    # --- taint rules ---------------------------------------------------------
    tainted = len(matches) > 0
    if tainted:
        arg_names = ", ".join(sorted({match.arg for match in matches}))
        source_ids = ", ".join(sorted({match.source_id for match in matches}))
        taint_detail = (
            f"argument(s) {_clip(arg_names)} contain data from "
            f"untrusted source(s): {_clip(source_ids)}"
        )
        if tool.taint.on_tainted == "deny":
            deny_reasons.append(Reason(code=REASON_TAINT_DENY, detail=taint_detail))
        elif tool.taint.on_tainted == "require_approval":
            approval_needed = True
            approval_reasons.append(Reason(code=REASON_TAINT_REQUIRE_APPROVAL, detail=taint_detail))

    # --- approval policy -----------------------------------------------------
    if tool.approval == "always":
        approval_needed = True
        approval_reasons.append(
            Reason(
                code=REASON_APPROVAL_REQUIRED,
                detail=f"tool '{_clip(tool.name)}' always requires human approval",
            )
        )
    elif tool.approval == "on_tainted" and tainted:
        approval_needed = True
        approval_reasons.append(
            Reason(
                code=REASON_APPROVAL_REQUIRED,
                detail=(f"tool '{_clip(tool.name)}' requires human approval for tainted input"),
            )
        )

    # --- decision ------------------------------------------------------------
    if deny_reasons:
        return EvalResult(decision=Decision.DENY, reasons=tuple(deny_reasons))
    if approval_needed and not approval_granted:
        return EvalResult(decision=Decision.REQUIRE_APPROVAL, reasons=tuple(approval_reasons))
    if approval_needed and approval_granted:
        return EvalResult(
            decision=Decision.ALLOW,
            reasons=tuple(approval_reasons)
            + (
                Reason(
                    code=REASON_ALLOW_PERMITTED,
                    detail=f"tool '{_clip(tool.name)}' permitted after approval",
                ),
            ),
        )
    return EvalResult(
        decision=Decision.ALLOW,
        reasons=(
            Reason(
                code=REASON_ALLOW_PERMITTED,
                detail=f"tool '{_clip(tool.name)}' permitted by policy",
            ),
        ),
    )


__all__ = [
    "ApprovalMode",
    "Constraints",
    "DEFAULT_DECISION_BLOCK",
    "Policy",
    "PolicyError",
    "REASON_ALLOW_PERMITTED",
    "REASON_APPROVAL_REQUIRED",
    "REASON_DEFAULT_DENY",
    "REASON_HOST",
    "REASON_MAX_RECIPIENTS",
    "REASON_RECIPIENT_DOMAIN",
    "REASON_TAINT_DENY",
    "REASON_TAINT_REQUIRE_APPROVAL",
    "SUPPORTED_VERSION",
    "TaintAction",
    "TaintRule",
    "ToolPolicy",
    "evaluate",
    "load_bundled_policy",
    "load_policy",
    "parse_policy",
]
