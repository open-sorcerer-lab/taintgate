# TaintGate — Policy Specification (`version: 1`)

Policies are declarative YAML documents loaded via `yaml.safe_load` and strictly
validated by `src/taintgate/policy.py`. Unknown keys, wrong types, or invalid
enums collect **all** errors into a single `PolicyError` and fail closed.

Validate the bundled default policy or any custom file:

```powershell
taintgate policy validate default
taintgate policy validate path/to/policy.yaml
```

## 1. Top-level schema

```yaml
version: 1                  # required integer (bools rejected); only 1 supported
default_decision: block     # optional; defaults to "block" (only value supported)
tools:                      # required mapping (may be empty)
  <tool_name>:              # non-empty string
    effect: read | egress | destructive      # required
    output_trust: trusted | untrusted        # required
    taint:                                   # optional
      on_tainted: allow | deny | require_approval
    constraints:                             # optional
      arg: <string>                          # required if any constraint below is set
      domains: ["acme.test"]                 # optional list of allowed email domains
      hosts: ["api.acme.test"]               # optional list of allowed URL hosts
      max_recipients: 2                      # optional integer >= 1 (bools rejected)
    approval: never | always | on_tainted    # optional (default: "never")
```

### Defaults when omitted
- `default_decision`: `block`
- `taint.on_tainted`: `allow` for `effect: read`, `deny` for `egress` / `destructive`
- `approval`: `never`

## 2. Evaluation semantics & precedence

`evaluate(policy, call, matches, approval_granted=False) -> EvalResult` is a
pure, deterministic function with strict precedence:

**`deny` > `require_approval` > `allow`**

1. **Default deny:** If `call.tool` is absent from `policy.tools` → `DENY`
   (`default.tool_not_allowed`).
2. **Collect deny reasons** (in fixed order):
   - `constraint.recipient_domain` (missing/non-string/malformed recipient, or domain outside `domains`)
   - `constraint.max_recipients` (recipient count > `max_recipients`)
   - `constraint.host` (missing/non-string/malformed URL, missing scheme, empty host, or host outside `hosts`)
   - `taint.deny` (`matches` non-empty and `taint.on_tainted == deny`)
   If **any** deny reason exists → return `DENY` with **only** the deny reasons.
   `approval_granted=True` never overrides a deny.
3. **Collect approval reasons:**
   - `taint.require_approval` (`matches` non-empty and `taint.on_tainted == require_approval`)
   - `approval.required` (`approval == always`, or `approval == on_tainted` with `matches` non-empty)
   If approval is required and `not approval_granted` → return `REQUIRE_APPROVAL`.
   If approval is required and `approval_granted` → return `ALLOW` with the
   approval reasons followed by `allow.permitted`.
4. Otherwise → return `ALLOW` with `allow.permitted`.

## 3. Domain and host normalization (v2)

- Trim whitespace, lowercase, strip at most **one** trailing dot (`acme.test.` → `acme.test`).
- Non-ASCII hostnames are IDNA-encoded to ASCII (`xn--...`); `UnicodeError`
  falls back safely so validation rejects malformed names or matching fails closed.
- Wildcards, schemes, ports, and paths are rejected in policy `domains`/`hosts`.
- URLs use parsed `urlsplit().hostname` only (userinfo like
  `https://api.acme.test@evil.test/` resolves to `evil.test` and is denied).
- Dot-boundary matching: `sub.acme.test` matches `acme.test`;
  `acme.test.evil.test` does **not**.
- Recipient lists accept a comma-separated string or a YAML/JSON list of strings.

## 4. Reason codes

| Code | Layer | Meaning |
|---|---|---|
| `default.tool_not_allowed` | Policy / Gate | Tool absent from policy or unavailable for execution |
| `constraint.recipient_domain` | Policy | Recipient invalid or domain disallowed |
| `constraint.max_recipients` | Policy | Recipient count exceeds `max_recipients` |
| `constraint.host` | Policy | URL invalid or host disallowed |
| `taint.deny` | Policy | Tainted argument rejected by `on_tainted: deny` |
| `taint.require_approval` | Policy | Tainted argument requires approval |
| `approval.required` | Policy | Policy requires human approval |
| `allow.permitted` | Policy | Permitted by policy |
| `approval.denied` | Gate | Approval required but handler returned False/None/error |
| `tool.error` | Gate / Runtime | Tool raised an exception (or unknown tool in vulnerable mode) |
| `mode.vulnerable_bypass` | Runtime | Demo-only: `--mode vulnerable` bypassed gate and taint tracking |

All raw URLs and recipients interpolated into reason `detail` strings are
`repr()`-escaped and clipped to 60 characters + `…` to prevent log injection.

## 5. Bundled default policy

See [src/taintgate/policies/default.yaml](../src/taintgate/policies/default.yaml).
