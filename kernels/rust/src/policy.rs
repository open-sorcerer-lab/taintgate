//! Pure, default-deny policy evaluator matching `src/taintgate/policy.py`.

use std::collections::BTreeMap;

use crate::json::Value;

pub const REASON_DEFAULT_DENY: &str = "default.tool_not_allowed";
pub const REASON_RECIPIENT_DOMAIN: &str = "constraint.recipient_domain";
pub const REASON_MAX_RECIPIENTS: &str = "constraint.max_recipients";
pub const REASON_HOST: &str = "constraint.host";
pub const REASON_TAINT_DENY: &str = "taint.deny";
pub const REASON_TAINT_REQUIRE_APPROVAL: &str = "taint.require_approval";
pub const REASON_APPROVAL_REQUIRED: &str = "approval.required";
pub const REASON_ALLOW_PERMITTED: &str = "allow.permitted";

#[derive(Debug, Clone)]
pub struct Constraints {
    pub arg: Option<String>,
    pub domains: Vec<String>,
    pub hosts: Vec<String>,
    pub max_recipients: Option<usize>,
}

#[derive(Debug, Clone)]
pub struct ToolPolicy {
    pub on_tainted: String,
    pub approval: String,
    pub constraints: Constraints,
}

#[derive(Debug, Clone)]
pub struct Policy {
    pub tools: BTreeMap<String, ToolPolicy>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EvalOutcome {
    pub decision: &'static str,
    pub codes: Vec<&'static str>,
}

fn strip_one_trailing_dot(s: &str) -> &str {
    s.strip_suffix('.').unwrap_or(s)
}

fn normalize_host(value: &str) -> String {
    strip_one_trailing_dot(value.trim().to_ascii_lowercase().as_str()).to_string()
}

fn valid_hostname(value: &str) -> bool {
    if value.is_empty() || value.len() > 253 {
        return false;
    }
    for label in value.split('.') {
        if label.is_empty() || label.len() > 63 {
            return false;
        }
        if label.starts_with('-') || label.ends_with('-') {
            return false;
        }
        if !label.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-') {
            return false;
        }
    }
    true
}

fn domain_allowed(host: &str, allowed: &[String]) -> bool {
    let norm_host = normalize_host(host);
    if norm_host.is_empty() {
        return false;
    }
    for entry in allowed {
        let domain = normalize_host(entry);
        if !domain.is_empty()
            && (norm_host == domain || norm_host.ends_with(&format!(".{domain}")))
        {
            return true;
        }
    }
    false
}

fn parse_recipients(value: &Value) -> Result<Vec<String>, ()> {
    match value {
        Value::String(s) => {
            let parts: Vec<String> = s.split(',').map(|p| p.trim().to_string()).collect();
            if parts.is_empty() || parts.iter().any(|p| p.is_empty()) {
                Err(())
            } else {
                Ok(parts)
            }
        }
        Value::Array(arr) => {
            if arr.is_empty() {
                return Err(());
            }
            let mut out = Vec::with_capacity(arr.len());
            for item in arr {
                let s = item.as_str().ok_or(())?.trim();
                if s.is_empty() {
                    return Err(());
                }
                out.push(s.to_string());
            }
            Ok(out)
        }
        _ => Err(()),
    }
}

fn recipient_domain(recipient: &str) -> Result<String, ()> {
    let addr = recipient.trim();
    if addr.is_empty() || addr.chars().any(|c| c.is_whitespace()) {
        return Err(());
    }
    let mut parts = addr.split('@');
    let local = parts.next().ok_or(())?;
    let domain = parts.next().ok_or(())?;
    if parts.next().is_some() || local.is_empty() {
        return Err(());
    }
    let norm = normalize_host(domain);
    if !valid_hostname(&norm) {
        return Err(());
    }
    Ok(norm)
}

fn host_of_url(url: &str) -> Result<String, ()> {
    if url.is_empty() || url.chars().any(|c| c.is_whitespace()) {
        return Err(());
    }
    let scheme_end = url.find("://").ok_or(())?;
    let scheme = url[..scheme_end].to_ascii_lowercase();
    if scheme != "http" && scheme != "https" {
        return Err(());
    }
    let after_scheme = &url[scheme_end + 3..];
    let authority_end = after_scheme
        .find(|c| c == '/' || c == '?' || c == '#')
        .unwrap_or(after_scheme.len());
    let authority = &after_scheme[..authority_end];
    if authority.is_empty() {
        return Err(());
    }
    // Strip userinfo (everything up to the last '@').
    let hostport = match authority.rfind('@') {
        Some(idx) => &authority[idx + 1..],
        None => authority,
    };
    if hostport.is_empty() {
        return Err(());
    }
    let host = if let Some(rest) = hostport.strip_prefix('[') {
        // IPv6 literal — rejected by valid_hostname below just like Python v2.
        let close = rest.find(']').ok_or(())?;
        let after = &rest[close + 1..];
        if let Some(port_str) = after.strip_prefix(':') {
            if !port_str.is_empty() {
                let p: u32 = port_str.parse().map_err(|_| ())?;
                if p > 65535 {
                    return Err(());
                }
            }
        } else if !after.is_empty() {
            return Err(());
        }
        &rest[..close]
    } else if let Some(colon) = hostport.rfind(':') {
        let port_str = &hostport[colon + 1..];
        if !port_str.is_empty() {
            let p: u32 = port_str.parse().map_err(|_| ())?;
            if p > 65535 {
                return Err(());
            }
        }
        &hostport[..colon]
    } else {
        hostport
    };
    let norm = normalize_host(host);
    if !valid_hostname(&norm) {
        return Err(());
    }
    Ok(norm)
}

pub fn parse_policy(val: &Value) -> Result<Policy, String> {
    let tools_obj = val
        .get("tools")
        .and_then(Value::as_object)
        .ok_or_else(|| "policy missing 'tools' object".to_string())?;
    let mut tools = BTreeMap::new();
    for (name, tval) in tools_obj {
        let effect = tval
            .get("effect")
            .and_then(Value::as_str)
            .unwrap_or("egress");
        let default_taint = if effect == "read" { "allow" } else { "deny" };
        let on_tainted = tval
            .get("taint")
            .and_then(|t| t.get("on_tainted"))
            .and_then(Value::as_str)
            .unwrap_or(default_taint)
            .to_string();
        let approval = tval
            .get("approval")
            .and_then(Value::as_str)
            .unwrap_or("never")
            .to_string();
        let cval = tval.get("constraints");
        let arg = cval
            .and_then(|c| c.get("arg"))
            .and_then(Value::as_str)
            .map(str::to_string);
        let domains = cval
            .and_then(|c| c.get("domains"))
            .and_then(Value::as_array)
            .map(|arr| {
                arr.iter()
                    .filter_map(Value::as_str)
                    .map(normalize_host)
                    .collect()
            })
            .unwrap_or_default();
        let hosts = cval
            .and_then(|c| c.get("hosts"))
            .and_then(Value::as_array)
            .map(|arr| {
                arr.iter()
                    .filter_map(Value::as_str)
                    .map(normalize_host)
                    .collect()
            })
            .unwrap_or_default();
        let max_recipients = cval
            .and_then(|c| c.get("max_recipients"))
            .and_then(Value::as_f64)
            .map(|n| n as usize);
        tools.insert(
            name.clone(),
            ToolPolicy {
                on_tainted,
                approval,
                constraints: Constraints {
                    arg,
                    domains,
                    hosts,
                    max_recipients,
                },
            },
        );
    }
    Ok(Policy { tools })
}

pub fn evaluate(
    policy: &Policy,
    tool_name: &str,
    args: &BTreeMap<String, Value>,
    tainted: bool,
    approval_granted: bool,
) -> EvalOutcome {
    let Some(tool) = policy.tools.get(tool_name) else {
        return EvalOutcome {
            decision: "deny",
            codes: vec![REASON_DEFAULT_DENY],
        };
    };

    let mut deny_codes: Vec<&'static str> = Vec::new();
    let mut approval_codes: Vec<&'static str> = Vec::new();
    let mut approval_needed = false;
    let c = &tool.constraints;

    // Recipient constraints.
    if !c.domains.is_empty() || c.max_recipients.is_some() {
        let parsed = match c.arg.as_deref().and_then(|k| args.get(k)) {
            None => Err(()),
            Some(v) => parse_recipients(v),
        };
        match parsed {
            Err(()) => deny_codes.push(REASON_RECIPIENT_DOMAIN),
            Ok(recipients) => {
                for r in &recipients {
                    match recipient_domain(r) {
                        Err(()) => deny_codes.push(REASON_RECIPIENT_DOMAIN),
                        Ok(dom) => {
                            if !c.domains.is_empty() && !domain_allowed(&dom, &c.domains) {
                                deny_codes.push(REASON_RECIPIENT_DOMAIN);
                            }
                        }
                    }
                }
                if let Some(max_r) = c.max_recipients {
                    if recipients.len() > max_r {
                        deny_codes.push(REASON_MAX_RECIPIENTS);
                    }
                }
            }
        }
    }

    // URL host constraints.
    if !c.hosts.is_empty() {
        match c.arg.as_deref().and_then(|k| args.get(k)).and_then(Value::as_str) {
            None => deny_codes.push(REASON_HOST),
            Some(url) => match host_of_url(url) {
                Err(()) => deny_codes.push(REASON_HOST),
                Ok(host) => {
                    if !domain_allowed(&host, &c.hosts) {
                        deny_codes.push(REASON_HOST);
                    }
                }
            },
        }
    }

    // Taint rules.
    if tainted {
        match tool.on_tainted.as_str() {
            "deny" => deny_codes.push(REASON_TAINT_DENY),
            "require_approval" => {
                approval_needed = true;
                approval_codes.push(REASON_TAINT_REQUIRE_APPROVAL);
            }
            _ => {}
        }
    }

    // Approval policy.
    if tool.approval == "always" || (tool.approval == "on_tainted" && tainted) {
        approval_needed = true;
        approval_codes.push(REASON_APPROVAL_REQUIRED);
    }

    if !deny_codes.is_empty() {
        return EvalOutcome {
            decision: "deny",
            codes: deny_codes,
        };
    }
    if approval_needed && !approval_granted {
        return EvalOutcome {
            decision: "require_approval",
            codes: approval_codes,
        };
    }
    if approval_needed && approval_granted {
        approval_codes.push(REASON_ALLOW_PERMITTED);
        return EvalOutcome {
            decision: "allow",
            codes: approval_codes,
        };
    }
    EvalOutcome {
        decision: "allow",
        codes: vec![REASON_ALLOW_PERMITTED],
    }
}
