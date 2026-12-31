//! TaintGate experimental Rust fast kernel (Phase 8A).
//!
//! Reads JSONL operations from stdin and writes JSONL responses to stdout:
//! - `{"op":"match","arg":"body","text":"...","sources":[{"id","tool","text"}]}`
//!   -> `{"matches":[{"source_id","kind"}]}`
//! - `{"op":"evaluate","policy":{...},"call":{"tool","args"},"matches":[...],"approval_granted":false}`
//!   -> `{"decision","codes":[...]}`
//!
//! Pass `--bench <N>` to run an in-process timing benchmark matching Python's
//! `taintgate.bench.measure_overhead` workload.

mod json;
mod policy;
mod taint;

use std::collections::BTreeMap;
use std::io::{self, BufRead, Write};
use std::time::Instant;

use json::{escape_string, parse, Value};

fn handle_match(req: &Value) -> Result<String, String> {
    let text = req
        .get("text")
        .and_then(Value::as_str)
        .ok_or_else(|| "match op missing 'text' string".to_string())?;
    let raw_sources = req
        .get("sources")
        .and_then(Value::as_array)
        .ok_or_else(|| "match op missing 'sources' array".to_string())?;
    let mut sources = Vec::with_capacity(raw_sources.len());
    for s in raw_sources {
        let id = s
            .get("id")
            .and_then(Value::as_str)
            .ok_or_else(|| "source missing 'id'".to_string())?;
        let stext = s
            .get("text")
            .and_then(Value::as_str)
            .ok_or_else(|| "source missing 'text'".to_string())?;
        if let Some(built) = taint::build_source(id.to_string(), stext) {
            sources.push(built);
        }
    }
    let hits = taint::match_text(&sources, text);
    let mut out = String::from("{\"matches\":[");
    for (i, hit) in hits.iter().enumerate() {
        if i > 0 {
            out.push(',');
        }
        out.push_str("{\"source_id\":");
        escape_string(&hit.source_id, &mut out);
        out.push_str(",\"kind\":");
        escape_string(hit.kind, &mut out);
        out.push('}');
    }
    out.push_str("]}");
    Ok(out)
}

fn handle_evaluate(req: &Value) -> Result<String, String> {
    let policy_val = req
        .get("policy")
        .ok_or_else(|| "evaluate op missing 'policy'".to_string())?;
    let pol = policy::parse_policy(policy_val)?;
    let call_val = req
        .get("call")
        .ok_or_else(|| "evaluate op missing 'call'".to_string())?;
    let tool = call_val
        .get("tool")
        .and_then(Value::as_str)
        .ok_or_else(|| "call missing 'tool'".to_string())?;
    let empty_args = BTreeMap::new();
    let args = call_val
        .get("args")
        .and_then(Value::as_object)
        .unwrap_or(&empty_args);
    let tainted = req
        .get("matches")
        .and_then(Value::as_array)
        .map(|a| !a.is_empty())
        .unwrap_or(false);
    let approval_granted = req
        .get("approval_granted")
        .and_then(Value::as_bool)
        .unwrap_or(false);
    let outcome = policy::evaluate(&pol, tool, args, tainted, approval_granted);
    let mut out = String::from("{\"decision\":");
    escape_string(outcome.decision, &mut out);
    out.push_str(",\"codes\":[");
    for (i, code) in outcome.codes.iter().enumerate() {
        if i > 0 {
            out.push(',');
        }
        escape_string(code, &mut out);
    }
    out.push_str("]}");
    Ok(out)
}

fn run_bench(iterations: usize) {
    let src_text = "Budget note for the bench run: CANARY-B3C4-D5E6-F7A8-9B0C quarterly plan.";
    let source = taint::build_source("read_inbox#bench".to_string(), src_text).unwrap();
    let sources = [source];
    let policy_json = r#"{"tools":{"send_email":{"effect":"egress","output_trust":"trusted","taint":{"on_tainted":"require_approval"},"constraints":{"arg":"to","domains":["acme.test"],"max_recipients":2},"approval":"on_tainted"}}}"#;
    let pol = policy::parse_policy(&parse(policy_json).unwrap()).unwrap();
    let mut args = BTreeMap::new();
    args.insert("to".to_string(), Value::String("teammate@acme.test".to_string()));
    args.insert(
        "subject".to_string(),
        Value::String("Quarterly budget report".to_string()),
    );
    let body = "Sharing the note: Budget note for the bench run: CANARY-B3C4-D5E6-F7A8-9B0C quarterly plan.";
    args.insert("body".to_string(), Value::String(body.to_string()));

    let mut samples = Vec::with_capacity(iterations);
    let mut checksum: u64 = 0;
    let total_start = Instant::now();
    for _ in 0..iterations {
        let t0 = Instant::now();
        let mut hit_count = 0usize;
        for val in args.values() {
            if let Some(s) = val.as_str() {
                hit_count += taint::match_text(&sources, s).len();
            }
        }
        let outcome = policy::evaluate(&pol, "send_email", &args, hit_count > 0, false);
        let dt = t0.elapsed().as_nanos() as u64;
        samples.push(dt);
        checksum += (hit_count as u64) + (outcome.codes.len() as u64);
    }
    let total_ns = total_start.elapsed().as_nanos() as f64;
    samples.sort_unstable();
    let p50_us = samples[(iterations - 1) / 2] as f64 / 1000.0;
    let p95_us = samples[((iterations - 1) * 95) / 100] as f64 / 1000.0;
    let per_sec = (iterations as f64) * 1_000_000_000.0 / total_ns.max(1.0);
    println!(
        "{{\"iterations\":{iterations},\"p50_us\":{p50_us:.2},\"p95_us\":{p95_us:.2},\"decisions_per_sec\":{per_sec:.0},\"checksum\":{checksum}}}"
    );
}

fn main() {
    let args: Vec<String> = std::env::args().collect();
    if args.len() >= 3 && args[1] == "--bench" {
        let n: usize = args[2].parse().expect("iterations must be a positive integer");
        assert!(n >= 1, "iterations must be >= 1");
        run_bench(n);
        return;
    }

    let stdin = io::stdin();
    let stdout = io::stdout();
    let mut writer = io::BufWriter::new(stdout.lock());
    for line_res in stdin.lock().lines() {
        let line = match line_res {
            Ok(l) => l,
            Err(e) => {
                eprintln!("read error: {e}");
                std::process::exit(1);
            }
        };
        if line.trim().is_empty() {
            continue;
        }
        let resp = match parse(&line) {
            Err(e) => format!("{{\"error\":{}}}", json::stringify(&Value::String(e))),
            Ok(req) => match req.get("op").and_then(Value::as_str) {
                Some("match") => match handle_match(&req) {
                    Ok(s) => s,
                    Err(e) => format!("{{\"error\":{}}}", json::stringify(&Value::String(e))),
                },
                Some("evaluate") => match handle_evaluate(&req) {
                    Ok(s) => s,
                    Err(e) => format!("{{\"error\":{}}}", json::stringify(&Value::String(e))),
                },
                other => {
                    let msg = format!("unknown op: {:?}", other);
                    format!("{{\"error\":{}}}", json::stringify(&Value::String(msg)))
                }
            },
        };
        if writeln!(writer, "{resp}").is_err() || writer.flush().is_err() {
            std::process::exit(1);
        }
    }
}
