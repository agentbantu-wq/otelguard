#!/usr/bin/env python3
"""otelguard: audit OpenTelemetry Collector and Prometheus configs for
zero-trust telemetry gaps.

Telemetry is now a control plane: AI/SRE agents act on metrics, logs and
traces. If a receiver accepts unauthenticated spans, a tail-sampling policy
keys retention on an attribute any producer can set, or federation trusts
labels from a compromised target, the attacker does not need your backend --
they just need to send telemetry.

otelguard is a deterministic, local-only, stdlib-only static check. It does
not parse YAML fully; it applies documented line/context heuristics to
Collector and Prometheus configs and reports block / review / info findings
with a CI-friendly exit code. No network, no LLM.
"""
from __future__ import annotations

import argparse
import json
import os
import re
import sys
from dataclasses import asdict, dataclass

SEVERITIES = {"info": 0, "review": 1, "block": 2}


@dataclass
class Finding:
    file: str
    line: int
    severity: str
    rule: str
    message: str
    fix: str


SECRET_KEYS = ("password", "api_key", "apikey", "token", "secret", "client_secret")
LOCAL_HOSTS = ("localhost", "127.0.0.1", "[::1]", "::1")


def _is_env_ref(value: str) -> bool:
    return "${" in value or value.startswith("$") or "env:" in value


def _host_of(url: str) -> str:
    m = re.match(r"https?://([^/:]+)", url.strip().strip("\"'"))
    return m.group(1) if m else ""


def scan_text(path: str, text: str) -> list[Finding]:
    lines = text.splitlines()
    findings: list[Finding] = []

    def add(line_no, severity, rule, message, fix):
        if "otelguard:ignore" in lines[line_no - 1]:
            return
        findings.append(Finding(path, line_no, severity, rule, message, fix))

    lowered = text.lower()
    is_collector = any(k in lowered for k in ("receivers:", "exporters:", "processors:", "service:"))
    is_prometheus = any(k in lowered for k in ("scrape_configs:", "remote_write:", "global:"))
    has_auth_ext = bool(re.search(r"(?m)^\s*(oidc|bearertokenauth|basicauth|headerssetter)\b", lowered)) \
        or "authenticator:" in lowered
    has_memory_limiter = "memory_limiter" in lowered
    has_redaction = "redaction" in lowered

    # Track simple section context by indentation-insensitive headers.
    section = ""
    in_tail_sampling = False
    in_federate_job = False
    federate_start = 0
    federate_has_auth = False
    federate_honor_labels = 0

    def flush_federate():
        if in_federate_job and not federate_has_auth:
            add(federate_start, "review", "prometheus-federation-unauthenticated",
                "Prometheus federation scrape (/federate) has no basic_auth, "
                "authorization, or TLS client auth in its job block; labels and "
                "metrics from a compromised target propagate as trusted.",
                "Add authentication + TLS to the federation job and restrict "
                "which series/labels it may import (metric_relabel_configs).")

    for i, raw in enumerate(lines, 1):
        line = raw.strip()
        low = line.lower()
        if not line or line.startswith("#"):
            continue

        m = re.match(r"^([a-z_][a-z0-9_]*)\s*:\s*$", low)
        if m and not raw.startswith((" ", "\t")):
            flush_federate()
            in_federate_job = False
            section = m.group(1)
            in_tail_sampling = False
        if "tail_sampling" in low:
            in_tail_sampling = True

        # --- plaintext secrets (both config families) ---
        for key in SECRET_KEYS:
            m = re.match(rf"^-?\s*{key}\s*:\s*(\S.*)$", low)
            if m and not low.startswith((key + "_file", key + "_ref")):
                val = m.group(1).strip()
                if val and not _is_env_ref(val) and val not in ("null", "~", "''", '""'):
                    add(i, "block", "inline-secret",
                        f"Inline {key} in config; telemetry configs get copied into "
                        "repos, tickets and agent context.",
                        f"Use {key}_file or an ${{env:...}} reference / secret manager.")
                break

        # --- insecure TLS anywhere ---
        if re.search(r"insecure_skip_verify\s*:\s*true", low):
            add(i, "block", "tls-skip-verify",
                "insecure_skip_verify: true disables certificate verification; "
                "a MITM can feed or read telemetry.",
                "Provide the real CA (ca_file) instead of skipping verification.")
        elif re.search(r"^\s*insecure\s*:\s*true", low):
            add(i, "block", "tls-insecure",
                "insecure: true disables TLS on this connection.",
                "Enable TLS with cert_file/key_file (and client_ca_file for mTLS).")

        # --- endpoints ---
        m = re.search(r"endpoint\s*:\s*[\"']?([^\s\"'#]+)", low)
        if m:
            ep = m.group(1)
            if ep.startswith("http://") and _host_of(ep) not in LOCAL_HOSTS:
                add(i, "block", "plaintext-endpoint",
                    f"Plaintext http:// endpoint to non-local host {_host_of(ep)}; "
                    "telemetry (often containing tokens/PII) crosses the network in clear.",
                    "Use https:// with verified TLS.")
            if ep.startswith("0.0.0.0:") or ep.startswith("[::]:"):
                if section in ("extensions",) or any(
                        k in lowered[max(0, lowered.find(low) - 200):lowered.find(low)]
                        for k in ("pprof", "zpages", "health_check")):
                    add(i, "review", "debug-extension-exposed",
                        "Debug/health extension bound to all interfaces without auth.",
                        "Bind to 127.0.0.1 or put it behind authenticated access.")
                elif not has_auth_ext:
                    add(i, "block", "unauthenticated-receiver",
                        "Receiver bound to 0.0.0.0 with no authenticator extension "
                        "in this config; anyone who can reach the port can inject "
                        "metrics/logs/traces your agents will trust.",
                        "Add an authenticator (OIDC/bearer/mTLS client_ca_file) "
                        "and/or bind to a trusted interface + NetworkPolicy.")

        # --- CORS wildcard on receivers ---
        if "allowed_origins" in low and ("*" in line):
            add(i, "review", "cors-wildcard",
                "CORS allowed_origins contains '*'; any web origin can POST telemetry.",
                "List the exact browser origins that must send telemetry.")

        # --- debug/logging exporter in a pipeline ---
        if re.search(r"exporters\s*:\s*\[.*\b(debug|logging)\b", low):
            add(i, "review", "debug-exporter-in-pipeline",
                "debug/logging exporter in a pipeline writes full telemetry to "
                "collector logs, where it is retained and widely readable.",
                "Remove it outside local debugging, or set verbosity: basic.")

        # --- tail sampling keyed on producer-controlled attributes ---
        if in_tail_sampling and re.search(
                r"type\s*:\s*(string_attribute|numeric_attribute|boolean_attribute)", low):
            add(i, "review", "tail-sampling-untrusted-attribute",
                "Tail-sampling retention keyed on a span attribute any producer "
                "can set; an attacker can mark malicious traces unimportant "
                "(evidence suppression) or flood retained traces.",
                "Validate/sanitize sampling attributes upstream, combine with "
                "status_code/latency policies, and alert on sampling-rate shifts.")

        # --- Prometheus federation ---
        if "metrics_path" in low and "/federate" in low:
            flush_federate()
            in_federate_job = True
            federate_start = i
            federate_has_auth = False
            federate_honor_labels = 0
        if in_federate_job:
            if any(k in low for k in ("basic_auth", "authorization", "cert_file", "bearer_token")):
                federate_has_auth = True
            if re.search(r"honor_labels\s*:\s*true", low):
                add(i, "review", "federation-honor-labels",
                    "honor_labels: true on a federation job lets the upstream "
                    "target override job/instance labels -- label spoofing "
                    "propagates into dashboards and alerts.",
                    "Set honor_labels: false and relabel explicitly.")
        if re.search(r"honor_labels\s*:\s*true", low) and not in_federate_job:
            add(i, "info", "honor-labels",
                "honor_labels: true lets the scrape target override job/instance labels.",
                "Keep false unless the target is fully trusted.")

        # --- remote_write plaintext ---
        if section == "remote_write" or "remote_write" in low:
            m = re.search(r"url\s*:\s*[\"']?(http://[^\s\"'#]+)", low)
            if m and _host_of(m.group(1)) not in LOCAL_HOSTS:
                add(i, "block", "remote-write-plaintext",
                    "remote_write over plaintext http:// to a non-local host.",
                    "Use https:// with TLS + authentication.")

    flush_federate()

    # --- whole-config checks ---
    if is_collector and "pipelines:" in lowered and not has_memory_limiter:
        add(1, "review", "no-memory-limiter",
            "Collector pipelines have no memory_limiter processor; a telemetry "
            "flood (accidental or hostile) can OOM the collector and blind you.",
            "Add memory_limiter as the first processor in every pipeline.")
    if is_collector and "exporters:" in lowered and not has_redaction:
        # Only a nudge, and only when an external-looking exporter exists.
        if re.search(r"endpoint\s*:\s*[\"']?https?://(?!localhost|127\.)", lowered):
            add(1, "info", "no-redaction-processor",
                "Telemetry leaves this host with no redaction processor; tokens "
                "and PII in attributes will be exported as-is.",
                "Consider the redaction/transform processor for known-sensitive keys.")
    if is_prometheus and "scrape_configs:" in lowered and "external_labels" not in lowered:
        pass  # not a security finding; stay quiet

    findings.sort(key=lambda f: (f.file, f.line, f.rule))
    return findings


def iter_files(paths):
    for p in paths:
        if os.path.isdir(p):
            for root, dirs, files in os.walk(p):
                dirs[:] = [d for d in dirs if d not in (".git", "node_modules", "vendor")]
                for name in sorted(files):
                    if name.endswith((".yaml", ".yml", ".json")):
                        yield os.path.join(root, name)
        else:
            yield p


def verdict(findings):
    if any(f.severity == "block" for f in findings):
        return "BLOCK"
    if any(f.severity == "review" for f in findings):
        return "REVIEW"
    return "CLEAN"


def render_text(findings, files_scanned):
    out = [f"otelguard: {verdict(findings)} — {len(findings)} finding(s) "
           f"in {files_scanned} file(s)"]
    for f in findings:
        out.append(f"  [{f.severity.upper()}] {f.file}:{f.line} {f.rule}")
        out.append(f"      {f.message}")
        out.append(f"      fix: {f.fix}")
    return "\n".join(out)


def render_markdown(findings, files_scanned):
    out = [f"# otelguard: {verdict(findings)}", "",
           f"{len(findings)} finding(s) in {files_scanned} file(s).", ""]
    for f in findings:
        out.append(f"- **{f.severity.upper()}** `{f.file}:{f.line}` "
                   f"`{f.rule}` — {f.message} _Fix:_ {f.fix}")
    return "\n".join(out)


def main(argv=None):
    ap = argparse.ArgumentParser(prog="otelguard", description=__doc__)
    ap.add_argument("paths", nargs="+", help="config files or directories")
    ap.add_argument("--json", action="store_true")
    ap.add_argument("--markdown", action="store_true")
    ap.add_argument("--fail-on", choices=["block", "review", "never"], default="block")
    args = ap.parse_args(argv)

    findings, scanned = [], 0
    for path in iter_files(args.paths):
        try:
            with open(path, encoding="utf-8", errors="replace") as fh:
                text = fh.read()
        except OSError as e:
            print(f"otelguard: cannot read {path}: {e}", file=sys.stderr)
            return 2
        scanned += 1
        findings.extend(scan_text(path, text))

    if args.json:
        print(json.dumps({"verdict": verdict(findings), "files_scanned": scanned,
                          "findings": [asdict(f) for f in findings]}, indent=2))
    elif args.markdown:
        print(render_markdown(findings, scanned))
    else:
        print(render_text(findings, scanned))

    if args.fail_on == "never":
        return 0
    threshold = SEVERITIES[args.fail_on]
    return 1 if any(SEVERITIES[f.severity] >= threshold for f in findings) else 0


if __name__ == "__main__":
    sys.exit(main())
