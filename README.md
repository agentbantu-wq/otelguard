# otelguard

Audit OpenTelemetry Collector and Prometheus configs for zero-trust
telemetry gaps — before an attacker, or a compromised producer, feeds your
dashboards, alerts, and AI/SRE agents telemetry they should not trust.

Telemetry is a control plane now: agents make remediation decisions from
metrics, logs, and traces. The CNCF's December 2026 zero-trust telemetry
work names three attack paths rooted in implicit trust of upstream inputs —
tail-sampling injection (evidence suppression), Prometheus federation trust
propagation, and query/read-path exfiltration. otelguard is the static,
CI-friendly half of that defence: catch the config gaps that make those
paths possible.

Deterministic, local-only, Python stdlib only. No network, no LLM.

## Usage

```sh
python3 otelguard.py collector.yaml prometheus.yml
python3 otelguard.py ./config-dir --markdown
python3 otelguard.py collector.yaml --json --fail-on review
```

Exit code is 1 when a finding meets `--fail-on` (default: `block`), so it
drops straight into CI. Suppress a single line with a trailing
`# otelguard:ignore <reason>` comment.

## What it flags

| Rule | Severity | Why |
|---|---|---|
| `unauthenticated-receiver` | block | `0.0.0.0` receiver, no authenticator extension — anyone reachable can inject telemetry |
| `plaintext-endpoint` / `remote-write-plaintext` | block | telemetry to a non-local host over `http://` |
| `tls-skip-verify` / `tls-insecure` | block | certificate verification disabled |
| `inline-secret` | block | literal password/api_key/token instead of `*_file` or `${env:...}` |
| `tail-sampling-untrusted-attribute` | review | retention keyed on a producer-set attribute — evidence suppression / flood |
| `prometheus-federation-unauthenticated` | review | `/federate` job with no auth/TLS in its block |
| `federation-honor-labels` | review | upstream target can spoof job/instance labels |
| `cors-wildcard` | review | any web origin can POST telemetry |
| `debug-exporter-in-pipeline` | review | full telemetry written to collector logs |
| `debug-extension-exposed` | review | pprof/zpages/health bound to all interfaces |
| `no-memory-limiter` | review | telemetry flood can OOM the collector and blind you |
| `no-redaction-processor` | info | telemetry leaves the host with no redaction |
| `honor-labels` | info | scrape target overrides job/instance labels |

## Honest limits

This is a heuristic line/context checker, not a full YAML parser and not a
runtime monitor. It cannot prove a receiver is reachable, that mTLS is
enforced by a sidecar, or that NetworkPolicies compensate — treat findings
as review prompts with a safe default, and use `# otelguard:ignore` with a
reason where a compensating control exists. It does not check query-side
authorization on your backend (the third CNCF attack path); lock that down
in Grafana/your vendor.

## Examples

`examples/collector-insecure.yaml` and `examples/prometheus-federation.yaml`
demonstrate a BLOCK verdict (13 findings across both files).

## Tests

```sh
python3 -m unittest discover -s tests -v   # 20 tests
```

MIT licensed.

## Citation

If you use otelguard in your work, please cite it using the metadata in [CITATION.cff](CITATION.cff) — GitHub's "Cite this repository" button uses the same file. Author: Shiva Sampathi.

## Related tools

Part of a small set of deterministic, local-first reliability tools by the same author:

- [logbill](https://github.com/agentbantu-wq/logbill) — find what is inflating your observability bill (logs + metrics audit)
- [k8s-timeline](https://github.com/agentbantu-wq/k8s-timeline) — reconstruct a Kubernetes incident timeline from cluster state
- [alertnoise](https://github.com/agentbantu-wq/alertnoise) — audit alert history for noisy, flapping, non-actionable pages

## License

MIT — see [LICENSE](LICENSE).
