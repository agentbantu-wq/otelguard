import os
import sys
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
from otelguard import main, scan_text, verdict  # noqa: E402


def rules(text):
    return {f.rule for f in scan_text("cfg.yaml", text)}


CLEAN_COLLECTOR = """
receivers:
  otlp:
    protocols:
      grpc:
        endpoint: 127.0.0.1:4317
        auth:
          authenticator: oidc
processors:
  memory_limiter:
    limit_mib: 512
  redaction:
    blocked_values: ["secret"]
exporters:
  otlp:
    endpoint: https://backend.example.com:4317
extensions:
  oidc:
    issuer_url: https://issuer.example.com
service:
  pipelines:
    traces:
      receivers: [otlp]
      processors: [memory_limiter, redaction]
      exporters: [otlp]
"""


class TestOtelguard(unittest.TestCase):
    def test_clean_collector(self):
        self.assertEqual(scan_text("c.yaml", CLEAN_COLLECTOR), [])
        self.assertEqual(verdict([]), "CLEAN")

    def test_unauthenticated_receiver(self):
        t = "receivers:\n  otlp:\n    protocols:\n      grpc:\n        endpoint: 0.0.0.0:4317\n"
        self.assertIn("unauthenticated-receiver", rules(t))

    def test_authenticated_receiver_not_flagged(self):
        t = ("receivers:\n  otlp:\n    endpoint: 0.0.0.0:4317\n"
              "extensions:\n  oidc:\n    issuer_url: https://i.example.com\n")
        self.assertNotIn("unauthenticated-receiver", rules(t))

    def test_insecure_skip_verify(self):
        self.assertIn("tls-skip-verify", rules("tls:\n  insecure_skip_verify: true\n"))

    def test_insecure_true(self):
        self.assertIn("tls-insecure", rules("exporters:\n  otlp:\n    tls:\n      insecure: true\n"))

    def test_plaintext_endpoint(self):
        self.assertIn("plaintext-endpoint",
                      rules("exporters:\n  otlp:\n    endpoint: http://backend.example.com:4317\n"))

    def test_localhost_plaintext_ok(self):
        self.assertNotIn("plaintext-endpoint",
                         rules("exporters:\n  otlp:\n    endpoint: http://localhost:4317\n"))

    def test_inline_secret(self):
        self.assertIn("inline-secret", rules("exporters:\n  x:\n    api_key: abc123real\n"))

    def test_env_secret_ok(self):
        self.assertNotIn("inline-secret", rules("exporters:\n  x:\n    api_key: ${env:API_KEY}\n"))

    def test_secret_file_ok(self):
        self.assertNotIn("inline-secret", rules("basic_auth:\n  password_file: /run/secrets/pw\n"))

    def test_cors_wildcard(self):
        self.assertIn("cors-wildcard", rules('cors:\n  allowed_origins: ["*"]\n'))

    def test_debug_exporter(self):
        self.assertIn("debug-exporter-in-pipeline",
                      rules("service:\n  pipelines:\n    traces:\n      exporters: [debug, otlp]\n"))

    def test_tail_sampling_attribute(self):
        t = ("processors:\n  tail_sampling:\n    policies:\n"
              "      - name: keep\n        type: string_attribute\n")
        self.assertIn("tail-sampling-untrusted-attribute", rules(t))

    def test_no_memory_limiter(self):
        t = ("receivers:\n  otlp:\nexporters:\n  otlp:\n"
              "service:\n  pipelines:\n    traces:\n      receivers: [otlp]\n")
        self.assertIn("no-memory-limiter", rules(t))

    def test_federation_unauthenticated(self):
        t = ("scrape_configs:\n  - job_name: federate\n"
              "    metrics_path: /federate\n    honor_labels: true\n")
        r = rules(t)
        self.assertIn("prometheus-federation-unauthenticated", r)
        self.assertIn("federation-honor-labels", r)

    def test_federation_authenticated(self):
        t = ("scrape_configs:\n  - job_name: federate\n"
              "    metrics_path: /federate\n    basic_auth:\n"
              "      username: prom\n      password_file: /run/secrets/pw\n")
        self.assertNotIn("prometheus-federation-unauthenticated", rules(t))

    def test_remote_write_plaintext(self):
        t = "remote_write:\n  - url: http://storage.example.com/api/v1/write\n"
        self.assertIn("remote-write-plaintext", rules(t))

    def test_inline_ignore(self):
        t = "tls:\n  insecure_skip_verify: true  # otelguard:ignore lab only\n"
        self.assertNotIn("tls-skip-verify", rules(t))

    def test_verdict_levels(self):
        fs = scan_text("c.yaml", "cors:\n  allowed_origins: ['*']\n")
        self.assertEqual(verdict(fs), "REVIEW")

    def test_main_exit_codes(self):
        import tempfile
        with tempfile.TemporaryDirectory() as d:
            bad = os.path.join(d, "bad.yaml")
            with open(bad, "w") as fh:
                fh.write("tls:\n  insecure_skip_verify: true\n")
            self.assertEqual(main([bad]), 1)
            self.assertEqual(main([bad, "--fail-on", "never"]), 0)
            good = os.path.join(d, "good.yaml")
            with open(good, "w") as fh:
                fh.write(CLEAN_COLLECTOR)
            self.assertEqual(main([good]), 0)


if __name__ == "__main__":
    unittest.main()
