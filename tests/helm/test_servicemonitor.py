import os
from pathlib import Path
import subprocess
import tempfile
import unittest

import yaml


ROOT = Path(__file__).resolve().parents[2]
CHART = ROOT / "deploy" / "helm"
TEMPLATE = "templates/monitor/servicemonitor.yaml"


class UniqueKeyLoader(yaml.SafeLoader):
    def construct_mapping(self, node, deep=False):
        keys = set()
        for key_node, _ in node.value:
            key = self.construct_object(key_node, deep=deep)
            if key in keys:
                raise ValueError(f"duplicate YAML key: {key}")
            keys.add(key)
        return super().construct_mapping(node, deep=deep)


def render(values, extra_args=()):
    with tempfile.TemporaryDirectory() as directory:
        values_file = Path(directory) / "values.yaml"
        values_file.write_text(yaml.safe_dump(values), encoding="utf-8")
        result = subprocess.run(
            [
                os.environ.get("HELM", "helm"),
                "template",
                "test",
                str(CHART),
                "--show-only",
                TEMPLATE,
                "--values",
                str(values_file),
                *extra_args,
            ],
            check=True,
            capture_output=True,
            text=True,
        )
    return yaml.load(result.stdout, Loader=UniqueKeyLoader)


class ServiceMonitorTests(unittest.TestCase):
    def endpoint(self, **monitor_values):
        monitor = render({"serviceMonitor": {"enabled": True, **monitor_values}})
        return monitor["spec"]["endpoints"][0]

    def test_default_http(self):
        self.assertEqual(
            self.endpoint(), {"honorLabels": True, "port": "metrics", "scheme": "http"}
        )

    def test_honor_labels_string_and_boolean_values(self):
        for value, expected in [
            ("true", True),
            ("false", False),
            ("TRUE", True),
            ("False", False),
            (True, True),
            (False, False),
        ]:
            with self.subTest(value=value):
                self.assertIs(self.endpoint(honorLabels=value)["honorLabels"], expected)

    def test_set_string_honor_labels(self):
        monitor = render(
            {"serviceMonitor": {"enabled": True}},
            ("--set-string", "serviceMonitor.honorLabels=false"),
        )
        self.assertIs(monitor["spec"]["endpoints"][0]["honorLabels"], False)

    def test_other_honor_labels_strings_are_preserved(self):
        self.assertEqual(self.endpoint(honorLabels="custom")["honorLabels"], "custom")

    def test_additional_honor_labels_overrides_string_value(self):
        endpoint = self.endpoint(
            honorLabels="true", endpointAdditionalProperties={"honorLabels": False}
        )
        self.assertIs(endpoint["honorLabels"], False)

    def test_https_with_tls_and_relabeling(self):
        properties = {
            "scheme": "https",
            "tlsConfig": {
                "serverName": "metrics.example.test",
                "insecureSkipVerify": False,
                "ca": {"secret": {"name": "metrics-ca", "key": "ca.crt"}},
            },
            "relabelings": [
                {"sourceLabels": ["__meta_kubernetes_pod_name"], "targetLabel": "pod"}
            ],
        }
        endpoint = self.endpoint(endpointAdditionalProperties=properties)
        self.assertEqual(endpoint, {"honorLabels": True, "port": "metrics", **properties})

    def test_explicit_http_and_empty_properties(self):
        self.assertEqual(self.endpoint(endpointAdditionalProperties={})["scheme"], "http")
        self.assertEqual(
            self.endpoint(endpointAdditionalProperties={"scheme": "http"})["scheme"], "http"
        )

    def test_additional_properties_override_endpoint_defaults(self):
        endpoint = self.endpoint(
            interval="30s",
            endpointAdditionalProperties={
                "honorLabels": False,
                "port": "custom-metrics",
                "interval": "15s",
            },
        )
        self.assertEqual(
            endpoint,
            {"honorLabels": False, "port": "custom-metrics", "interval": "15s", "scheme": "http"},
        )

    def test_explicit_empty_scheme_is_not_defaulted(self):
        self.assertEqual(self.endpoint(endpointAdditionalProperties={"scheme": ""})["scheme"], "")

    def test_interval_without_additional_properties(self):
        self.assertEqual(self.endpoint(interval="30s")["interval"], "30s")

    def test_tls_options_do_not_change_default_scheme(self):
        endpoint = self.endpoint(
            endpointAdditionalProperties={"tlsConfig": {"serverName": "metrics.example.test"}}
        )
        self.assertEqual(endpoint["scheme"], "http")
        self.assertEqual(endpoint["tlsConfig"], {"serverName": "metrics.example.test"})

    def test_disabled_monitor_is_not_rendered(self):
        result = subprocess.run(
            [os.environ.get("HELM", "helm"), "template", "test", str(CHART)],
            check=True,
            capture_output=True,
            text=True,
        )
        kinds = [doc.get("kind") for doc in yaml.safe_load_all(result.stdout) if doc]
        self.assertNotIn("ServiceMonitor", kinds)


if __name__ == "__main__":
    unittest.main()
