"""Check the live workflows and the examples distributed to other projects."""

from pathlib import Path
import re
import unittest

import yaml


ROOT = Path(__file__).resolve().parents[1]
PIN = re.compile(r"[^@\s]+@[0-9a-f]{40}")


def uses_in(workflow):
    for job in workflow["jobs"].values():
        if "uses" in job:
            yield job
        for step in job.get("steps", []):
            if "uses" in step:
                yield step


def read(path):
    # Keep GitHub's 'on' key and 'false' input values as strings.
    return yaml.load(path.read_text(encoding="utf-8"), Loader=yaml.BaseLoader)


class WorkflowTests(unittest.TestCase):
    def test_pins_and_checkout_credentials(self):
        for directory in (".github/workflows", "workflow-templates"):
            files = sorted((ROOT / directory).glob("*.y*ml"))
            self.assertTrue(files, directory)
            for path in files:
                workflow = read(path)
                with self.subTest(path=path):
                    self.assertNotIn("pull_request_target", workflow["on"])
                    self.assertIn("permissions", workflow)
                for step in uses_in(workflow):
                    ref = step["uses"]
                    with self.subTest(path=path, action=ref):
                        self.assertIsNotNone(PIN.fullmatch(ref))
                        if ref.lower().startswith("actions/checkout@"):
                            self.assertEqual(step["with"]["persist-credentials"], "false")

    def test_source_template_cannot_publish_on_pull_requests(self):
        workflow = read(ROOT / "workflow-templates/source-evidence.yml")
        self.assertEqual(workflow["permissions"], {"contents": "read"})
        jobs = workflow["jobs"]
        self.assertEqual(set(jobs), {"source-evidence", "attest-source"})
        self.assertNotIn("permissions", jobs["source-evidence"])
        attest = jobs["attest-source"]
        self.assertEqual(attest["needs"], "source-evidence")
        self.assertEqual(attest["if"], "github.event_name == 'push' && github.ref == 'refs/heads/main'")
        sbom, = [s for s in jobs["source-evidence"]["steps"]
                 if s.get("uses", "").startswith("anchore/sbom-action@")]
        for key in ("upload-release-assets", "dependency-snapshot", "upload-artifact"):
            self.assertEqual(sbom["with"][key], "false")

    def test_actions_analysis_runs_on_pull_requests_and_main(self):
        workflow = read(ROOT / ".github/workflows/codeql.yml")
        self.assertIn("pull_request", workflow["on"])
        self.assertEqual(workflow["on"]["push"]["branches"], ["main"])
        steps = list(uses_in(workflow))
        init, = [s for s in steps if s["uses"].startswith("github/codeql-action/init@")]
        self.assertEqual(init["with"]["languages"], "actions")
        self.assertTrue(any(s["uses"].startswith("github/codeql-action/analyze@") for s in steps))
