"""Exercise the collection boundary with test doubles. No network, Java or Docker required."""
import os
from pathlib import Path
import subprocess
from tempfile import TemporaryDirectory
from unittest import TestCase
from unittest.mock import patch

from gate.adapters import Invalid, encode
from gate.collect import collect, execute
from gate.demo import example_policy, examples


class Collection(TestCase):
    def setUp(self):
        quiet = patch("gate.collect.print")
        quiet.start()
        self.addCleanup(quiet.stop)
        self.raw = examples()
        self.raw["semgrep"]["results"] = []
        self.raw["gitleaks"] = []
        self.raw["zap"]["site"][0]["alerts"] = []
        self.raw["codeql"]["runs"][0]["results"] = []
        self.raw["trivy"]["Results"][0]["Vulnerabilities"] = []
        self.rev = "a" * 40
        self.artifacts = []
        self.commands = []

    def write(self, name, path):
        path = Path(path)
        path.write_bytes(encode(self.raw[name]))
        self.artifacts.append(path)

    def fake_command(self, args, **kwargs):
        self.commands.append(args)
        if args[0] == "semgrep":
            self.write("semgrep", args[args.index("--output") + 1])
        elif args[0] == "gitleaks":
            self.write("gitleaks", args[args.index("--report-path") + 1])
        elif args[0] == "bash":
            self.write("zap", Path(args[-1]) / "zap.json")
        elif "/reports/trivy.json" in args:
            folder = Path(next(arg.split(":")[0] for arg in args if arg.endswith(":/reports")))
            self.write("trivy", folder / "trivy.json")

    def test_temporary_raw_evidence_deleted(self):
        with patch("gate.collect.execute", side_effect=self.fake_command):
            result = collect("local", self.rev, example_policy())
        self.assertEqual(result["verdict"], "PASS")
        self.assertEqual(len(self.artifacts), 3)
        self.assertTrue(all(not p.exists() for p in self.artifacts))
        self.assertFalse(result["eligible"])

    def test_tool_timeout_never_passes(self):
        with patch("gate.collect.execute", side_effect=subprocess.TimeoutExpired("demo", 1)):
            result = collect("local", self.rev, example_policy())
        self.assertEqual(result["verdict"], "INCOMPLETE")
        self.assertEqual(len(result["errors"]), 3)

    def test_source_change_aborts_collection(self):
        with patch("gate.collect.source_id", side_effect=["old", "new"]), \
             patch("gate.collect.execute", side_effect=self.fake_command):
            with self.assertRaises(Invalid):
                collect("local", self.rev, example_policy())

    def test_scanner_environment_and_logs(self):
        with patch.dict(os.environ, NVD_API_KEY="placeholder"), patch("subprocess.run") as mock:
            execute(["semgrep"])
            self.assertNotIn("NVD_API_KEY", mock.call_args.kwargs["env"])
            self.assertEqual(mock.call_args.kwargs["stdout"], subprocess.DEVNULL)
            self.assertEqual(mock.call_args.kwargs["stderr"], subprocess.DEVNULL)

    def test_release_wiring_with_substituted_tools(self):
        def sca(folder):
            self.write("dependency-check", folder / "dependency-check.json")

        def zap(folder, image):
            self.assertEqual(image, "quality-sample:" + self.rev[:12])
            self.write("zap", folder / "zap.json")

        with TemporaryDirectory() as name, patch("gate.collect.execute", side_effect=self.fake_command), \
             patch("gate.collect.analyze_dependencies", side_effect=sca), \
             patch("gate.collect.docker_zap", side_effect=zap):
            report = Path(name) / "java.sarif"
            report.write_bytes(encode(self.raw["codeql"]))
            good = collect("release", self.rev, example_policy(), Path(name))
            self.assertTrue(good["eligible"])
            self.assertEqual(len(good["checks"]), 6)
            for cmd in self.commands:
                self.assertNotIn("/var/run/docker.sock", " ".join(cmd))
            report.unlink()
            partial = collect("release", self.rev, example_policy(), Path(name))
            self.assertFalse(partial["eligible"])
            self.assertEqual(partial["verdict"], "INCOMPLETE")
            self.assertEqual(len(partial["errors"]), 1)
