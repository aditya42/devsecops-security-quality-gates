"""Collect fresh evidence for the bundled sample only."""
from pathlib import Path
from datetime import datetime, timezone
import os
import shutil
import subprocess
import time
import tempfile
import uuid

from .adapters import TOOLS, LOCAL, check, digest, encode, MAX_BYTES, Invalid
from .engine import assess, now_utc, receipt


def execute(args, timeout=180):
    env = dict(os.environ)
    env.pop("NVD_API_KEY", None)
    env["SEMGREP_ENABLE_VERSION_CHECK"] = "0"
    env["SEMGREP_SEND_METRICS"] = "off"
    # Scanner output can include matched lines. Never print these in release logs.
    subprocess.run(args, check=True, stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
                   stderr=subprocess.DEVNULL, timeout=timeout, env=env)


def source_id():
    paths = [Path("sample/pom.xml"), Path("sample/Dockerfile"), *sorted(Path("sample/src").rglob("*.java"))]
    return digest(encode({str(p): digest(p.read_bytes()) for p in paths}))


def user():
    return str(os.getuid()) + ":" + str(os.getgid())


def docker_zap(folder, image):
    # The app and ZAP share an isolated loopback interface, with no host ports or outbound network.
    name = "quality-" + uuid.uuid4().hex[:12]
    shutil.copyfile("config/passive.yaml", folder / "plan.yaml")
    execute(["docker", "run", "--detach", "--network", "none", "--name", name, image])
    try:
        for _ in range(35):
            try:
                execute(["docker", "exec", name, "bash", "-ec", "exec 3<>/dev/tcp/127.0.0.1/18086"])
                break
            except subprocess.CalledProcessError:
                time.sleep(.5)
        else:
            raise Invalid("Sample failed to start")
        execute(["docker", "run", "--rm", "--network", "container:" + name,
                 "--user", user(), "-e", "HOME=/zap/wrk", "-w", "/zap/wrk",
                 "-v", str(folder) + ":/zap/wrk:rw", "zaproxy/zap-stable:2.16.1",
                 "zap.sh", "-cmd", "-dir", "/zap/wrk/zap-home", "-config", "autoupdate.checkOnStart=false",
                 "-autorun", "/zap/wrk/plan.yaml"], timeout=360)
    finally:
        execute(["docker", "rm", "-f", name])


def analyze_dependencies(folder):
    args = ["docker", "run", "--rm", "--user", user(),
            "-v", str(Path("sample/target/dependency").resolve()) + ":/src:ro",
            "-v", str(folder) + ":/report:rw"]
    cache = Path("build/owasp-cache").resolve()
    cache.mkdir(parents=True, exist_ok=True)
    args += ["-v", str(cache) + ":/usr/share/dependency-check/data:rw"]
    options = ["--scan", "/src", "--format", "JSON", "--out", "/report", "--project", "quality-sample"]
    with tempfile.TemporaryDirectory() as temp:
        if os.environ.get("NVD_API_KEY"):
            config = Path(temp) / "nvd.properties"
            config.write_text("nvd.api.key=" + os.environ["NVD_API_KEY"].strip() + "\n")
            config.chmod(0o600)
            args += ["-v", str(config) + ":/tmp/nvd.properties:ro"]
            options += ["--propertyfile", "/tmp/nvd.properties"]
        execute(args + ["owasp/dependency-check:13.1.0"] + options, timeout=2400)
    (folder / "dependency-check-report.json").rename(folder / "dependency-check.json")


def collect(scope, revision, policy, codeql=None):
    tools = LOCAL if scope == "local" else tuple(TOOLS)
    image = "quality-sample:" + revision[:12]
    built = False
    before = source_id()
    with tempfile.TemporaryDirectory() as tmp:
        root = Path(tmp)
        for tool in tools:
            folder = root / tool
            folder.mkdir()
            output = folder / (tool + ".json")
            succeeded, content, finished = False, b"", None
            try:
                print("Collecting", TOOLS[tool][0], flush=True)
                if tool == "codeql":
                    check(codeql is not None, "Missing CodeQL SARIF")
                    files = list(Path(codeql).glob("*.sarif"))
                    check(len(files) == 1 and not files[0].is_symlink(), "Expected one CodeQL report")
                    finished = datetime.fromtimestamp(files[0].stat().st_mtime, timezone.utc).replace(microsecond=0)
                    shutil.copyfile(files[0], output)
                elif tool == "semgrep":
                    execute(["semgrep", "scan", "--metrics=off", "--disable-version-check", "--no-git-ignore",
                             "--config", "config/semgrep.yml", "--json", "--output", str(output), "sample/src"])
                elif tool == "gitleaks":
                    execute(["gitleaks", "dir", "sample/src", "--redact=100", "--no-banner", "--exit-code=0",
                             "--report-format=json", "--report-path", str(output)])
                elif tool == "dependency-check":
                    analyze_dependencies(folder)
                elif tool == "trivy":
                    execute(["docker", "build", "--tag", image, "sample"], timeout=480)
                    built = True
                    # Save an image archive so the scanner needs no Docker daemon socket.
                    execute(["docker", "save", "-o", str(folder / "sample.tar"), image])
                    execute(["docker", "run", "--rm", "--user", user(),
                             "-v", str(folder) + ":/reports", "aquasec/trivy:0.77.0",
                             "image", "--cache-dir", "/tmp/cache", "--input", "/reports/sample.tar",
                             "--scanners", "vuln", "--format", "json", "--output", "/reports/trivy.json"],
                            timeout=600)
                elif tool == "zap":
                    if scope == "local":
                        execute(["bash", "scripts/passive-local.sh", str(folder)])
                    else:
                        check(built, "Missing sample image")
                        docker_zap(folder, image)
                check(not output.is_symlink() and output.stat().st_size <= MAX_BYTES, "Invalid file")
                content = output.read_bytes()
                succeeded = True
            except (Invalid, OSError, subprocess.SubprocessError) as exc:
                print(tool, "did not complete.", type(exc).__name__, getattr(exc, "returncode", ""))
            (root / (tool + ".json")).write_bytes(content)
            (root / (tool + ".receipt.json")).write_bytes(encode(receipt(
                content, tool, revision, finished or now_utc(), succeeded)))
        check(before == source_id(), "Sample changed during collection")
        return assess(root, scope, revision, policy)
