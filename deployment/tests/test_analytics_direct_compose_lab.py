"""File: deployment/tests/test_analytics_direct_compose_lab.py

Purpose: Opt-in disposable Docker acceptance for the actual direct Compose
    adapter. Two successors, historical replay and a real rollback.
Related: deployment/analytics_direct_compose.py and test_analytics_direct_release.py.
The fixture uses synthetic OCI artifacts and no live Analytics configuration.
Run with OMNILYZER_DIRECT_COMPOSE_LAB=1 and a local Docker daemon.
"""
from __future__ import annotations

from contextlib import contextmanager
from dataclasses import replace
import gzip
import hashlib
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import io
import json
import os
from pathlib import Path
import subprocess
import tarfile
import tempfile
import threading
import time
import unittest
from unittest.mock import patch
from uuid import uuid4

from deployment import analytics_direct_compose as compose
from deployment.analytics_direct_release import release_analytics
from deployment.tests.test_analytics_direct_release import FixtureAdmission


DOCKER = ("/usr/bin/docker", "--host", "unix:///var/run/docker.sock")
OCI_MANIFEST = "application/vnd.oci.image.manifest.v1+json"


def digest_bytes(raw: bytes) -> str:
    """Return the OCI digest of exact bytes."""
    return "sha256:" + hashlib.sha256(raw).hexdigest()


def payload(value: dict) -> bytes:
    """Serialize a small deterministic OCI JSON object."""
    return json.dumps(value, sort_keys=True, separators=(",", ":")).encode()


def images() -> tuple[dict, list[str]]:
    """Create four small synthetic images sharing one static BusyBox layer."""
    busybox = Path("/usr/bin/busybox").read_bytes()
    stream = io.BytesIO()
    with tarfile.open(fileobj=stream, mode="w") as archive:
        entry = tarfile.TarInfo("busybox")
        entry.size, entry.mode = len(busybox), 0o755
        archive.addfile(entry, io.BytesIO(busybox))
    raw = stream.getvalue()
    layer = gzip.compress(raw, mtime=0)
    layer_digest = digest_bytes(layer)
    content = {"blobs/" + layer_digest: ("application/octet-stream", layer)}
    manifests = []
    for version in ("baseline", "version-one", "version-two", "unhealthy"):
        config = payload({
            "architecture": "amd64",
            "os": "linux",
            "config": {
                "Env": ["FIXTURE_VERSION=" + version],
                "Entrypoint": ["/busybox", "sh", "-ec"],
                "Cmd": ['printf "%s" "$FIXTURE_VERSION" > /www/version; '
                        'exec /busybox httpd -f -p 127.0.0.1:8080 -h /www'],
            },
            "rootfs": {"type": "layers", "diff_ids": [digest_bytes(raw)]},
        })
        config_digest = digest_bytes(config)
        content["blobs/" + config_digest] = ("application/octet-stream", config)
        manifest = payload({
            "schemaVersion": 2, "mediaType": OCI_MANIFEST,
            "config": {"mediaType": "application/vnd.oci.image.config.v1+json",
                       "size": len(config), "digest": config_digest},
            "layers": [{"mediaType": "application/vnd.oci.image.layer.v1.tar+gzip",
                        "size": len(layer), "digest": layer_digest}],
        })
        manifest_digest = digest_bytes(manifest)
        content["manifests/" + manifest_digest] = (OCI_MANIFEST, manifest)
        manifests.append(manifest_digest)
    return content, manifests


@contextmanager
def registry(content: dict):
    """Serve exactly this fixture's OCI bytes on an ephemeral loopback port."""
    class OCI(BaseHTTPRequestHandler):
        """Implement the read-only OCI challenge-free endpoints required by Docker."""

        def log_message(self, *_):
            """Keep fixture HTTP traffic out of test output."""

        def do_GET(self):
            """Return only a digest-addressed fixture object."""
            self._serve(head=False)

        def do_HEAD(self):
            """Return the same immutable OCI headers without a body."""
            self._serve(head=True)

        def _serve(self, *, head: bool):
            """Restrict paths to the fixture repository on this loopback instance."""
            if self.path == "/v2/":
                media_type, raw = "application/json", b"{}"
            elif self.path.startswith("/v2/test/direct/"):
                entry = content.get(self.path.removeprefix("/v2/test/direct/"))
                if entry is None:
                    self.send_error(404)
                    return
                media_type, raw = entry
            else:
                self.send_error(404)
                return
            self.send_response(200)
            self.send_header("Content-Type", media_type)
            self.send_header("Content-Length", str(len(raw)))
            self.send_header("Docker-Distribution-Api-Version", "registry/2.0")
            self.send_header("Docker-Content-Digest", digest_bytes(raw))
            self.end_headers()
            if not head:
                self.wfile.write(raw)

    with ThreadingHTTPServer(("127.0.0.1", 0), OCI) as server:
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        try:
            yield f"127.0.0.1:{server.server_port}/test/direct@"
        finally:
            server.shutdown()
            thread.join()


@unittest.skipUnless(os.environ.get("OMNILYZER_DIRECT_COMPOSE_LAB") == "1",
                     "explicit opt-in for disposable local Docker integration")
class DirectComposeLab(unittest.TestCase):
    """Exercise real Compose and HTTP using fixtures for release authority only."""

    def test_two_real_updates_and_rollback(self):
        """Verify real OCI identities, rollback and replay in one isolated project."""
        content, digests = images()
        project = "analytics-direct-lab-" + uuid4().hex[:12]
        with tempfile.TemporaryDirectory(prefix=project) as directory, registry(content) as prefix:
            root = Path(directory)
            config = root / "compose.yaml"
            config.write_text("""services:
  fixture:
    image: ${ANALYTICS_PROD_IMAGE:?immutable fixture required}
    profiles: [blue]
    network_mode: none
    user: "10001:10001"
    read_only: true
    cap_drop: [ALL]
    security_opt: ["no-new-privileges:true"]
    tmpfs: ["/www:rw,noexec,nosuid,nodev,size=1m,mode=1777"]
    mem_limit: 24m
    pids_limit: 16
""")
            docker_home = root / "docker"
            docker_home.mkdir(mode=0o700)
            docker = (*DOCKER, "--config", str(docker_home))
            environment = {**compose.ENVIRONMENT, "HOME": str(root)}
            compose_args = ("compose", "--project-name", project, "--env-file", "/dev/null",
                            "-f", str(config), "--profile", "blue")
            template = {**environment, "ANALYTICS_PROD_IMAGE": prefix + digests[0]}

            def command(*args: str, check: bool = True):
                """Use only this lab daemon and isolated Docker client configuration."""
                return subprocess.run(
                    (*docker, *args), env=template, stdin=subprocess.DEVNULL,
                    capture_output=True, text=True, timeout=30, check=check,
                )

            def probe(container: str) -> bool:
                """Ask the exact running fixture for its real HTTP version response."""
                for _ in range(20):
                    result = command("exec", container, "/busybox", "wget", "-qO-",
                                     "http://127.0.0.1:8080/version", check=False)
                    if result.returncode == 0:
                        return result.stdout in {"baseline", "version-one", "version-two"}
                    time.sleep(0.15)
                return False

            def release(runtime, admitted):
                """Submit immutable fixture approval for one actual OCI manifest."""
                return release_analytics(
                    "prod", admitted.claim.approval_id, state=root, admission=admitted,
                    runtime=runtime, deployment_enabled=True,
                )

            try:
                for digest in digests:
                    command("pull", prefix + digest)
                # Production values are never loaded. All writes use this
                # project's unique label and repository on a loopback port.
                with (
                    patch.multiple(compose, DOCKER=docker, COMPOSE=config, PROJECT=project,
                                   SERVICE="fixture", IMAGE_PREFIX=prefix, ENVIRONMENT=environment),
                    patch.object(compose, "_require_prod_runtime"),
                    patch("deployment.analytics_direct_release.APPROVED_OCI_HOST",
                          prefix.split("/", maxsplit=1)[0]),
                    patch("deployment.analytics_direct_release.ANALYTICS_REPOSITORY", "test/direct"),
                ):
                    runtime = compose.AnalyticsProdCompose(probe)
                    runtime.activate(digests[0])
                    approvals = {}
                    for index in (1, 2, 3):
                        admitted = FixtureAdmission(digests[index], digests[index - 1], index)
                        admitted.claim = replace(admitted.claim, expires_at=int(time.time()) + 300)
                        admitted.evidence = replace(admitted.evidence, image=prefix + digests[index])
                        approvals[index] = admitted
                    for index in (1, 2):
                        result = release(runtime, approvals[index])
                        self.assertEqual((result.outcome, result.verified_digest),
                                         ("deployed", digests[index]))
                    self.assertTrue(release(runtime, approvals[1]).replayed)
                    self.assertEqual(runtime.observed_digest(), digests[2])
                    result = release(runtime, approvals[3])
                    self.assertEqual((result.outcome, result.verified_digest),
                                     ("rolled_back", digests[2]))
                    self.assertEqual(runtime.observed_digest(), digests[2])
                    self.assertTrue(runtime.check(digests[2]))
            finally:
                try:
                    stopped = command(*compose_args, "down", "--volumes", check=False)
                    remaining = command(
                        "ps", "-aq", "--filter", "label=com.docker.compose.project=" + project,
                    )
                    self.assertFalse(remaining.stdout.strip(), "isolated Compose containers remain")
                    self.assertEqual(stopped.returncode, 0, stopped.stderr)
                finally:
                    failures = []
                    for digest in digests:
                        ref = prefix + digest
                        present = command("image", "inspect", ref, check=False)
                        if present.returncode == 0 and command("image", "rm", ref, check=False).returncode:
                            failures.append(ref)
                    self.assertFalse(failures, "isolated fixture images remain")
