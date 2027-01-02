"""File: deployment/analytics_direct_pilot_probe.py

Purpose: Prepare inert synthetic report events and exercise the actual private
    pilot's JSON bearer, Workspace report and session-revocation API.
Related: analytics_direct_compose.py, analytics_direct_release.py and ADR 0012;
    Analytics app/api/v1/auth/{login,me,logout}, workspaces and summary routes.
The fixed DEV adapter owns host/container admission. This module does not
install an account, open a port, change authorization or grant deployment.
"""
from __future__ import annotations

from dataclasses import asdict, dataclass, field
import json
import re
import subprocess
from uuid import UUID

from .analytics_direct_release import DirectReleaseHold


# Section 1: Trusted local fixture contract. No production accounts or data.
@dataclass(frozen=True, slots=True)
class PilotFixture:
    """An independently seeded synthetic account with one known report."""

    email: str
    password: str = field(repr=False)
    user_id: int
    workspace: str
    foreign_workspace: str
    pageviews: int
    sessions: int
    path: str

    def validate(self) -> None:
        """Require the narrowly scoped synthetic user and nonempty fixture data."""
        try:
            if (
                type(self.email) is not str
                or not re.fullmatch(r"[a-z0-9][a-z0-9._-]{0,63}@example\.invalid", self.email)
                or type(self.password) is not str or not 12 <= len(self.password) <= 256
                or type(self.user_id) is not int or not 0 < self.user_id <= 2**53 - 1
                or type(self.workspace) is not str or type(self.foreign_workspace) is not str
                or str(UUID(self.workspace, version=4)) != self.workspace
                or str(UUID(self.foreign_workspace, version=4)) != self.foreign_workspace
                or self.workspace == self.foreign_workspace
                or type(self.pageviews) is not int or not 1 <= self.pageviews <= 10000
                or type(self.sessions) is not int or not 1 <= self.sessions <= self.pageviews
                or type(self.path) is not str or not re.fullmatch(r"/qa/[a-z0-9/-]{1,120}", self.path)
            ):
                raise ValueError
        except (ValueError, TypeError, AttributeError):
            raise DirectReleaseHold("invalid synthetic Analytics pilot fixture") from None


def prepare_synthetic_report_events(fixture: PilotFixture) -> tuple[dict[str, str], ...]:
    """Derive target-free event payloads for the expected synthetic report.

    This is an in-memory plan for an independently provisioned, fresh isolated
    fixture. It has no database or HTTP caller and no credentials, account or
    Workspace identity in its output. Installation must supply the owner and
    foreign Workspaces and seed the owner report exactly once before probing.
    """
    if type(fixture) is not PilotFixture:
        raise DirectReleaseHold("invalid synthetic Analytics pilot fixture")
    fixture.validate()
    return tuple({
        "eventType": "pageview",
        "path": fixture.path,
        "sessionId": f"qa-pilot-{index % fixture.sessions + 1:05d}",
    } for index in range(fixture.pageviews))


# Section 2: The existing signed image provides Node. Execute only this
# fixed program inside the exact container, over its own loopback, so a
# different host port/proxy cannot satisfy the check. All secrets enter
# through stdin and no credentials or response bodies leave the probe.
_PROBE_JS = r"""
const origin = "http://127.0.0.1:3000";
const auth = "/api/v1/auth";
const workspaces = "/api/v1/workspaces";
const maxBody = 131072;
let token = null;
let uncertainLogin = false;
function requireCheck(ok) {
  if (!ok) throw new Error("probe check failed");
}
async function request(path, method = "GET", body = undefined, bearer = null) {
  const headers = {accept: "application/json"};
  if (body !== undefined) headers["content-type"] = "application/json";
  if (bearer !== null) headers.authorization = "Bearer " + bearer;
  const response = await fetch(origin + path, {
    method, headers, body: body === undefined ? undefined : JSON.stringify(body),
    redirect: "error", cache: "no-store", signal: AbortSignal.timeout(3500),
  });
  requireCheck((response.headers.get("content-type") || "").toLowerCase().startsWith("application/json"));
  const reader = response.body.getReader();
  let size = 0;
  const chunks = [];
  try {
    for (;;) {
      const {value, done} = await reader.read();
      if (done) break;
      size += value.length;
      requireCheck(size <= maxBody);
      chunks.push(Buffer.from(value));
    }
  } finally {
    await reader.cancel().catch(() => {});
  }
  return [response.status, JSON.parse(Buffer.concat(chunks).toString("utf8"))];
}
function success(response) {
  requireCheck(response[0] === 200 && response[1]?.success === true);
  return response[1];
}
async function probe(f) {
  const summary = workspaces + "/" + f.workspace + "/summary?timeframe=7d";
  const foreign = workspaces + "/" + f.foreign_workspace + "/summary?timeframe=7d";
  const live = await request("/livez");
  const ready = await request("/readyz");
  requireCheck(live[0] === 200 && live[1]?.status === "ok");
  requireCheck(ready[0] === 200 && ready[1]?.status === "ready");
  requireCheck((await request(auth + "/me"))[0] === 401);
  requireCheck((await request(summary))[0] === 401);
  // An ambiguous login may already have created a session. Never call it a
  // confirmed negative, and never retry login.
  uncertainLogin = true;
  const login = await request(auth + "/login", "POST", {email: f.email, password: f.password});
  if (login[0] === 400 || login[0] === 401 || login[0] === 429) {
    uncertainLogin = false;
    throw new Error("login denied");
  }
  const payload = success(login);
  requireCheck(typeof payload.accessToken === "string" &&
    /^[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+$/.test(payload.accessToken) &&
    payload.accessToken.length <= 4096);
  token = payload.accessToken;
  uncertainLogin = false;
  const user = success(await request(auth + "/me", "GET", undefined, token)).user;
  requireCheck(user?.id === f.user_id && user?.email === f.email);
  requireCheck(payload.user?.id === f.user_id && payload.user?.email === f.email);
  const list = success(await request(workspaces, "GET", undefined, token)).workspaces;
  requireCheck(Array.isArray(list) && list.length === 1 &&
    list[0].id === f.workspace && list[0].role === "owner");
  const report = success(await request(summary, "GET", undefined, token));
  requireCheck(report.timeframe === "7d" && report.pageviews === f.pageviews &&
    report.uniqueSessions === f.sessions && Array.isArray(report.topPages) &&
    report.topPages.length === 1 && report.topPages[0].path === f.path &&
    report.topPages[0].views === f.pageviews);
  const denied = await request(foreign, "GET", undefined, token);
  requireCheck(denied[0] === 403 && denied[1]?.success === false);
}
async function main() {
  let passed = false;
  let clean = true;
  try {
    const chunks = [];
    let size = 0;
    for await (const chunk of process.stdin) {
      size += chunk.length;
      requireCheck(size <= 4096);
      chunks.push(chunk);
    }
    const fixture = JSON.parse(Buffer.concat(chunks).toString("utf8"));
    await probe(fixture);
    passed = true;
  } catch {
    passed = false;
  } finally {
    if (token !== null) {
      try {
        success(await request(auth + "/logout", "POST", undefined, token));
        requireCheck((await request(auth + "/me", "GET", undefined, token))[0] === 401);
      } catch {
        clean = false;
      }
    }
  }
  if (!clean || uncertainLogin) {
    process.stdout.write("ANALYTICS_PILOT_PROBE_HOLD\n");
    process.exitCode = 2;
  } else if (passed) {
    process.stdout.write("ANALYTICS_PILOT_PROBE_PASS\n");
  } else {
    process.stdout.write("ANALYTICS_PILOT_PROBE_FAIL\n");
    process.exitCode = 1;
  }
}
main().catch(() => {
  process.stdout.write("ANALYTICS_PILOT_PROBE_HOLD\n");
  process.exitCode = 2;
});
"""


# Section 3: Only the fixed DEV adapter calls this private transport.
def _run_pilot_probe(
    docker: tuple[str, ...], container: str, fixture: PilotFixture, environment: dict[str, str],
) -> bool:
    """Run one bounded in-container user journey without logging input or HTTP bodies.

    The caller has already verified the exact DEV host, service and image.
    Unknown execution/session state raises HOLD instead of triggering a blind retry.
    """
    if docker != ("/usr/bin/docker", "--host", "unix:///run/user/991/docker.sock"):
        raise DirectReleaseHold("unexpected DEV pilot probe transport")
    if type(container) is not str or re.fullmatch(r"[0-9a-f]{64}", container) is None:
        raise DirectReleaseHold("exact pilot container required")
    if type(fixture) is not PilotFixture:
        raise DirectReleaseHold("synthetic fixture required")
    fixture.validate()
    raw = json.dumps(asdict(fixture), separators=(",", ":")).encode()
    if len(raw) > 4096:
        raise DirectReleaseHold("synthetic fixture exceeds input bound")
    try:
        result = subprocess.run(
            (*docker, "exec", "--interactive", "--user", "10001:10001", container,
             "/usr/local/bin/node", "--input-type=commonjs", "-e", _PROBE_JS),
            input=raw, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
            env=environment, timeout=55, check=False,
        )
    except (OSError, subprocess.SubprocessError):
        raise DirectReleaseHold("DEV functional probe execution uncertain") from None
    if result.returncode == 0 and result.stdout == b"ANALYTICS_PILOT_PROBE_PASS\n":
        return True
    if result.returncode == 1 and result.stdout == b"ANALYTICS_PILOT_PROBE_FAIL\n":
        return False
    raise DirectReleaseHold("DEV functional probe or session cleanup uncertain")
