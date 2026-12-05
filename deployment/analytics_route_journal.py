"""File: deployment/analytics_route_journal.py

Purpose: Durable, product-only Task14B Analytics private route-switch intent.
         Persist exact signed-release *references* before any 3141 mutation,
         and distinguish prepared, candidate_ready, switched, rollback_pending
         and restored outcomes on restart. Prepare an independent fsynced
         dormant-slot retirement HOLD before any later authorized deletion,
         without trusting a partial stage
         or post-commit rollback attempt as a completed promotion.
Related: deployment/analytics_loopback_guard.py (same RootlessKit supervisor),
         deployment/analytics_active_state_review.py (live OCI observation),
         deployment/replay_sqlite.py (separate existing JTI replay authority),
         deployment/systemd/rootless/omnilyzer-analytics-loopback.service,
         deployment/tests/test_analytics_route_journal.py.

Security: This is a storage/consistency primitive, NEVER an approval of an
         image, OIDC principal, signature or deployment. A future owner-reviewed
         UID991 supervisor must provision its exact directory once, without
         modifying the existing 0.15.0 unit. No import-time I/O. The live
         installed unit is intentionally not wired to this new module.
"""
from __future__ import annotations

from contextlib import contextmanager
from typing import Any
import base64
import ctypes
import fcntl
import hashlib
import ipaddress
import json
import logging
import os
import re
import stat
import threading

from .policy import canonical_bytes


# Section 1: one product-specific durable journal, not a general state store.
ROUTE_JOURNAL_DIRECTORY = "/var/lib/omnilyzer/deployment/analytics-route"
_FILENAME = "transaction.json"
_TEMP = ".transaction.json.next"
_RETIREMENT = "slot-retirement.json"
_RETIREMENT_TEMP = ".slot-retirement.json.next"
_EXECUTIONS = "executions"
_IMAGE_PREFIX = "oci-dev.omnilyzer.ai/omnilyzer/analytics@sha256:"
_SHA = re.compile(r"[0-9a-f]{64}\Z")
_MAX_BYTES = 2048
_MAX_EXECUTION_PROOF_BYTES = 24 * 1024
_MAX_GENERATION = 2**63 - 1
_KEYS = frozenset({
    "schema_version", "phase", "generation", "request_sha256",
    "previous_slot", "previous_image", "previous_container_id",
    "previous_ip", "next_slot", "next_image", "next_container_id", "next_ip",
})
_PHASES = frozenset({"prepared", "candidate_ready", "switched", "rollback_pending", "restored"})
_CONTROL = (KeyboardInterrupt, SystemExit, GeneratorExit)
_ERROR = "TASK014_ANALYTICS_ROUTE_JOURNAL_UNAVAILABLE"


class AnalyticsRouteJournalUnavailable(Exception):
    """One immutable identity or durable route-transition fact is uncertain."""


class AnalyticsCompletionPending(AnalyticsRouteJournalUnavailable):
    """A receipt exists or its publication is uncertain; preserve the route."""


def _reject() -> None:
    """Produce no filesystem path, image, signature or user payload in errors."""
    raise AnalyticsRouteJournalUnavailable(_ERROR)


# Section 2: immutable transaction grammar and canonical file encoding.
def _route_record(raw: object) -> dict[str, object]:
    """Require one exact, bounded Analytics-to-Analytics route intent."""
    if type(raw) is not dict or set(raw) != _KEYS:
        _reject()
    record = dict(raw)
    if (
        type(record["schema_version"]) is not int
        or record["schema_version"] != 1
        or record["phase"] not in _PHASES
        or type(record["generation"]) is not int
        or not 1 <= record["generation"] <= _MAX_GENERATION
        or type(record["request_sha256"]) is not str
        or _SHA.fullmatch(record["request_sha256"]) is None
        or record["request_sha256"] == "0" * 64
        or record["previous_slot"] not in ("blue", "green")
        or record["next_slot"] not in ("blue", "green")
        or record["previous_slot"] == record["next_slot"]
    ):
        _reject()
    for key in ("previous_image", "next_image"):
        value = record[key]
        if (
            type(value) is not str or not value.startswith(_IMAGE_PREFIX)
            or _SHA.fullmatch(value[len(_IMAGE_PREFIX):]) is None
            or value == _IMAGE_PREFIX + "0" * 64
        ):
            _reject()
    if record["previous_image"] == record["next_image"]:
        _reject()
    for key in ("previous_container_id", "next_container_id"):
        value = record[key]
        if type(value) is not str or _SHA.fullmatch(value) is None:
            _reject()
    if record["previous_container_id"] == record["next_container_id"]:
        _reject()
    for key in ("previous_ip", "next_ip"):
        value = record[key]
        try:
            address = ipaddress.ip_address(value)
        except (TypeError, ValueError):
            _reject()
        if (
            type(address) is not ipaddress.IPv4Address
            or str(address) != value or not address.is_private
            or address.is_loopback or address.is_link_local
            or address.is_reserved or address.is_multicast
        ):
            _reject()
    if record["previous_ip"] == record["next_ip"]:
        _reject()
    encoded = canonical_bytes(record)
    if type(encoded) is not bytes or len(encoded) > _MAX_BYTES:
        _reject()
    return record


def _decode(payload: bytes) -> dict[str, object]:
    """Refuse duplicate keys, nonfinite numbers and all noncanonical bytes."""
    def unique(pairs: list[tuple[str, object]]) -> dict[str, object]:
        data: dict[str, object] = {}
        for name, value in pairs:
            if name in data:
                raise ValueError("duplicate journal key")
            data[name] = value
        return data

    try:
        if type(payload) is not bytes or not 0 < len(payload) <= _MAX_BYTES:
            _reject()
        result = json.loads(
            payload.decode("ascii"), object_pairs_hook=unique,
            parse_constant=lambda _: (_ for _ in ()).throw(ValueError),
        )
        verified = _route_record(result)
        if payload != canonical_bytes(verified):
            _reject()
        return verified
    except _CONTROL:
        raise
    except Exception:
        _reject()


def _execution_proof(payload: bytes, request_hash: str) -> dict[str, object]:
    """Decode request bytes; a FINISHED replay must authenticate them separately."""
    def unique(pairs):
        result = {}
        for key, value in pairs:
            if key in result:
                _reject()
            result[key] = value
        return result

    try:
        if (type(payload) is not bytes or not 0 < len(payload) <= _MAX_EXECUTION_PROOF_BYTES
                or type(request_hash) is not str or _SHA.fullmatch(request_hash) is None):
            _reject()
        proof = json.loads(payload.decode('ascii'), object_pairs_hook=unique)
        if (type(proof) is not dict or set(proof) != {
                'schema_version', 'request_base64', 'container_id'}
                or type(proof['schema_version']) is not int or proof['schema_version'] != 1
                or type(proof['container_id']) is not str
                or _SHA.fullmatch(proof['container_id']) is None
                or type(proof['request_base64']) is not str
                or canonical_bytes(proof) != payload):
            _reject()
        raw = base64.b64decode(proof['request_base64'], validate=True)
        if (not 0 < len(raw) <= 16 * 1024
                or base64.b64encode(raw).decode('ascii') != proof['request_base64']
                or hashlib.sha256(raw).hexdigest() != request_hash):
            _reject()
        request = json.loads(raw.decode('ascii'), object_pairs_hook=unique)
        if (type(request) is not dict or canonical_bytes(request) != raw
                or type(request.get('schema_version')) is not int
                or request['schema_version'] != 3
                or request.get('product_id') != 'analytics' or request.get('stage') != 'dev'
                or type(request.get('manifest_digest')) is not str
                or not request['manifest_digest'].startswith('sha256:')
                or _SHA.fullmatch(request['manifest_digest'][7:]) is None
                or request.get('exact_image_reference') !=
                    _IMAGE_PREFIX + request['manifest_digest'][7:]):
            _reject()
        return {'canonical_request': raw, 'container_id': proof['container_id'],
                'image': request['exact_image_reference']}
    except _CONTROL:
        raise
    except Exception:
        _reject()


# Section 2b: separate, root-reviewed prospective retirement intent.
# It is deliberately NOT an ordinary route phase: its mere presence blocks
# existing first-successor read/transition methods until a future independently
# reviewed recovery coordinator resolves it. No Docker operation occurs here.
_RETIREMENT_KEYS = frozenset({
    "schema_version", "phase", "request_sha256", "prior_generation",
    "active_slot", "active_image", "active_container_id",
    "dormant_slot", "dormant_image", "dormant_container_id",
    "next_image",
})


def _retirement_record(raw: object) -> dict[str, object]:
    """Require one exact immutable, unrelated-to-secrets retired-slot intent."""
    if type(raw) is not dict or set(raw) != _RETIREMENT_KEYS:
        _reject()
    record = dict(raw)
    if (
        type(record["schema_version"]) is not int
        or record["schema_version"] != 1
        or record["phase"] not in ("retirement_pending", "slot_empty")
        or type(record["prior_generation"]) is not int
        or record["prior_generation"] < 1
        or record["prior_generation"] > _MAX_GENERATION
        or record["active_slot"] not in ("blue", "green")
        or record["dormant_slot"] not in ("blue", "green")
        or record["active_slot"] == record["dormant_slot"]
    ):
        _reject()
    for key in ("request_sha256", "active_container_id", "dormant_container_id"):
        if type(record[key]) is not str or _SHA.fullmatch(record[key]) is None:
            _reject()
    if record["request_sha256"] == "0" * 64 or record["active_container_id"] == record["dormant_container_id"]:
        _reject()
    for key in ("active_image", "dormant_image", "next_image"):
        value = record[key]
        if (type(value) is not str or not value.startswith(_IMAGE_PREFIX)
                or _SHA.fullmatch(value[len(_IMAGE_PREFIX):]) is None
                or value == _IMAGE_PREFIX + "0" * 64):
            _reject()
    if len({record["active_image"], record["dormant_image"], record["next_image"]}) != 3:
        _reject()
    if len(canonical_bytes(record)) > _MAX_BYTES:
        _reject()
    return record


# Section: one Linux-supported exclusive rename, never an overwrite.
def _rename_completed_receipt_exclusive(
    directory_fd: int, pending: str, final_name: str,
) -> None:
    """Atomically publish one fsynced receipt with RENAME_NOREPLACE.

    Linux renameat2(RENAME_NOREPLACE=1) removes the intermediate two-link
    state that would otherwise leave a valid completion permanently in HOLD
    after a crash. No fallback to replace-capable os.rename is permitted.
    """
    if (type(directory_fd) is not int or directory_fd < 0
            or type(pending) is not str or type(final_name) is not str
            or '/' in pending or '/' in final_name
            or not pending.startswith('.completion-')
            or not pending.endswith('.pending')
            or not final_name.startswith('completion-')
            or not final_name.endswith('.json')):
        _reject()
    try:
        libc = ctypes.CDLL(None, use_errno=True)
        rename = libc.renameat2
        rename.argtypes = [
            ctypes.c_int, ctypes.c_char_p, ctypes.c_int,
            ctypes.c_char_p, ctypes.c_uint,
        ]
        rename.restype = ctypes.c_int
        if rename(
            directory_fd, pending.encode('ascii'),
            directory_fd, final_name.encode('ascii'), 1,
        ) != 0:
            logging.getLogger(__name__).warning(
                "completion receipt exclusive rename failed errno=%d", ctypes.get_errno())
            _reject()
    except _CONTROL:
        raise
    except Exception:
        _reject()


# Section 3: exact directory/file identities and atomic file publication.
class AnalyticsRouteJournal:
    """One exclusively owned UID991 route journal; no application secrets."""

    __slots__ = ("_directory", "_uid", "_gid", "_locked_fd", "_locked_thread")

    def __init__(
        self,
        directory: str = ROUTE_JOURNAL_DIRECTORY, *,
        expected_uid: int = 991, expected_gid: int = 991,
    ) -> None:
        """Capture a fixed production path; tests use an isolated directory."""
        if (
            type(directory) is not str or not directory.startswith("/")
            or directory.startswith("//") or "\x00" in directory
            or any(part in ("", ".", "..") for part in directory[1:].split("/"))
            or type(expected_uid) is not int or expected_uid < 1
            or type(expected_gid) is not int or expected_gid < 1
        ):
            raise TypeError(_ERROR)
        object.__setattr__(self, "_directory", directory)
        object.__setattr__(self, "_uid", expected_uid)
        object.__setattr__(self, "_gid", expected_gid)
        object.__setattr__(self, "_locked_fd", None)
        object.__setattr__(self, "_locked_thread", None)

    def __setattr__(self, key: str, value: object) -> None:
        """Prevent path or owner substitution after creation."""
        raise AttributeError("Analytics route journal is immutable")

    def _open_dir(self) -> int:
        """Open only existing, nonsymlink, owner-matched mode0700 directory."""
        descriptor = os.open(
            object.__getattribute__(self, "_directory"),
            os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC,
        )
        info = os.fstat(descriptor)
        if (
            not stat.S_ISDIR(info.st_mode)
            or info.st_uid != object.__getattribute__(self, "_uid")
            or info.st_gid != object.__getattribute__(self, "_gid")
            or stat.S_IMODE(info.st_mode) != 0o700
        ):
            os.close(descriptor)
            _reject()
        return descriptor

    @contextmanager
    def exclusive(self):
        """Hold a nonblocking kernel lock across intent, port change and result.

        A second process cannot begin or recover an overlapping switch.
        This is operation serialization, NOT a signing/deployment grant.
        """
        if object.__getattribute__(self, "_locked_fd") is not None:
            _reject()
        descriptor = None
        try:
            descriptor = self._open_dir()
            fcntl.flock(descriptor, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except _CONTROL:
            raise
        except Exception:
            if descriptor is not None:
                os.close(descriptor)
            _reject()
        object.__setattr__(self, "_locked_fd", descriptor)
        object.__setattr__(self, "_locked_thread", threading.get_ident())
        try:
            yield self
        finally:
            object.__setattr__(self, "_locked_thread", None)
            object.__setattr__(self, "_locked_fd", None)
            os.close(descriptor)

    def exclusive_active(self) -> bool:
        """Report whether this object owns the still-open operation lock."""
        return (
            object.__getattribute__(self, "_locked_fd") is not None
            and object.__getattribute__(self, "_locked_thread")
                == threading.get_ident()
        )

    def _write_handle(self) -> tuple[int, bool]:
        """Obtain a lock for a single write unless already in a transaction."""
        active = object.__getattribute__(self, "_locked_fd")
        if active is not None:
            if object.__getattribute__(self, "_locked_thread") != threading.get_ident():
                _reject()
            return active, False
        descriptor = self._open_dir()
        try:
            fcntl.flock(descriptor, fcntl.LOCK_EX | fcntl.LOCK_NB)
            return descriptor, True
        except Exception:
            os.close(descriptor)
            raise

    def _read_at(
        self, directory_fd: int, *, allow_retirement: bool = False,
    ) -> dict[str, object] | None:
        """Read exact 0600 journal; only recovery may inspect pending retirement.

        The default route/replay path MUST reject the retirement intent.
        Recovery is read-only and still requires exact signed predecessor,
        Docker identity, and journal generation agreement before proceeding.
        """
        entries = set(os.listdir(directory_fd))
        if not entries:
            return None
        permitted = ({_FILENAME}, {_FILENAME, _EXECUTIONS})
        if allow_retirement is True:
            permitted += (
                {_FILENAME, _RETIREMENT},
                {_FILENAME, _EXECUTIONS, _RETIREMENT},
            )
        elif allow_retirement is not False:
            _reject()
        if entries not in permitted:
            _reject()
        if _EXECUTIONS in entries:
            # Execution evidence has its own fixed, private namespace. It
            # must not turn a completed transaction into unexpected residue.
            proofs = self._open_executions(directory_fd)
            os.close(proofs)
        handle = os.open(
            _FILENAME, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC,
            dir_fd=directory_fd,
        )
        try:
            metadata = os.fstat(handle)
            if (
                not stat.S_ISREG(metadata.st_mode)
                or metadata.st_uid != object.__getattribute__(self, "_uid")
                or metadata.st_gid != object.__getattribute__(self, "_gid")
                or metadata.st_nlink != 1
                or stat.S_IMODE(metadata.st_mode) != 0o600
                or not 0 < metadata.st_size <= _MAX_BYTES
            ):
                _reject()
            payload = os.read(handle, _MAX_BYTES + 1)
            if len(payload) != metadata.st_size:
                _reject()
            result = _decode(payload)
            new_meta = os.fstat(handle)
            if (
                (metadata.st_dev, metadata.st_ino, metadata.st_mtime_ns,
                 metadata.st_ctime_ns, metadata.st_size)
                !=
                (new_meta.st_dev, new_meta.st_ino, new_meta.st_mtime_ns,
                 new_meta.st_ctime_ns, new_meta.st_size)
            ):
                _reject()
            return result
        finally:
            os.close(handle)

    def read(self) -> dict[str, object] | None:
        """Return a verified record, or None only for a genuinely empty store."""
        try:
            directory_fd = self._open_dir()
            try:
                return self._read_at(directory_fd)
            finally:
                os.close(directory_fd)
        except _CONTROL:
            raise
        except Exception:
            _reject()

    def record_execution(self, canonical_request: bytes, container_id: str) -> None:
        """Persist verified coordinator inputs BEFORE replay.finish_execution.

        Not approval by itself. The coordinator supplies the independently
        verified canonical signed request and actual staged container ID, never
        copies an image from the route journal. A later reader must match the
        request hash to the protected FINISHED replay before adopting anything.
        Immutable per-request files preserve partial/failed execution evidence.
        """
        try:
            if type(canonical_request) is not bytes:
                _reject()
            request_hash = hashlib.sha256(canonical_request).hexdigest()
            payload = canonical_bytes({'schema_version': 1,
                'request_base64': base64.b64encode(canonical_request).decode('ascii'),
                'container_id': container_id})
            proof = _execution_proof(payload, request_hash)
            with self.exclusive():
                intent = self.read()
                if (type(intent) is not dict or intent.get('phase') != 'switched'
                        or intent.get('request_sha256') != request_hash
                        or intent.get('next_image') != proof['image']
                        or intent.get('next_container_id') != container_id):
                    _reject()
                directory = object.__getattribute__(self, '_locked_fd')
                try:
                    os.mkdir(_EXECUTIONS, 0o700, dir_fd=directory)
                except FileExistsError:
                    pass
                proofs = self._open_executions(directory)
                try:
                    fd = os.open('execution-' + request_hash + '.json',
                        os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC,
                        0o600, dir_fd=proofs)
                    try:
                        st = os.fstat(fd)
                        if (st.st_uid != object.__getattribute__(self, '_uid')
                                or st.st_gid != object.__getattribute__(self, '_gid')
                                or st.st_nlink != 1 or stat.S_IMODE(st.st_mode) != 0o600):
                            _reject()
                        with os.fdopen(os.dup(fd), 'wb') as handle:
                            handle.write(payload)
                            handle.flush()
                        os.fsync(fd)
                        os.fsync(proofs)
                        os.fsync(directory)
                    finally:
                        os.close(fd)
                finally:
                    os.close(proofs)
                if self.read_execution(request_hash) != proof:
                    _reject()
        except _CONTROL:
            raise
        except Exception:
            _reject()

    def _open_executions(self, directory: int) -> int:
        """Open the fixed private proof directory without following links."""
        descriptor = os.open(_EXECUTIONS,
            os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC,
            dir_fd=directory)
        try:
            info = os.fstat(descriptor)
            named = os.stat(_EXECUTIONS, dir_fd=directory, follow_symlinks=False)
            if (not stat.S_ISDIR(info.st_mode)
                    or info.st_uid != object.__getattribute__(self, '_uid')
                    or info.st_gid != object.__getattribute__(self, '_gid')
                    or stat.S_IMODE(info.st_mode) != 0o700
                    or (info.st_dev, info.st_ino) != (named.st_dev, named.st_ino)):
                _reject()
            return descriptor
        except BaseException:
            os.close(descriptor)
            raise

    def read_execution(self, request_hash: str) -> dict[str, object]:
        """Read one exact protected proof; legacy/missing proof is HOLD."""
        directory = proofs = descriptor = None
        try:
            if type(request_hash) is not str or _SHA.fullmatch(request_hash) is None:
                _reject()
            name = 'execution-' + request_hash + '.json'
            directory = self._open_dir()
            proofs = self._open_executions(directory)
            descriptor = os.open(name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK
                | os.O_CLOEXEC, dir_fd=proofs)
            opened = os.fstat(descriptor)
            if (not stat.S_ISREG(opened.st_mode) or opened.st_nlink != 1
                    or opened.st_uid != object.__getattribute__(self, '_uid')
                    or opened.st_gid != object.__getattribute__(self, '_gid')
                    or stat.S_IMODE(opened.st_mode) != 0o600
                    or not 0 < opened.st_size <= _MAX_EXECUTION_PROOF_BYTES):
                _reject()
            with os.fdopen(os.dup(descriptor), 'rb') as handle:
                payload = handle.read(_MAX_EXECUTION_PROOF_BYTES + 1)
            def identity(st):
                return (st.st_dev, st.st_ino, st.st_uid, st.st_gid, st.st_mode,
                        st.st_nlink, st.st_size, st.st_mtime_ns, st.st_ctime_ns)
            if (len(payload) != opened.st_size
                    or identity(os.fstat(descriptor)) != identity(opened)
                    or identity(os.stat(name, dir_fd=proofs, follow_symlinks=False))
                        != identity(opened)):
                _reject()
            current = os.stat(_EXECUTIONS, dir_fd=directory, follow_symlinks=False)
            opened_directory = os.fstat(proofs)
            if ((current.st_dev, current.st_ino)
                    != (opened_directory.st_dev, opened_directory.st_ino)):
                _reject()
            return _execution_proof(payload, request_hash)
        except _CONTROL:
            raise
        except Exception:
            _reject()
        finally:
            if descriptor is not None:
                os.close(descriptor)
            if proofs is not None:
                os.close(proofs)
            if directory is not None:
                os.close(directory)

    # Section: durable, post-replay completed-release evidence.
    # A completed request's short-lived OIDC JTI may legitimately be removed
    # from SQLite long before its signed Analytics image is retired.
    def finish_and_record_completed_release(
        self, canonical_request: bytes, container_id: str, *, replay_guard: object,
        jti: str, run_id: int, run_attempt: int,
    ) -> None:
        """Serialize replay finalization and receipt publication with pruning.

        Durable phases are: executing without receipt; fsynced exact receipt
        with executing (completion pending COMMIT); then committed finished.
        The writer lock prevents pruning until the receipt is durable. If
        COMMIT rolls back, only completion metadata may be reconciled, never
        the deployment or its consumed authorization. Shared replay is frozen.
        """
        from .replay_sqlite import SQLiteReplayGuard, _binding
        from .identity import ReplayError
        if type(replay_guard) is not SQLiteReplayGuard or type(canonical_request) is not bytes:
            _reject()
        request_hash = hashlib.sha256(canonical_request).hexdigest()
        binding = _binding(jti, expires_at=None, request_hash=request_hash,
                           run_id=run_id, run_attempt=run_attempt)
        request = json.loads(canonical_request)
        if (type(request) is not dict or canonical_bytes(request) != canonical_request
                or type(request.get('github_run_id')) is not int
                or type(request.get('github_run_attempt')) is not int
                or request.get('oidc_jti') != binding.jti
                or request.get('github_run_id') != binding.run_id
                or request.get('github_run_attempt') != binding.run_attempt):
            _reject()

        def finalize(connection, effective_time):
            rows = connection.execute(
                "SELECT status FROM consumptions WHERE jti = ? "
                "AND executor_request_sha256 = ? AND github_run_id = ? "
                "AND github_run_attempt = ?",
                (binding.jti, binding.request_hash, binding.run_id, binding.run_attempt),
            ).fetchall()
            if rows not in ([('executing',)], [('finished',)]):
                raise ReplayError("replay request is not accepted")
            # A finished retry is metadata reconciliation only, and must have
            # the exact existing receipt. It cannot create proof after pruning.
            if rows == [('finished',)] and self.read_completed_release(request_hash) is None:
                _reject()
            connection.execute(
                "UPDATE consumptions SET status = 'finished' "
                "WHERE jti = ? AND executor_request_sha256 = ? "
                "AND github_run_id = ? AND github_run_attempt = ? AND status = 'executing'",
                (binding.jti, binding.request_hash, binding.run_id, binding.run_attempt),
            )
            def status():
                rows = connection.execute(
                    "SELECT status FROM consumptions WHERE executor_request_sha256 = ? LIMIT 2",
                    (request_hash,),
                ).fetchall()
                return rows[0][0] if len(rows) == 1 else None
            self._record_completed_release(canonical_request, container_id,
                                           replay_guard=replay_guard, status=status,
                                           allow_existing=True)
        try:
            replay_guard._mutate(finalize)
        except _CONTROL:
            raise
        except Exception:
            # SQLite can roll back COMMIT after the receipt is published.
            # Never restore the old writer underneath that completion proof.
            # A failed read is equally uncertain; startup must reverify the
            # signatures, receipt and live route before metadata reconciliation.
            try:
                published = self.read_completed_release(request_hash) is not None
            except _CONTROL:
                raise
            except Exception:
                published = True
            if published:
                raise AnalyticsCompletionPending(_ERROR) from None
            raise

    def reconcile_completed_release(self, canonical_request: bytes, container_id: str,
                                    *, replay_guard: object) -> None:
        """Finish ONLY an already published completion, without deploying.

        The startup caller must first verify both owner signatures, the exact
        original request and the live immutable image/route. An executing row
        is never admitted; it must actually commit finished before admission.
        """
        request_hash = hashlib.sha256(canonical_request).hexdigest()
        if self.read_completed_release(request_hash) is None:
            _reject()
        request = json.loads(canonical_request)
        self.finish_and_record_completed_release(
            canonical_request, container_id, replay_guard=replay_guard,
            jti=request['oidc_jti'], run_id=request['github_run_id'],
            run_attempt=request['github_run_attempt'],
        )

    def record_completed_release(
        self, canonical_request: bytes, container_id: str, *, replay_guard: object,
    ) -> None:
        """Write a one-time durable completion only AFTER real replay FINISHED.

        This is NOT a deployment approval: the restart reader must separately
        reverify both owner signatures, immutable image and live private route.
        The replay clock remains intentionally bounded and unchanged.
        """
        from .analytics_executor import _read_analytics_execution_status
        request_hash = hashlib.sha256(canonical_request).hexdigest() if type(canonical_request) is bytes else ""
        return self._record_completed_release(
            canonical_request, container_id, replay_guard=replay_guard,
            status=lambda: _read_analytics_execution_status(replay_guard, request_hash),
        )

    def _record_completed_release(self, canonical_request, container_id, *, replay_guard, status,
                                  allow_existing=False):
        from .replay_sqlite import SQLiteReplayGuard
        try:
            if (type(canonical_request) is not bytes
                    or type(container_id) is not str
                    or _SHA.fullmatch(container_id) is None
                    or type(replay_guard) is not SQLiteReplayGuard
                    or os.getuid() != object.__getattribute__(self, '_uid')
                    or os.getgid() != object.__getattribute__(self, '_gid')):
                _reject()
            request_hash = hashlib.sha256(canonical_request).hexdigest()
            proof = self.read_execution(request_hash)
            route = self.read()
            if (
                route is None or route.get('phase') != 'switched'
                or route.get('generation', 0) < 2
                or route.get('request_sha256') != request_hash
                or route.get('next_image') != proof['image']
                or route.get('next_container_id') != container_id
                or proof['canonical_request'] != canonical_request
                or proof['container_id'] != container_id
                or status() != 'finished'
            ):
                _reject()
            payload = canonical_bytes({
                'schema_version': 1,
                'kind': 'ordinary_signed_release_finished',
                'request_sha256': request_hash,
                'image': proof['image'],
                'container_id': container_id,
                'canonical_request_sha256': request_hash,
            })
            with self.exclusive():
                if (self.read() != route
                        or self.read_execution(request_hash) != proof
                        or status() != 'finished'):
                    _reject()
                directory = object.__getattribute__(self, '_locked_fd')
                proofs = self._open_executions(directory)
                pending_identity = None
                published = False
                try:
                    name = 'completion-' + request_hash + '.json'
                    if allow_existing:
                        existing = self.read_completed_release(request_hash)
                        if existing is not None:
                            if canonical_bytes(existing) != payload:
                                _reject()
                            # The reader fsyncs the exact opened file and its
                            # directories. Never replace an existing receipt.
                            return
                    # Do not expose a final receipt until its full payload
                    # has been fsynced. A random pending name never counts as
                    # an authoritative receipt and cannot block later retry.
                    pending = '.completion-' + request_hash + '-' + os.urandom(12).hex() + '.pending'
                    fd = os.open(
                        pending, os.O_WRONLY | os.O_CREAT | os.O_EXCL
                        | os.O_NOFOLLOW | os.O_CLOEXEC,
                        0o600, dir_fd=proofs,
                    )
                    try:
                        st = os.fstat(fd)
                        pending_identity = (st.st_dev, st.st_ino)
                        if (st.st_uid != object.__getattribute__(self, '_uid')
                                or st.st_gid != object.__getattribute__(self, '_gid')
                                or st.st_nlink != 1
                                or stat.S_IMODE(st.st_mode) != 0o600):
                            _reject()
                        if os.write(fd, payload) != len(payload):
                            _reject()
                        os.fsync(fd)
                    finally:
                        os.close(fd)
                    # A single atomic NOREPLACE rename publishes only
                    # after the payload is durable. A power loss cannot
                    # expose a two-link final receipt with no safe retry.
                    _rename_completed_receipt_exclusive(proofs, pending, name)
                    published = True
                    os.fsync(proofs)
                    os.fsync(directory)
                finally:
                    try:
                        if not published and pending_identity is not None:
                            try:
                                st = os.stat(pending, dir_fd=proofs, follow_symlinks=False)
                                if (st.st_dev, st.st_ino) != pending_identity:
                                    _reject()
                                os.unlink(pending, dir_fd=proofs)
                                os.fsync(proofs)
                            except FileNotFoundError:
                                pass
                    finally:
                        os.close(proofs)
                if self.read_completed_release(request_hash) != {
                    'schema_version': 1,
                    'kind': 'ordinary_signed_release_finished',
                    'request_sha256': request_hash,
                    'image': proof['image'],
                    'container_id': container_id,
                    'canonical_request_sha256': request_hash,
                }:
                    _reject()
        except _CONTROL:
            raise
        except Exception:
            _reject()

    def read_completed_release(self, request_hash: str) -> dict[str, object] | None:
        """Read one immutable UID991 completion without trusting it alone.

        Missing file is None; a malformed, symlinked or tampered file is HOLD.
        A caller may NOT use this receipt without signed-owner and live-route
        verification plus real replay status checks.
        """
        directory = proofs = fd = None
        try:
            if (type(request_hash) is not str or _SHA.fullmatch(request_hash) is None
                    or request_hash == '0' * 64):
                _reject()
            directory = self._open_dir()
            proofs = self._open_executions(directory)
            name = 'completion-' + request_hash + '.json'
            try:
                fd = os.open(name, os.O_RDONLY | os.O_NOFOLLOW
                             | os.O_NONBLOCK | os.O_CLOEXEC, dir_fd=proofs)
            except FileNotFoundError:
                return None
            before = os.fstat(fd)
            named = os.stat(name, dir_fd=proofs, follow_symlinks=False)
            if (not stat.S_ISREG(before.st_mode)
                    or before.st_uid != object.__getattribute__(self, '_uid')
                    or before.st_gid != object.__getattribute__(self, '_gid')
                    or stat.S_IMODE(before.st_mode) != 0o600
                    or before.st_nlink != 1 or not 0 < before.st_size <= 768
                    or (before.st_dev, before.st_ino) != (named.st_dev, named.st_ino)):
                _reject()
            payload = os.read(fd, 769)
            # Reading may advance st_atime (relatime/ext4). Do not mistake
            # that ordinary read-only metadata change for file tampering.
            def stable_identity(st):
                return (
                    st.st_dev, st.st_ino, st.st_uid, st.st_gid, st.st_mode,
                    st.st_nlink, st.st_size, st.st_mtime_ns, st.st_ctime_ns,
                )
            if (len(payload) != before.st_size
                    or stable_identity(os.fstat(fd)) != stable_identity(before)):
                _reject()
            def unique(pairs):
                result = {}
                for key, value in pairs:
                    if key in result:
                        _reject()
                    result[key] = value
                return result
            data = json.loads(payload.decode('ascii'), object_pairs_hook=unique)
            if (type(data) is not dict
                    or set(data) != {
                        'schema_version', 'kind', 'request_sha256',
                        'image', 'container_id', 'canonical_request_sha256',
                    }
                    or type(data['schema_version']) is not int
                    or data['schema_version'] != 1
                    or data['kind'] != 'ordinary_signed_release_finished'
                    or data['request_sha256'] != request_hash
                    or data['canonical_request_sha256'] != request_hash
                    or type(data['container_id']) is not str
                    or _SHA.fullmatch(data['container_id']) is None
                    or type(data['image']) is not str
                    or not data['image'].startswith(_IMAGE_PREFIX)
                    or _SHA.fullmatch(data['image'][len(_IMAGE_PREFIX):]) is None
                    or canonical_bytes(data) != payload):
                _reject()
            # A visible rename may have survived a process crash without its
            # directory entry reaching stable storage. Establish the same
            # durability barrier before allowing restart acceptance.
            os.fsync(fd)
            os.fsync(proofs)
            os.fsync(directory)
            return data
        except _CONTROL:
            raise
        except Exception:
            _reject()
        finally:
            if fd is not None:
                os.close(fd)
            if proofs is not None:
                os.close(proofs)
            if directory is not None:
                os.close(directory)

    def _replace_at(
        self, directory_fd: int, new: dict[str, object], *,
        allow_retirement: bool = False,
    ) -> None:
        """Write/fsync private temp, atomic rename and fsync enclosing dir.

        Only the ordinary signed post-retirement transition may read back a
        transaction while a verified slot_empty intent remains present.
        """
        encoded = canonical_bytes(_route_record(new))
        if _TEMP in os.listdir(directory_fd):
            _reject()
        descriptor = os.open(
            _TEMP, os.O_WRONLY | os.O_CREAT | os.O_EXCL
            | os.O_NOFOLLOW | os.O_CLOEXEC,
            0o600, dir_fd=directory_fd,
        )
        try:
            if os.fstat(descriptor).st_uid != object.__getattribute__(self, "_uid"):
                _reject()
            with os.fdopen(os.dup(descriptor), "wb", closefd=True) as handle:
                handle.write(encoded)
                handle.flush()
            os.fsync(descriptor)
            os.replace(
                _TEMP, _FILENAME, src_dir_fd=directory_fd,
                dst_dir_fd=directory_fd,
            )
            os.fsync(directory_fd)
        finally:
            os.close(descriptor)
        if self._read_at(directory_fd, allow_retirement=allow_retirement) != new:
            _reject()

    # Section: durable pre-retirement preparation, deliberately NO deletion.
    def prepare_slot_retirement(
        self, *, request_sha256: str,
        active_slot: str, active_image: str, active_container_id: str,
        dormant_slot: str, dormant_image: str, dormant_container_id: str,
        next_image: str,
    ) -> dict[str, object]:
        """fsync exact dormant-slot intent before any external Docker mutation.

        Caller MUST previously authenticate both Task013 signed images and
        measure the exact dormant slot using the UID991 read-only inspector.
        This journal cannot establish such proof. A pending intent is never
        cleared by this method, so restart/read/begin fail CLOSED until the
        separately authorized recovery coordinator resolves it. The active
        3141 writer and all volumes, data and OCI images remain untouched.
        """
        try:
            directory, borrowed = self._write_handle()
            try:
                previous = self._read_at(directory)
                if (
                    type(previous) is not dict
                    or previous["phase"] != "switched"
                    or previous["next_slot"] != active_slot
                    or previous["next_image"] != active_image
                    or previous["next_container_id"] != active_container_id
                    or previous["previous_slot"] != dormant_slot
                    or previous["previous_image"] != dormant_image
                    or previous["previous_container_id"] != dormant_container_id
                    or _RETIREMENT in os.listdir(directory)
                    or previous["generation"] >= _MAX_GENERATION
                    or previous["request_sha256"] == request_sha256
                ):
                    _reject()
                record = _retirement_record({
                    "schema_version": 1, "phase": "retirement_pending",
                    "request_sha256": request_sha256,
                    "prior_generation": previous["generation"],
                    "active_slot": active_slot, "active_image": active_image,
                    "active_container_id": active_container_id,
                    "dormant_slot": dormant_slot, "dormant_image": dormant_image,
                    "dormant_container_id": dormant_container_id,
                    "next_image": next_image,
                })
                payload = canonical_bytes(record)
                # Single create-only intent: no overwrite, rename or cleanup
                # on ambiguous partial fsync. Operators must reconcile any
                # preexisting file before attempting a subsequent release.
                descriptor = os.open(
                    _RETIREMENT, os.O_WRONLY | os.O_CREAT | os.O_EXCL
                    | os.O_NOFOLLOW | os.O_CLOEXEC, 0o600,
                    dir_fd=directory,
                )
                try:
                    info = os.fstat(descriptor)
                    if (
                        info.st_uid != object.__getattribute__(self, "_uid")
                        or info.st_gid != object.__getattribute__(self, "_gid")
                        or info.st_nlink != 1
                        or stat.S_IMODE(info.st_mode) != 0o600
                    ):
                        _reject()
                    with os.fdopen(os.dup(descriptor), "wb") as output:
                        output.write(payload)
                        output.flush()
                    os.fsync(descriptor)
                    os.fsync(directory)
                finally:
                    os.close(descriptor)
                if self._read_retirement_at(directory) != record:
                    _reject()
                return record
            finally:
                if borrowed:
                    os.close(directory)
        except _CONTROL:
            raise
        except Exception:
            _reject()

    # Section: mark observed vacancy only after an independent UID991 read.
    def confirm_slot_retired(self, *, pending: dict[str, object]) -> dict[str, object]:
        """Persist exact empty-slot observation, never remove Docker assets.

        This method MUST follow an independently approved stopped-container
        retirement operation. It reads live Docker/RootlessKit under UID991,
        validates the still-active signed writer and requires the named prior
        slot to be absent. A failed/crashed confirmation leaves the existing
        retirement intent and prevents ordinary promotion until recovery.
        This is not by itself permission to stage, switch routes, or delete.
        """
        from .analytics_active_state_review import (
            AnalyticsActiveState, inspect_analytics_active_state,
            verify_empty_analytics_candidate_slot,
        )
        try:
            if os.geteuid() != 991 or type(pending) is not dict:
                _reject()
            if _retirement_record(pending) != pending or pending["phase"] != "retirement_pending":
                _reject()
            directory, borrowed = self._write_handle()
            try:
                entries = set(os.listdir(directory))
                if entries not in (
                    {_FILENAME, _RETIREMENT},
                    {_FILENAME, _RETIREMENT, _EXECUTIONS},
                ):
                    _reject()
                recorded = self._read_retirement_at(directory)
                prior = self._read_at(directory, allow_retirement=True)
                if (
                    recorded != pending or prior is None
                    or prior["phase"] != "switched"
                    or prior["generation"] != pending["prior_generation"]
                    or prior["next_slot"] != pending["active_slot"]
                    or prior["next_image"] != pending["active_image"]
                    or prior["next_container_id"] != pending["active_container_id"]
                    or prior["previous_slot"] != pending["dormant_slot"]
                    or prior["previous_image"] != pending["dormant_image"]
                    or prior["previous_container_id"] != pending["dormant_container_id"]
                ):
                    _reject()
                live = inspect_analytics_active_state()
                if (
                    type(live) is not AnalyticsActiveState
                    or live.read_only is not True
                    or live.deployment_authorized is not False
                    or live.active_slot != pending["active_slot"]
                    or live.active_image != pending["active_image"]
                    or live.active_container_id != pending["active_container_id"]
                    or live.candidate_slot != pending["dormant_slot"]
                    or live.candidate_probe_present is not False
                    or live.private_ingress_port != 3141
                ):
                    _reject()
                verify_empty_analytics_candidate_slot(pending["dormant_slot"])
                if inspect_analytics_active_state() != live:
                    _reject()
                done = _retirement_record({**pending, "phase": "slot_empty"})
                if _RETIREMENT_TEMP in os.listdir(directory):
                    _reject()
                descriptor = os.open(
                    _RETIREMENT_TEMP, os.O_WRONLY | os.O_CREAT | os.O_EXCL
                    | os.O_NOFOLLOW | os.O_CLOEXEC, 0o600, dir_fd=directory,
                )
                try:
                    metadata = os.fstat(descriptor)
                    if (
                        metadata.st_uid != object.__getattribute__(self, "_uid")
                        or metadata.st_gid != object.__getattribute__(self, "_gid")
                        or metadata.st_nlink != 1
                        or stat.S_IMODE(metadata.st_mode) != 0o600
                    ):
                        _reject()
                    with os.fdopen(os.dup(descriptor), "wb") as output:
                        output.write(canonical_bytes(done))
                        output.flush()
                    os.fsync(descriptor)
                    os.replace(
                        _RETIREMENT_TEMP, _RETIREMENT,
                        src_dir_fd=directory, dst_dir_fd=directory,
                    )
                    os.fsync(directory)
                finally:
                    os.close(descriptor)
                if self._read_retirement_at(directory) != done:
                    _reject()
                return done
            finally:
                if borrowed:
                    os.close(directory)
        except _CONTROL:
            raise
        except Exception:
            _reject()

    def _read_retirement_at(self, directory: int) -> dict[str, object]:
        """Read exact fsynced 0600 intent; refuse symlink/hardlink or drift."""
        fd = os.open(
            _RETIREMENT, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC,
            dir_fd=directory,
        )
        try:
            before = os.fstat(fd)
            if (
                not stat.S_ISREG(before.st_mode)
                or before.st_uid != object.__getattribute__(self, "_uid")
                or before.st_gid != object.__getattribute__(self, "_gid")
                or before.st_nlink != 1
                or stat.S_IMODE(before.st_mode) != 0o600
                or not 0 < before.st_size <= _MAX_BYTES
            ):
                _reject()
            data = os.read(fd, _MAX_BYTES + 1)
            if len(data) != before.st_size:
                _reject()
            def unique(pairs: list[tuple[str, object]]) -> dict[str, object]:
                """Reject duplicate keys, never last-write-wins authority."""
                parsed: dict[str, object] = {}
                for key, value in pairs:
                    if key in parsed:
                        _reject()
                    parsed[key] = value
                return parsed
            obj = json.loads(
                data.decode("ascii"), object_pairs_hook=unique,
                parse_constant=lambda _: (_ for _ in ()).throw(ValueError),
            )
            result = _retirement_record(obj)
            after = os.fstat(fd)
            if (
                data != canonical_bytes(result)
                or (before.st_dev, before.st_ino, before.st_mtime_ns,
                    before.st_ctime_ns, before.st_size) !=
                   (after.st_dev, after.st_ino, after.st_mtime_ns,
                    after.st_ctime_ns, after.st_size)
            ):
                _reject()
            return result
        finally:
            os.close(fd)

    def read_slot_retirement(self) -> dict[str, object] | None:
        """Return the pending intent after restart without clearing a HOLD."""
        try:
            directory = self._open_dir()
            try:
                entries = set(os.listdir(directory))
                if _RETIREMENT not in entries:
                    # Refuse to hide unknown files behind a "no intent" claim.
                    self._read_at(directory)
                    return None
                if entries not in (
                    {_FILENAME, _RETIREMENT},
                    {_FILENAME, _RETIREMENT, _EXECUTIONS},
                ):
                    _reject()
                record = self._read_retirement_at(directory)
                # The original durable route identity must corroborate the
                # intent even after a process restart. It remains a HOLD,
                # never self-authorizing deletion or route mutation.
                prior = self._read_at(directory, allow_retirement=True)
                if (
                    type(prior) is not dict or prior["phase"] != "switched"
                    or prior["generation"] != record["prior_generation"]
                    or prior["next_slot"] != record["active_slot"]
                    or prior["next_image"] != record["active_image"]
                    or prior["next_container_id"] != record["active_container_id"]
                    or prior["previous_slot"] != record["dormant_slot"]
                    or prior["previous_image"] != record["dormant_image"]
                    or prior["previous_container_id"] != record["dormant_container_id"]
                ):
                    _reject()
                return record
            finally:
                os.close(directory)
        except _CONTROL:
            raise
        except Exception:
            _reject()

    # Section: bind staged next container to an already fsynced retired slot.
    def begin_after_retirement(
        self, *, request_sha256: str,
        next_container_id: str, next_ip: str,
    ) -> dict[str, object]:
        """Atomically adopt a staged signed candidate after slot_empty proof.

        The independently authorized UID991 executor must have already
        verified the staged immutable OCI, private network and signed next
        release before providing its exact container ID and private IP.
        This journal cannot independently authenticate those external inputs.
        It never stages Docker, changes ports, consumes replay or selects an
        image from a caller-provided version. An interrupted file transition
        remains a hard HOLD until protected recovery reconciles it.
        """
        try:
            if os.geteuid() != 991:
                _reject()
            directory, borrowed = self._write_handle()
            try:
                entries = set(os.listdir(directory))
                if entries not in (
                    {_FILENAME, _RETIREMENT},
                    {_FILENAME, _RETIREMENT, _EXECUTIONS},
                ):
                    _reject()
                intent = self._read_retirement_at(directory)
                prior = self._read_at(directory, allow_retirement=True)
                if (
                    intent["phase"] != "slot_empty"
                    or prior is None or prior["phase"] != "switched"
                    or prior["generation"] != intent["prior_generation"]
                    or prior["generation"] >= _MAX_GENERATION
                    or intent["request_sha256"] != request_sha256
                    or prior["next_slot"] != intent["active_slot"]
                    or prior["next_image"] != intent["active_image"]
                    or prior["next_container_id"] != intent["active_container_id"]
                    or prior["previous_slot"] != intent["dormant_slot"]
                    or prior["previous_image"] != intent["dormant_image"]
                    or prior["previous_container_id"] != intent["dormant_container_id"]
                ):
                    _reject()
                next_record = _route_record({
                    "schema_version": 1, "phase": "prepared",
                    "generation": prior["generation"] + 1,
                    "request_sha256": request_sha256,
                    "previous_slot": intent["active_slot"],
                    "previous_image": intent["active_image"],
                    "previous_container_id": intent["active_container_id"],
                    "previous_ip": prior["next_ip"],
                    "next_slot": intent["dormant_slot"],
                    "next_image": intent["next_image"],
                    "next_container_id": next_container_id,
                    "next_ip": next_ip,
                })
                self._replace_at(directory, next_record, allow_retirement=True)
                # Replacement journal is now fully fsynced; remove only this
                # exact marker. If unlink/fsync fails, normal read() DENIES.
                os.unlink(_RETIREMENT, dir_fd=directory)
                os.fsync(directory)
                if self._read_at(directory) != next_record:
                    _reject()
                return next_record
            finally:
                if borrowed:
                    os.close(directory)
        except _CONTROL:
            raise
        except Exception:
            _reject()

    def begin(
        self, *, request_sha256: str,
        previous_slot: str, previous_image: str,
        previous_container_id: str, previous_ip: str,
        next_slot: str, next_image: str,
        next_container_id: str, next_ip: str,
    ) -> dict[str, object]:
        """Persist PREPARED before mutating 3142 or 3141; forbid unresolved attempts."""
        try:
            directory_fd, close_when_done = self._write_handle()
            try:
                existing = self._read_at(directory_fd)
                if existing is not None:
                    if existing["phase"] in ("prepared", "candidate_ready", "rollback_pending"):
                        _reject()
                    if existing["phase"] == "switched":
                        if (
                            existing["next_slot"] != previous_slot
                            or existing["next_image"] != previous_image
                            or existing["next_container_id"] != previous_container_id
                        ):
                            _reject()
                    else:
                        if (
                            existing["previous_slot"] != previous_slot
                            or existing["previous_image"] != previous_image
                            or existing["previous_container_id"]
                            != previous_container_id
                        ):
                            _reject()
                generation = 1 if existing is None else existing["generation"] + 1
                record = _route_record({
                    "schema_version": 1, "phase": "prepared",
                    "generation": generation, "request_sha256": request_sha256,
                    "previous_slot": previous_slot,
                    "previous_image": previous_image,
                    "previous_container_id": previous_container_id,
                    "previous_ip": previous_ip, "next_slot": next_slot,
                    "next_image": next_image,
                    "next_container_id": next_container_id,
                    "next_ip": next_ip,
                })
                self._replace_at(directory_fd, record)
                return record
            finally:
                if close_when_done:
                    os.close(directory_fd)
        except _CONTROL:
            raise
        except Exception:
            _reject()

    def finish(
        self, record: dict[str, object], *, phase: str,
    ) -> dict[str, object]:
        """Durably record health, switch, rollback intent or restoration.

        A finished switch can only be rolled back after first recording a
        separate fsync-protected rollback_pending intent. A failed process
        can never clear that intent merely by creating a new release.
        This storage primitive does not authorize an operation or a signer.
        """
        try:
            if phase not in ("candidate_ready", "switched", "rollback_pending", "restored"):
                _reject()
            previous = _route_record(record)
            if not (
                (previous["phase"] == "prepared"
                 and phase in ("candidate_ready", "restored"))
                or (previous["phase"] == "candidate_ready"
                    and phase in ("switched", "restored"))
                or (previous["phase"] == "switched"
                    and phase == "rollback_pending")
                or (previous["phase"] == "rollback_pending"
                    and phase == "restored")
            ):
                _reject()
            directory_fd, close_when_done = self._write_handle()
            try:
                current = self._read_at(directory_fd)
                if current != previous:
                    _reject()
                done = {**previous, "phase": phase}
                self._replace_at(directory_fd, done)
                return done
            finally:
                if close_when_done:
                    os.close(directory_fd)
        except _CONTROL:
            raise
        except Exception:
            _reject()


__all__ = (
    "ROUTE_JOURNAL_DIRECTORY", "AnalyticsRouteJournal",
    "AnalyticsRouteJournalUnavailable",
)


# Section: one exact original signed0.16.0 maintenance/OAT bridge.
# This is NOT a general legacy migration API. Root-owned historical receipts
# and source digests are pinned, and only a root:991 0440 certificate can
# attest that exact owner-authorized generation2 return transaction.
LEGACY_REQUEST = "73071f42dffcce2dc7eaa2cf494335b6cc7e85eb7346c074529065f4fb079004"
LEGACY_RUN = 43838827603
LEGACY_FINAL_SHA = "e1efe4109156c6c0116a806dc287f7edbd6e828973db77f2fe4f6d2ceaa5d341"
LEGACY_VERSION = "0.16.0"
LEGACY_SOURCE = "a86a9b5e6a72afac05628e85335cbdf47c6f0255"
LEGACY_PLATFORM_SOURCE = "d18f8f5cab4be0be7873472c26d44d5d9c42a195"
LEGACY_IMAGE = (
    "oci-dev.omnilyzer.ai/omnilyzer/analytics@sha256:"
    "a0ce1e63dd379c939a2e558b04307b129fa79128da1362"
    "caa90d963d8bb3f6a1"
)
LEGACY_GREEN = "c160029c449cbdf37f35515dd25e5e2235cdeb08f3eebe6525fee17d2d839432"
LEGACY_SLOT = "green"
CERTIFICATE_NAME = "legacy-completion-" + LEGACY_REQUEST + ".json"
_LEGACY_KIND = "owner_root_attested_legacy_0160_oat"
_LEGACY_SHA = re.compile(r"[0-9a-f]{64}\Z")
_LEGACY_FIELDS = frozenset({
    "schema_version", "kind", "original_run_id", "request_sha256",
    "current_journal_sha256", "final_release_receipt_sha256",
    "oat_before_sha256", "oat_restored_sha256",
    "oat_returned_sha256", "oat_result_sha256",
    "image", "container_id", "slot", "generation",
    "owner_approved_product_source", "owner_approved_platform_source",
})


class Legacy0160AuthorityUnavailable(Exception):
    """A root-attested historical recovery boundary did not verify."""


def _legacy_reject() -> None:
    raise Legacy0160AuthorityUnavailable("legacy completed release is not verified")


def verify_root_legacy_certificate(
    payload: bytes, *, intent: dict[str, Any], file_uid: int,
    file_gid: int, file_mode: int, file_nlink: int,
) -> dict[str, Any]:
    """Check strictly root-owned immutable bridge + exact current journal.

    A pure parser for negative QA, but *its acceptance alone is NOT authority*.
    Real reads must establish immutable POSIX root:991 mode0440/nlink1 and
    independent live signed release proof in the caller.
    """
    try:
        if (type(payload) is not bytes or not 0 < len(payload) <= 1250
                or (file_uid, file_gid, file_mode, file_nlink) !=
                (0, 991, 0o440, 1)
                or type(intent) is not dict
                or intent.get("generation") != 2
                or intent.get("phase") != "switched"
                or intent.get("request_sha256") != LEGACY_REQUEST
                or intent.get("next_slot") != LEGACY_SLOT
                or intent.get("next_image") != LEGACY_IMAGE
                or intent.get("next_container_id") != LEGACY_GREEN):
            _legacy_reject()

        def unique(pairs):
            result = {}
            for key, value in pairs:
                if key in result:
                    _legacy_reject()
                result[key] = value
            return result

        document = json.loads(payload.decode("ascii"), object_pairs_hook=unique)
        if (type(document) is not dict
                or set(document) != _LEGACY_FIELDS
                or type(document["schema_version"]) is not int
                or document["schema_version"] != 1
                or document["kind"] != _LEGACY_KIND
                or type(document["original_run_id"]) is not int
                or document["original_run_id"] != LEGACY_RUN
                or document["request_sha256"] != LEGACY_REQUEST
                or document["final_release_receipt_sha256"] != LEGACY_FINAL_SHA
                or document["image"] != LEGACY_IMAGE
                or document["container_id"] != LEGACY_GREEN
                or document["owner_approved_product_source"] != LEGACY_SOURCE
                or document["owner_approved_platform_source"] != LEGACY_PLATFORM_SOURCE
                or document["slot"] != LEGACY_SLOT
                or type(document["generation"]) is not int
                or document["generation"] != 2
                or document["current_journal_sha256"] !=
                hashlib.sha256(canonical_bytes(intent)).hexdigest()
                or canonical_bytes(document) != payload):
            _legacy_reject()
        for key in (
            "oat_before_sha256", "oat_restored_sha256",
            "oat_returned_sha256", "oat_result_sha256",
        ):
            if (type(document[key]) is not str
                    or _LEGACY_SHA.fullmatch(document[key]) is None
                    or document[key] == "0" * 64):
                _legacy_reject()
        if len({
            document["oat_before_sha256"], document["oat_restored_sha256"],
            document["oat_returned_sha256"], document["oat_result_sha256"],
        }) != 4:
            _legacy_reject()
        return document
    except (KeyboardInterrupt, SystemExit, GeneratorExit):
        raise
    except Exception:
        _legacy_reject()


def read_root_legacy_certificate(journal: object, intent: dict[str, Any]) -> dict[str, Any]:
    """Read the actual root-minted 0440 file inside UID991 protected journal.

    No caller input can pick a pathname, prefix, uid, mode or source SHA.
    The caller *must additionally verify* replay status, owner Ed25519 and live
    route and recheck journal stability before permitting socket receive.
    """
    directory = proofs = fd = None
    try:
        if (type(journal) is not AnalyticsRouteJournal
                or (os.getuid(), os.geteuid(), os.getgid(), os.getegid()) !=
                (991, 991, 991, 991)):
            _legacy_reject()
        directory = journal._open_dir()
        proofs = journal._open_executions(directory)
        fd = os.open(
            CERTIFICATE_NAME,
            os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC,
            dir_fd=proofs,
        )
        before = os.fstat(fd)
        named = os.stat(CERTIFICATE_NAME, dir_fd=proofs, follow_symlinks=False)
        if (not stat.S_ISREG(before.st_mode)
                or (before.st_dev, before.st_ino) != (named.st_dev, named.st_ino)
                or before.st_nlink != 1 or not 0 < before.st_size <= 1250):
            _legacy_reject()
        payload = os.read(fd, 1251)
        after = os.fstat(fd)
        def stable_identity(st):
            return (
                st.st_dev, st.st_ino, st.st_uid, st.st_gid, st.st_mode,
                st.st_nlink, st.st_size, st.st_mtime_ns, st.st_ctime_ns,
            )
        if (len(payload) != before.st_size
                or stable_identity(before) != stable_identity(after)):
            _legacy_reject()
        return verify_root_legacy_certificate(
            payload, intent=intent,
            file_uid=before.st_uid, file_gid=before.st_gid,
            file_mode=stat.S_IMODE(before.st_mode), file_nlink=before.st_nlink,
        )
    except (KeyboardInterrupt, SystemExit, GeneratorExit):
        raise
    except Exception:
        _legacy_reject()
    finally:
        if fd is not None:
            os.close(fd)
        if proofs is not None:
            os.close(proofs)
        if directory is not None:
            os.close(directory)
