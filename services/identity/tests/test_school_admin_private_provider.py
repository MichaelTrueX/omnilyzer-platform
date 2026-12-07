"""File: services/identity/tests/test_school_admin_private_provider.py
Purpose: Validate the bounded private DEV Keycloak preparation operator.
Related: ops/school_admin_private_provider.py, ops/keycloak_private_dev.py.
No real credentials, provider or host mutation in these unit tests.
"""
import os
from pathlib import Path
import sys
import tempfile
import unittest
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "ops"))
import school_admin_private_provider as m


class PrivateProviderTests(unittest.TestCase):
    """Exercise the exact provisioning scope, deny and custody boundaries."""

    def test_client_and_account_scope(self):
        """No active accounts, public flow, wildcard callback or extra scopes."""
        client = m.client_spec()
        self.assertFalse(client["enabled"])
        self.assertFalse(client["publicClient"])
        self.assertFalse(client["directAccessGrantsEnabled"])
        self.assertFalse(client["implicitFlowEnabled"])
        self.assertFalse(client["serviceAccountsEnabled"])
        self.assertFalse(client["fullScopeAllowed"])
        self.assertEqual(client["redirectUris"], [m.ORIGIN + "/auth/callback"])
        self.assertEqual(client["attributes"], {"pkce.code.challenge.method": "S256"})
        self.assertEqual(client["optionalClientScopes"], [])
        self.assertEqual(len(m.ACCOUNTS), 3)
        for role in m.ACCOUNTS:
            row = m.user_spec(role)
            self.assertFalse(row["enabled"])
            self.assertTrue(row["email"].endswith("@example.invalid"))
            self.assertEqual(row["groups"], [])
            self.assertNotIn("realmRoles", row)

    def test_wrong_approval_has_no_mutation(self):
        """Approval is checked before filesystem, provider or API changes."""
        with mock.patch.object(m, "plan", return_value={"scope": "test"}), \
                mock.patch.object(m, "command") as command, \
                mock.patch.object(m, "durable") as durable:
            with self.assertRaisesRegex(RuntimeError, "EXACT_OWNER_GO_REQUIRED"):
                m.apply("wrong")
            command.assert_not_called()
            durable.assert_not_called()

    def test_unqualified_live_apply_is_disabled(self):
        """Even an exact owner SHA cannot authorize this unqualified draft."""
        packet = {"scope": "synthetic"}
        with mock.patch.object(m, "plan", return_value=packet), \
                mock.patch.object(m, "command") as command, \
                mock.patch.object(m, "durable") as durable:
            with self.assertRaisesRegex(RuntimeError, "LIVE_QUALIFICATION_REQUIRED"):
                m.apply(m.digest(m.encoded(packet)))
            command.assert_not_called()
            durable.assert_not_called()

    def test_startup_inputs_pin_compose_and_deny_import_or_override(self):
        """Use the existing realm volume, exact input bytes and fixed env keys."""
        import json
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            env = ("KEYCLOAK_DB_PASSWORD=" + "x"*48 + "\n"
                   "KEYCLOAK_BOOTSTRAP_ADMIN_USERNAME=dev-operator\n"
                   "KEYCLOAK_BOOTSTRAP_ADMIN_PASSWORD=" + "y"*48 + "\n")
            # Exercise real custody metadata while keeping dummy credential bytes in memory.
            for name in (".env", "realm.json", "compose.yaml"):
                (root / name).touch(mode=0o600, exist_ok=False)
            (root / "compose.yaml").write_text(m.provider.COMPOSE, encoding="utf-8")
            fixture_bytes = {
                root / ".env": env.encode("ascii"),
                root / "realm.json": json.dumps(m.provider.realm("z"*48)).encode("utf-8"),
            }
            with mock.patch.object(m.provider, "BASE", root), \
                    mock.patch.object(Path, "read_bytes", autospec=True,
                                      side_effect=fixture_bytes.__getitem__) as read:
                original, realm, candidate, entries = m.startup_inputs()
                self.assertEqual(original, fixture_bytes[root / ".env"])
                self.assertEqual(realm, fixture_bytes[root / "realm.json"])
                self.assertNotIn(b"--import-realm", candidate)
                self.assertNotIn(b"./realm.json:", candidate)
                self.assertIn(b'command: ["start"]', candidate)
                self.assertEqual(entries["KEYCLOAK_BOOTSTRAP_ADMIN_USERNAME"], "dev-operator")
                fixture_bytes[root / ".env"] += b"COMPOSE_PROJECT_NAME=other\n"
                with self.assertRaisesRegex(RuntimeError, "ENV_KEY_SET"):
                    m.startup_inputs()
                (root / ".env").chmod(0o640)
                read.reset_mock()
                with self.assertRaisesRegex(RuntimeError, "CUSTODY"):
                    m.startup_inputs()
                read.assert_not_called()

    def test_wrong_host_denied(self):
        """Never inspect or access provider custody on a production host."""
        with mock.patch.object(m.socket, "gethostname", return_value="truexmainserver"), \
                mock.patch.object(m, "private_path") as private:
            with self.assertRaisesRegex(RuntimeError, "HOST_OR_UID"):
                m.plan()
            private.assert_not_called()

    def test_durable_private_no_overwrite(self):
        """The attempt and credential files cannot be silently replaced."""
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / "attempt"
            m.durable(path, b"first")
            self.assertEqual(path.stat().st_mode & 0o777, 0o600)
            with self.assertRaises(FileExistsError):
                m.durable(path, b"second")
            self.assertEqual(path.read_bytes(), b"first")

    def test_existing_user_stops_before_first_create(self):
        """Never overwrite an existing account or add any objects after collision."""
        def select(token, collection, field, value, *, absent=False):
            """Inject one existing synthetic-name collision."""
            if collection == "users":
                m.refuse("OBJECT_EXISTS_OR_MISSING")
        with mock.patch.object(m, "verify_realm", return_value="synthetic-management"), \
                mock.patch.object(m, "select", side_effect=select), \
                mock.patch.object(m, "inventory", return_value={}), \
                mock.patch.object(m, "local_request") as request:
            with self.assertRaisesRegex(RuntimeError, "OBJECT_EXISTS_OR_MISSING"):
                m.provision_objects("test-only", {})
            request.assert_not_called()

    def test_provider_role_policy_and_client_drift_denied(self):
        """A new user with inherited management authority or changed client fails."""
        row = {**m.user_spec("author"), "id": "synthetic"}
        with mock.patch.object(m, "local_request", side_effect=[
                [], [{"name": "default-roles-" + m.REALM}], [{"name": "manage-users"}]]):
            with self.assertRaisesRegex(RuntimeError, "UNEXPECTED_CLIENT_ROLE"):
                m.verify_user(row, "test-only", "author", {"management": {"clientId": "realm-management"}})
        with self.assertRaisesRegex(RuntimeError, "CLIENT_CONTRACT"):
            m.verify_client({**m.client_spec(), "enabled": True}, "test-only")
        row = {**m.client_spec(), "id": "synthetic"}
        with mock.patch.object(m, "local_request", return_value=[{"name": "roles"}]):
            with self.assertRaisesRegex(RuntimeError, "CLIENT_SCOPE"):
                m.verify_client(row, "test-only")

    def test_foreign_local_url_denied_before_transport(self):
        """No proxy/redirect/foreign HTTP destination is allowed."""
        for path in ("//foreign.invalid", "https://foreign.invalid", "/https://foreign.invalid"):
            with self.subTest(path=path), mock.patch.object(m, "build_opener") as opener:
                with self.assertRaisesRegex(RuntimeError, "INVALID_LOCAL_PATH"):
                    m.local_request(path)
                opener.assert_not_called()


if __name__ == "__main__":
    unittest.main()
