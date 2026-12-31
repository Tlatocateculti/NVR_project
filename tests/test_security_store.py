import os
import tempfile
import time
import unittest
from pathlib import Path
from unittest.mock import patch

from security_store import SecurityStore, is_localhost_url, normalize_origin_url
from status_log import StatusLogStore


class SecurityStoreTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.db_path = Path(self.tmp.name) / "test.db"
        self.ssl_dir = Path(self.tmp.name) / "ssl"
        self.store = SecurityStore(self.db_path, ssl_dir=self.ssl_dir)
        self.log = StatusLogStore(self.db_path)

    def tearDown(self):
        self.tmp.cleanup()

    def test_localhost_is_always_http(self):
        self.assertEqual(normalize_origin_url("https://localhost:8000"), "http://localhost:8000")
        self.assertEqual(normalize_origin_url("http://127.0.0.1:9000/"), "http://127.0.0.1:9000")
        self.assertTrue(is_localhost_url("http://localhost:8000"))
        self.assertFalse(is_localhost_url("https://nvr.lan.local"))

    def test_setup_lock_allows_only_first_local_ip(self):
        allowed1, lock1 = self.store.check_or_claim_setup_lock("192.168.1.10")
        self.assertTrue(allowed1)
        self.assertEqual(lock1, "192.168.1.10")

        allowed2, lock2 = self.store.check_or_claim_setup_lock("192.168.1.25")
        self.assertFalse(allowed2)
        self.assertEqual(lock2, "192.168.1.10")

        allowed_again, _ = self.store.check_or_claim_setup_lock("192.168.1.10")
        self.assertTrue(allowed_again)

        self.store.reset_setup_lock()
        allowed_after_reset, lock_after = self.store.check_or_claim_setup_lock("192.168.1.25")
        self.assertTrue(allowed_after_reset)
        self.assertEqual(lock_after, "192.168.1.25")

    def test_enable_requires_provider_and_origin_then_test_login_promotes_owner(self):
        ok, reason = self.store.can_enable_auth()
        self.assertFalse(ok)
        self.assertIn("Google lub Microsoft", reason)

        pub = self.store.update_oauth_config(
            google_client_id="gid",
            google_client_secret="super-secret-value",
            allowed_origins=["http://localhost:8000", "https://nvr.home.lan"],
        )
        self.assertTrue(pub["has_google"])
        self.assertNotEqual(pub["google_client_secret_masked"], "super-secret-value")

        ok, _ = self.store.can_enable_auth()
        self.assertTrue(ok)

        self.store.check_or_claim_setup_lock("192.168.1.10")
        owner = self.store.complete_initial_verification(
            provider="google",
            subject="g-123",
            email="Owner@Example.com",
            name="Właściciel",
        )
        self.assertEqual(owner["role"], "super_admin")
        self.assertTrue(owner["is_owner"])
        cfg = self.store.get_raw_config()
        self.assertTrue(cfg["enabled"])
        self.assertEqual(cfg["setup_lock_ip"], "")

    def test_same_email_links_google_and_microsoft(self):
        u1 = self.store.record_login(
            provider="google", subject="g-1", email="jan@firma.pl", name="Jan"
        )
        u2 = self.store.record_login(
            provider="microsoft", subject="m-9", email="JAN@FIRMA.PL", name="Jan K."
        )
        self.assertEqual(u1["id"], u2["id"])
        self.assertEqual(u2["google_sub"], "g-1")
        self.assertEqual(u2["microsoft_sub"], "m-9")
        self.assertEqual(u2["role"], "pending")

    def test_admin_cannot_modify_permissions_locked_by_super_admin(self):
        owner = self.store.complete_initial_verification(
            provider="google", subject="o-1", email="owner@test.pl", name="Owner"
        )
        admin = self.store.record_login(
            provider="google", subject="a-1", email="admin@test.pl", name="Admin"
        )
        admin = self.store.update_user_role(
            actor=owner, target_user_id=admin["id"], new_role="admin"
        )
        pending_user = self.store.record_login(
            provider="google", subject="u-1", email="user@test.pl", name="User"
        )
        # Admin can assign initial role when not locked by super-admin.
        user = self.store.update_user_role(
            actor=admin, target_user_id=pending_user["id"], new_role="guest"
        )
        self.assertEqual(user["role"], "guest")
        self.assertFalse(user["permissions_locked_by_superadmin"])

        # Super-admin changes user's role -> now locked against admin edits.
        user = self.store.update_user_role(
            actor=owner, target_user_id=user["id"], new_role="user"
        )
        self.assertTrue(user["permissions_locked_by_superadmin"])

        with self.assertRaises(PermissionError):
            self.store.update_user_role(
                actor=admin, target_user_id=user["id"], new_role="guest"
            )

    def test_invitation_auto_assigns_role(self):
        owner = self.store.complete_initial_verification(
            provider="google", subject="o-1", email="owner@test.pl", name="Owner"
        )
        self.store.create_invitation(actor=owner, email="vip@test.pl", role="advanced_user")
        vip = self.store.record_login(
            provider="microsoft", subject="m-vip", email="vip@test.pl", name="VIP"
        )
        self.assertEqual(vip["role"], "advanced_user")

    def test_download_permission_modes(self):
        owner = self.store.complete_initial_verification(
            provider="google", subject="o-1", email="owner@test.pl", name="Owner"
        )
        guest = self.store.record_login(
            provider="google", subject="g-1", email="guest@test.pl", name="Guest"
        )
        req = self.store.create_download_request(
            user_id=guest["id"], dvr_id=1, channel=2, job_id="job-once"
        )
        self.store.approve_download_request(actor=owner, request_id=req["id"], mode="once")

        ok1, _ = self.store.consume_download_permission(user=guest, job_id="job-once")
        ok2, _ = self.store.consume_download_permission(user=guest, job_id="job-once")
        self.assertTrue(ok1)
        self.assertFalse(ok2)

    def test_owner_transfer_cancel_and_14_day_completion(self):
        owner = self.store.complete_initial_verification(
            provider="google", subject="o-1", email="owner@test.pl", name="Owner"
        )
        sa2 = self.store.record_login(
            provider="google", subject="sa-2", email="sa2@test.pl", name="SA2"
        )
        sa2 = self.store.update_user_role(
            actor=owner, target_user_id=sa2["id"], new_role="super_admin"
        )
        req = self.store.initiate_owner_transfer(actor=sa2)
        cancelled = self.store.cancel_owner_transfer(
            owner=owner, request_id=req["id"], demote_initiator=True
        )
        self.assertEqual(cancelled["status"], "cancelled")
        self.assertEqual(self.store.get_user_by_id(sa2["id"])["role"], "admin")

        # Promote again and test 14-day automatic transfer.
        sa2 = self.store.update_user_role(
            actor=owner, target_user_id=sa2["id"], new_role="super_admin"
        )
        req2 = self.store.initiate_owner_transfer(actor=sa2)
        self.assertEqual(self.store.process_due_owner_transfers(now=time.time() + 100), 0)
        completed = self.store.process_due_owner_transfers(now=req2["execute_after"] + 1)
        self.assertEqual(completed, 1)
        self.assertTrue(self.store.get_user_by_id(sa2["id"])["is_owner"])
        self.assertFalse(self.store.get_user_by_id(owner["id"])["is_owner"])

    def test_audit_events_are_hidden_by_default_and_never_deleted(self):
        self.log.log(severity="info", category="system", code="SYS", title="Zwykły wpis")
        self.log.log(severity="info", category="audit", code="DL", title="Pobranie nagrania")

        normal = self.log.query()
        self.assertEqual(normal["total"], 1)
        self.assertEqual(normal["events"][0]["category"], "system")

        audit = self.log.query(category="audit", include_audit=True)
        self.assertEqual(audit["total"], 1)

        self.log.clear()
        self.assertEqual(self.log.query()["total"], 0)
        self.assertEqual(self.log.query(category="audit", include_audit=True)["total"], 1)

        self.log.prune()
        self.assertEqual(self.log.query(category="audit", include_audit=True)["total"], 1)

    def test_ssl_self_signed_generation_and_callback_whitelist(self):
        self.store.update_oauth_config(
            allowed_origins=["http://localhost:8000", "https://nvr.local.lan"]
        )
        self.assertEqual(
            self.store.resolve_callback_url("https://nvr.local.lan", "google"),
            "https://nvr.local.lan/auth/google/callback",
        )
        self.assertEqual(
            self.store.resolve_callback_url("https://evil.example", "google"),
            "http://localhost:8000/auth/google/callback",
        )
        with self.assertRaises(ValueError):
            self.store.generate_ssl_for_origin("http://localhost:8000")

        info = self.store.generate_ssl_for_origin("https://nvr.local.lan", days=30)
        self.assertTrue(info["ssl_enabled"])
        self.assertEqual(info["san"], "DNS:nvr.local.lan")
        self.assertTrue((self.ssl_dir / "nvr.local.lan.crt").exists())
        self.assertTrue((self.ssl_dir / "nvr.local.lan.key").exists())
        mode = oct((self.ssl_dir / "nvr.local.lan.key").stat().st_mode & 0o777)
        self.assertEqual(mode, "0o600")


if __name__ == "__main__":
    unittest.main()
