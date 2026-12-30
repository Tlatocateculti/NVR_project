import errno
import os
import tempfile
import time
import unittest
import urllib.error

from status_log import (
    StatusLogStore,
    clamp_max_entries,
    clamp_retention_days,
    classify_error,
    scrub_secrets,
)


class ClassifyErrorTests(unittest.TestCase):
    def test_wrong_port_connection_refused(self):
        info = classify_error(
            ConnectionRefusedError(errno.ECONNREFUSED, "Connection refused"),
            device_ip="192.168.1.50",
            port=555,
            protocol="RTSP",
        )
        self.assertEqual(info["code"], "WRONG_PORT")
        self.assertEqual(info["severity"], "high")
        self.assertIn("555", info["message"])
        self.assertIn("port", info["message"].lower())

    def test_network_unreachable(self):
        err = OSError(errno.ENETUNREACH, "Network is unreachable")
        info = classify_error(err, device_ip="10.99.0.10", port=8000)
        self.assertEqual(info["code"], "NETWORK_UNREACHABLE")
        self.assertEqual(info["severity"], "critical")
        self.assertEqual(info["category"], "network")
        self.assertIn("ścieżki sieciowej", info["message"].lower())

    def test_device_timeout(self):
        info = classify_error(TimeoutError("timed out"), device_ip="192.168.1.20", port=34567)
        self.assertEqual(info["code"], "DEVICE_TIMEOUT")
        self.assertEqual(info["severity"], "high")
        self.assertIn("nie odpowiada", info["message"].lower())

    def test_command_no_response_timeout(self):
        info = classify_error(
            TimeoutError("timed out"),
            context="command",
            device_ip="192.168.1.20",
            port=80,
        )
        self.assertEqual(info["code"], "COMMAND_NO_RESPONSE")
        self.assertEqual(info["category"], "command")
        self.assertIn("polecenie", info["message"].lower())

    def test_auth_failed_http_401(self):
        err = urllib.error.HTTPError("http://192.168.1.20/api", 401, "Unauthorized", {}, None)
        info = classify_error(err, device_ip="192.168.1.20", port=80, protocol="ISAPI")
        self.assertEqual(info["code"], "AUTH_FAILED")
        self.assertEqual(info["severity"], "high")
        self.assertEqual(info["category"], "auth")
        self.assertIn("login lub hasło", info["message"].lower())

    def test_auth_failed_xm_ret_code(self):
        info = classify_error("Ret=203", device_ip="192.168.1.30", port=34567, protocol="NETIP", ret_code=203)
        self.assertEqual(info["code"], "AUTH_FAILED")
        self.assertEqual(info["severity"], "high")
        self.assertIn("hasło", info["message"].lower())

    def test_no_video_stream(self):
        info = classify_error(
            "Kamera nie zwróciła strumienia wideo RTSP.",
            context="video",
            device_ip="192.168.1.40",
            port=554,
        )
        self.assertEqual(info["code"], "NO_VIDEO_STREAM")
        self.assertEqual(info["category"], "video")
        self.assertIn("nie dostarcza obrazu", info["message"].lower())

    def test_rtsp_path_not_found(self):
        info = classify_error(
            "404 Not Found: /bad/path",
            context="rtsp",
            device_ip="192.168.1.40",
            port=554,
        )
        self.assertEqual(info["code"], "RTSP_PATH_NOT_FOUND")
        self.assertEqual(info["category"], "video")

    def test_low_bandwidth(self):
        info = classify_error(
            "Low bitrate / fallback to substream",
            device_ip="192.168.1.41",
            port=554,
        )
        self.assertEqual(info["code"], "LOW_BANDWIDTH")
        self.assertEqual(info["severity"], "low")
        self.assertEqual(info["category"], "bandwidth")

    def test_scrub_secrets(self):
        raw = "rtsp://admin:superSecret123@192.168.1.10:554/stream password=MyPass"
        cleaned = scrub_secrets(raw)
        self.assertNotIn("superSecret123", cleaned)
        self.assertNotIn("MyPass", cleaned)
        self.assertIn("***:***@", cleaned)


class StatusLogStoreTests(unittest.TestCase):
    def setUp(self):
        self.tmpdir = tempfile.TemporaryDirectory()
        self.db_path = os.path.join(self.tmpdir.name, "test_status.db")
        self.store = StatusLogStore(self.db_path)

    def tearDown(self):
        self.tmpdir.cleanup()

    def test_log_dedup_and_filtering(self):
        now = time.time()
        id1 = self.store.log(
            severity="high",
            category="connection",
            code="DEVICE_TIMEOUT",
            message="Kamera 1 nie odpowiada",
            device_ip="192.168.1.10",
            now=now,
        )
        id2 = self.store.log(
            severity="high",
            category="connection",
            code="DEVICE_TIMEOUT",
            message="Kamera 1 nie odpowiada",
            device_ip="192.168.1.10",
            now=now + 10,
        )
        self.assertEqual(id1, id2)

        self.store.log(
            severity="info",
            category="system",
            code="APP_STARTED",
            message="Start aplikacji",
            now=now + 12,
        )
        self.store.log(
            severity="critical",
            category="network",
            code="NETWORK_UNREACHABLE",
            message="Brak sieci",
            device_ip="10.0.0.1",
            now=now + 15,
        )

        res = self.store.query(severities=["high", "critical"])
        self.assertEqual(res["total"], 2)
        self.assertEqual(res["events"][0]["code"], "NETWORK_UNREACHABLE")
        self.assertEqual(res["events"][1]["occurrences"], 2)

        by_search = self.store.query(search="10.0.0.1")
        self.assertEqual(by_search["total"], 1)

        summary = self.store.summary()
        self.assertEqual(summary["total"], 3)
        self.assertEqual(summary["attention_24h"], 2)

    def test_retention_clamping_and_pruning(self):
        self.assertEqual(clamp_retention_days(0), 1)
        self.assertEqual(clamp_retention_days(99), 30)
        self.assertEqual(clamp_max_entries(5), 100)
        self.assertEqual(clamp_max_entries(999999), 100000)

        now = time.time()
        self.store.log(
            severity="info",
            category="system",
            code="OLD",
            message="Stary wpis",
            dedup_window=0,
            now=now - 10 * 86400,
        )
        for i in range(150):
            self.store.log(
                severity="low",
                category="bandwidth",
                code=f"E{i}",
                message=f"Wpis {i}",
                dedup_window=0,
                now=now - (150 - i),
            )

        self.store.update_settings(retention_days=7, max_entries=100)
        after = self.store.query(limit=500)
        self.assertEqual(after["total"], 100)
        codes = {e["code"] for e in after["events"]}
        self.assertNotIn("OLD", codes)
        self.assertIn("E149", codes)

    def test_admin_policy_filters_writes(self):
        self.store.update_settings(
            min_severity="high",
            enabled_categories=["network", "connection"],
            diagnose_interval_seconds=5,
            dedup_window_seconds=99999,
            status_poll_cache_seconds=2,
        )
        s = self.store.get_settings()
        self.assertEqual(s["min_severity"], "high")
        self.assertEqual(s["enabled_categories"], ["network", "connection"])
        self.assertEqual(s["diagnose_interval_seconds"], 15)
        self.assertEqual(s["dedup_window_seconds"], 3600)
        self.assertEqual(s["status_poll_cache_seconds"], 10)

        # Below min_severity -> skipped
        self.assertEqual(
            self.store.log(severity="medium", category="connection", code="M1", message="mid", dedup_window=0),
            0,
        )
        # Disabled category -> skipped
        self.assertEqual(
            self.store.log(severity="critical", category="system", code="S1", message="sys", dedup_window=0),
            0,
        )
        # Allowed severity + category -> stored
        ev_id = self.store.log(
            severity="critical", category="network", code="N1", message="net down", dedup_window=0
        )
        self.assertGreater(ev_id, 0)
        res = self.store.query()
        self.assertEqual(res["total"], 1)
        self.assertEqual(res["events"][0]["code"], "N1")


if __name__ == "__main__":
    unittest.main()
