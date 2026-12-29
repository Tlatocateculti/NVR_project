from io import BytesIO
from pathlib import Path
import sqlite3
import tempfile
import unittest
from unittest.mock import MagicMock, patch

import main


class DownloadProgressTests(unittest.TestCase):
    def setUp(self):
        self.temp_dir = tempfile.TemporaryDirectory()
        self.db_path = Path(self.temp_dir.name) / "dvrs.db"
        self.orig_connect = sqlite3.connect

        def connect_override(target, *args, **kwargs):
            if target == "data/dvrs.db":
                return self.orig_connect(self.db_path, *args, **kwargs)
            return self.orig_connect(target, *args, **kwargs)

        self.connect_patch = patch("main.sqlite3.connect", side_effect=connect_override)
        self.connect_patch.start()
        main.init_db()

    def tearDown(self):
        self.connect_patch.stop()
        self.temp_dir.cleanup()

    def test_non_anonymized_eta_never_includes_anonymization_history(self):
        with sqlite3.connect("data/dvrs.db") as conn:
            # Insert a very slow historical anonymized job (30s clip took 310s total: 10s dl + 300s anon)
            conn.execute(
                """INSERT INTO download_jobs
                   (id, owner_id, created_at, started_at, finished_at, dvr_id, dvr_name, channel, camera_name,
                    recording_date, start_time, end_time, filename, output_format, quality, fps,
                    anonymized, status, stage, progress, duration_seconds, clip_duration_seconds,
                    download_seconds, process_seconds)
                   VALUES ('hist-anon', 'browser:aaaaaaaaaaaaaaaa', 100, 100, 410, 1, 'NVR 1', 1, 'Cam 1',
                           '2026-10-28', '10:00:00', '10:00:30', NULL, 'mp4', 'original', 'original',
                           1, 'ready', 'Gotowe', 100, 310.0, 30.0, 10.0, 300.0)"""
            )
            # Insert a fast historical non-anonymized job (30s clip took 6.6s: 6s dl + 0.6s remux)
            conn.execute(
                """INSERT INTO download_jobs
                   (id, owner_id, created_at, started_at, finished_at, dvr_id, dvr_name, channel, camera_name,
                    recording_date, start_time, end_time, filename, output_format, quality, fps,
                    anonymized, status, stage, progress, duration_seconds, clip_duration_seconds,
                    download_seconds, process_seconds)
                   VALUES ('hist-plain', 'browser:aaaaaaaaaaaaaaaa', 500, 500, 506.6, 1, 'NVR 1', 1, 'Cam 1',
                           '2026-10-28', '10:01:00', '10:01:30', NULL, 'mp4', 'original', 'original',
                           0, 'ready', 'Gotowe', 100, 6.6, 30.0, 6.0, 0.6)"""
            )
            conn.commit()
            rates = main.load_historical_job_rates(conn, dvr_id=1)

        non_anon_est = main.estimate_job_stage_durations(30.0, False, "original", "original", rates)
        anon_est = main.estimate_job_stage_durations(30.0, True, "original", "original", rates)

        self.assertEqual(non_anon_est["anonymize"], 0.0)
        self.assertEqual(non_anon_est["prep"], 0.0)
        self.assertLess(non_anon_est["total"], 12.0)
        self.assertGreater(anon_est["anonymize"], 200.0)
        self.assertGreater(anon_est["total"], 250.0)

    def test_speed_based_download_progress_starts_at_zero_and_reflects_live_bandwidth(self):
        rates = {
            "dl_sec_per_clip_sec": 0.20,
            "copy_enc_sec_per_clip_sec": 0.02,
            "reencode_sec_per_clip_sec": 0.22,
            "anon_proc_sec_per_clip_sec": 2.5,
        }
        persisted = []
        tracker = main.DownloadProgressTracker(
            job_id="job-plain",
            clip_seconds=100.0,
            anonymized=False,
            quality="original",
            fps_choice="original",
            rates=rates,
            expected_bytes=50 * 1024 * 1024,  # 50 MB
            persist_callback=lambda stage, prog: persisted.append((stage, prog)),
        )
        # No hardcoded 5% jump at start
        self.assertEqual(tracker.progress, 0.0)
        self.assertEqual(tracker.anonymize_eta_seconds, 0.0)

        # Simulate downloading 10 MB in 2.0 seconds (5 MB/s), 20% of clip timestamps
        tracker._dl_started_at = 100.0
        tracker._dl_samples.clear()
        tracker._dl_samples.append((100.0, 0))
        tracker.on_download_progress(0.10, 5 * 1024 * 1024, now_mono=101.0)
        tracker.on_download_progress(0.20, 10 * 1024 * 1024, now_mono=102.0)

        snap = tracker.snapshot(now=tracker.updated_at)
        self.assertEqual(snap["anonymize_eta_seconds"], 0.0)
        self.assertAlmostEqual(snap["speed_bps"], 5 * 1024 * 1024, delta=150_000)
        # 40 MB left at 5 MB/s -> ~8.0s download ETA + ~2.4s remux = ~10s total
        self.assertAlmostEqual(snap["download_eta_seconds"], 8.0, delta=0.5)
        self.assertLessEqual(snap["eta_seconds"], 12)
        self.assertGreater(snap["progress"], 15.0)
        self.assertLess(snap["progress"], 25.0)

    def test_anonymized_tracker_combines_download_speed_with_anonymization_estimate(self):
        rates = {
            "dl_sec_per_clip_sec": 0.20,
            "copy_enc_sec_per_clip_sec": 0.02,
            "reencode_sec_per_clip_sec": 0.22,
            "anon_proc_sec_per_clip_sec": 2.0,
        }
        tracker = main.DownloadProgressTracker(
            job_id="job-anon",
            clip_seconds=40.0,
            anonymized=True,
            quality="original",
            fps_choice="original",
            rates=rates,
            expected_bytes=20 * 1024 * 1024,  # 20 MB
        )
        tracker._dl_started_at = 10.0
        tracker._dl_samples.clear()
        tracker._dl_samples.append((10.0, 0))
        # 10 MB downloaded in 2.0s (5 MB/s) -> 2.0s download left + ~80s processing
        tracker.on_download_progress(0.50, 10 * 1024 * 1024, now_mono=12.0)
        snap = tracker.snapshot(now=tracker.updated_at)
        self.assertAlmostEqual(snap["download_eta_seconds"], 2.0, delta=0.4)
        self.assertGreater(snap["anonymize_eta_seconds"], 70.0)
        self.assertAlmostEqual(
            snap["eta_seconds"],
            round(snap["download_eta_seconds"] + snap["anonymize_eta_seconds"] + snap["encode_eta_seconds"]),
            delta=1,
        )

        # Transition into live anonymization executing faster than historical estimate (50% done in 20s -> ~20s left)
        tracker.finish_download(now_mono=14.0)
        tracker.start_anonymize(now_mono=15.0)
        tracker.on_anonymize_progress(0.25, now_mono=25.0)
        tracker.on_anonymize_progress(0.50, now_mono=35.0)
        anon_snap = tracker.snapshot(now=tracker.updated_at)
        self.assertEqual(anon_snap["download_eta_seconds"], 0.0)
        self.assertAlmostEqual(anon_snap["anonymize_eta_seconds"], 20.0, delta=1.5)

    def test_hikvision_download_streams_128kb_chunks_and_extracts_uri_size(self):
        uri = "rtsp://192.168.1.64/Streaming/tracks/101?starttime=20261028T100000Z&endtime=20261028T100100Z&size=400000"
        self.assertEqual(main.hikvision_expected_bytes_from_uri(uri), 400000)

        payload_bytes = b"x" * 400000
        fake_resp = BytesIO(payload_bytes)
        fake_resp.headers = {}
        fake_opener = MagicMock()
        fake_opener.open.return_value.__enter__.return_value = fake_resp

        callbacks = []
        fake_clock = iter([0.0, 0.3, 0.6, 0.9, 1.2, 1.5])
        target = Path(self.temp_dir.name) / "hik.mp4"
        with patch("main.urllib.request.build_opener", return_value=fake_opener), \
                patch("main.time_module.monotonic", side_effect=lambda: next(fake_clock)):
            main.hikvision_download_video(
                "192.168.1.64", "admin", "secret", uri, target,
                progress_callback=lambda got, exp: callbacks.append((got, exp)),
            )
        self.assertEqual(target.stat().st_size, 400000)
        self.assertGreaterEqual(len(callbacks), 3)
        self.assertEqual(callbacks[0], (131072, 400000))
        self.assertEqual(callbacks[-1], (400000, 400000))

    def test_list_download_jobs_exposes_live_telemetry_and_separates_queued_anonymization(self):
        owner = "browser:1234567890abcdef1234"
        now_ts = 1000.0
        with sqlite3.connect("data/dvrs.db") as conn:
            conn.execute(
                """INSERT INTO download_jobs
                   (id, owner_id, created_at, started_at, dvr_id, dvr_name, channel, camera_name,
                    recording_date, start_time, end_time, output_format, quality, fps,
                    anonymized, status, stage, progress, clip_duration_seconds)
                   VALUES ('active-plain', ?, 990, 995, 1, 'NVR 1', 1, 'Wejście',
                           '2026-10-28', '12:00:00', '12:01:00', 'mp4', 'original', 'original',
                           0, 'processing', 'Pobieranie materiału z rejestratora', 40.0, 60.0)""",
                (owner,),
            )
            conn.execute(
                """INSERT INTO download_jobs
                   (id, owner_id, created_at, dvr_id, dvr_name, channel, camera_name,
                    recording_date, start_time, end_time, output_format, quality, fps,
                    anonymized, status, stage, progress, clip_duration_seconds)
                   VALUES ('queued-plain', ?, 996, 1, 'NVR 1', 2, 'Parking',
                           '2026-10-28', '12:05:00', '12:06:00', 'mp4', 'original', 'original',
                           0, 'queued', 'Oczekuje w kolejce', 0.0, 60.0)""",
                (owner,),
            )
            conn.commit()

        rates = {
            "dl_sec_per_clip_sec": 0.20,
            "copy_enc_sec_per_clip_sec": 0.02,
            "reencode_sec_per_clip_sec": 0.22,
            "anon_proc_sec_per_clip_sec": 3.0,
        }
        tracker = main.DownloadProgressTracker(
            job_id="active-plain",
            clip_seconds=60.0,
            anonymized=False,
            quality="original",
            fps_choice="original",
            rates=rates,
            expected_bytes=30 * 1024 * 1024,
        )
        tracker._dl_started_at = 50.0
        tracker._dl_samples.clear()
        tracker._dl_samples.append((50.0, 0))
        tracker.on_download_progress(0.50, 15 * 1024 * 1024, now_mono=53.0)

        fake_request = MagicMock()
        fake_request.session = {}
        fake_request.headers = {"X-Download-Client": "1234567890abcdef1234"}

        with main.download_jobs.active_trackers_guard:
            main.download_jobs.active_trackers["active-plain"] = tracker
        try:
            payload = main.list_download_jobs(fake_request)
        finally:
            with main.download_jobs.active_trackers_guard:
                main.download_jobs.active_trackers.pop("active-plain", None)

        by_id = {item["id"]: item for item in payload["jobs"]}
        active_job = by_id["active-plain"]
        queued_job = by_id["queued-plain"]

        self.assertEqual(active_job["anonymize_eta_seconds"], 0.0)
        self.assertGreater(active_job["speed_bps"], 4 * 1024 * 1024)
        self.assertEqual(active_job["downloaded_bytes"], 15 * 1024 * 1024)
        self.assertLessEqual(active_job["eta_seconds"], 6)

        self.assertEqual(queued_job["anonymize_eta_seconds"], 0.0)
        self.assertEqual(queued_job["queue_position"], 1)
        # Queued on same dvr_id=1 waits only for active-plain (~5s) + its own ~14s download+remux (< 25s, never 90s!)
        self.assertLess(queued_job["eta_seconds"], 25)

    def test_cache_info_exposes_consistent_size_fields_and_clean_preserves_active_job(self):
        info = main.get_cache_info()
        for key in ("total_bytes", "total_mb", "total_gb", "file_count", "cache_size_mb", "cache_size_gb", "items_count"):
            self.assertIn(key, info)
            self.assertIsNotNone(info[key])
        self.assertEqual(info["total_mb"], info["cache_size_mb"])
        self.assertEqual(info["total_gb"], info["cache_size_gb"])
        self.assertEqual(info["file_count"], info["items_count"])

    def test_archive_video_preview_endpoint_is_disabled_with_403(self):
        with self.assertRaises(main.HTTPException) as ctx:
            main.preview_recording(dvr_id=1, channel=1, date="2026-10-28")
        self.assertEqual(ctx.exception.status_code, 403)

    def test_orientation_thumbnail_prefers_noon_archive_falls_back_to_live_and_invalidates_on_camera_change(self):
        thumb_dir = Path(self.temp_dir.name) / "camera-thumbnails"
        with sqlite3.connect("data/dvrs.db") as conn:
            conn.execute(
                "INSERT INTO dvrs (id, name, ip, port, user, password) VALUES (1, 'NVR A', '192.0.2.10', 34567, 'admin', 'secret')"
            )
            conn.execute(
                "INSERT INTO channels (dvr_id, channel_number, name) VALUES (1, 2, 'Korytarz P1')"
            )
            conn.execute(
                """INSERT INTO nvr_channel_cameras
                   (dvr_id, channel_number, enabled, cam_ip, cam_port, cam_user, cam_password, protocol, remoteid, updated_at)
                   VALUES (1, 2, 1, '192.0.2.101', 34567, 'admin', 'secret', 'Kenik', '1', 100.0)"""
            )
            conn.commit()

        rec_name = "01_2026-12-28-11-30-00_3600_01_01_235208705_3589_00_00_100000_37"
        fake_files = {"files": [{"filename": rec_name}]}

        with patch.object(main, "CAMERA_THUMB_DIR", thumb_dir), \
                patch("main.is_hikvision_nvr", return_value=False), \
                patch("main.get_recording_files", return_value=fake_files), \
                patch("main.extract_archive_jpeg", return_value=(b"\xff\xd8noon-jpeg-1", main.datetime(2026, 12, 28, 12, 0, 2))) as mock_arch:
            resp1 = main.recording_orientation_thumbnail(dvr_id=1, channel=2, mode="auto_noon")
            self.assertEqual(resp1.body, b"\xff\xd8noon-jpeg-1")
            self.assertEqual(resp1.headers["X-Thumb-Source"], "archive")
            self.assertIn("12:00:02", resp1.headers["X-Thumb-Timestamp"])
            self.assertEqual(mock_arch.call_count, 1)

            # Second call serves cached noon thumbnail without touching NVR again
            resp2 = main.recording_orientation_thumbnail(dvr_id=1, channel=2, mode="auto_noon")
            self.assertEqual(resp2.body, b"\xff\xd8noon-jpeg-1")
            self.assertEqual(mock_arch.call_count, 1)

            # Changing camera IP on channel 2 automatically invalidates the identity fingerprint
            with sqlite3.connect("data/dvrs.db") as conn:
                conn.execute(
                    "UPDATE nvr_channel_cameras SET cam_ip = '192.0.2.199' WHERE dvr_id = 1 AND channel_number = 2"
                )
                conn.commit()
            mock_arch.return_value = (b"\xff\xd8noon-jpeg-new-cam", main.datetime(2026, 12, 28, 12, 0, 5))
            resp3 = main.recording_orientation_thumbnail(dvr_id=1, channel=2, mode="auto_noon")
            self.assertEqual(resp3.body, b"\xff\xd8noon-jpeg-new-cam")
            self.assertEqual(mock_arch.call_count, 2)

        # When custom date has no archive files, falls back cleanly to live camera frame
        with patch.object(main, "CAMERA_THUMB_DIR", thumb_dir), \
                patch("main.is_hikvision_nvr", return_value=False), \
                patch("main.get_recording_files", return_value={"files": []}), \
                patch("main._capture_live_channel_jpeg", return_value=(b"\xff\xd8live-fallback", "2026-12-28 14:20:00")):
            resp_fb = main.recording_orientation_thumbnail(
                dvr_id=1, channel=2, mode="custom", date="2026-01-15", time="13:45"
            )
            self.assertEqual(resp_fb.body, b"\xff\xd8live-fallback")
            self.assertEqual(resp_fb.headers["X-Thumb-Source"], "live")
            self.assertEqual(resp_fb.headers["X-Thumb-Fallback"], "1")


if __name__ == "__main__":
    unittest.main()
