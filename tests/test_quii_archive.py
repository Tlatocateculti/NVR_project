import struct
import unittest
import tempfile
from pathlib import Path
from datetime import datetime, timedelta
from unittest.mock import patch

from quii_archive import (
    ArchiveError,
    Recording,
    archive_frames,
    extract_archive_jpeg,
    frame_time,
    packed_time,
    read_exact,
    save_video,
)


FILENAME = "01_2026-10-28-05-43-06_4350_01_01_235208705_3589_00_00_1039869_37"


class Connection:
    def __init__(self, content):
        self.content = bytearray(content)
        self.sent = []

    def recv(self, length):
        length = min(length, 7)  # force headers/bodies across TCP reads
        result = bytes(self.content[:length])
        del self.content[:length]
        return result

    def sendall(self, content):
        self.sent.append(bytes(content))

    def __enter__(self):
        return self

    def __exit__(self, *args):
        pass


def header(command, length=0):
    result = bytearray(32)
    result[0] = command
    struct.pack_into("<I", result, 4, length)
    return result


class ArchiveTests(unittest.TestCase):
    def test_filename_preserves_identity_and_converts_channel_once(self):
        recording = Recording.parse(FILENAME)
        self.assertEqual(recording.raw_filename, FILENAME)
        self.assertEqual(recording.channel, 2)
        self.assertEqual(recording.file_id, 235208705)
        self.assertEqual(recording.end, datetime(2026, 10, 28, 6, 55, 36))

    def test_bad_metadata_rejected(self):
        for value in ("../file", FILENAME.replace("4350", "-1"),
                      FILENAME.replace("235208705", "4294967296")):
            with self.subTest(value=value), self.assertRaises(ArchiveError):
                Recording.parse(value)

    def test_packed_timestamp_matches_captured_request(self):
        self.assertEqual(packed_time(datetime(2026, 10, 28, 6, 55, 36)), 0x6ab86de4)

    def test_media_timestamp_matches_captured_frame(self):
        payload = bytes.fromhex("000001e118ae0000c65ab86af802026480073804")
        self.assertEqual(frame_time(payload), datetime(2026, 10, 28, 5, 43, 6, 760000))

    def test_tcp_segmentation(self):
        self.assertEqual(read_exact(Connection(b"0123456789"), 10), b"0123456789")

    def test_truncated_tcp_record_is_not_success(self):
        with self.assertRaises(ArchiveError):
            read_exact(Connection(b"short"), 32)

    def run_transfer(self, data_bytes, confirmed=True):
        auth = header(0xb0)
        struct.pack_into("<I", auth, 16, 42)
        # Notifications are allowed before the solicited configuration reply.
        control = Connection(auth + header(0x73, 2) + b"ok" + header(0xb4)
                             + header(0x73) + (header(0xf3) if confirmed else b""))
        data = Connection(data_bytes)
        recording = Recording.parse(FILENAME)
        with patch("quii_archive.socket.create_connection", side_effect=[control, data]), \
                patch("quii_archive.select.select", return_value=([], [], [])):
            result = list(archive_frames("device", 34567, "user", "secret", recording,
                                         recording.start, recording.start + timedelta(seconds=10)))
        return result, control, data

    def test_request_and_terminal_record(self):
        terminal = bytearray(32)
        terminal[:4] = b"\xbb\x11\xee\0"
        terminal[8] = 2
        terminal[15] = 0x12
        result, control, data = self.run_transfer(terminal)
        self.assertEqual(result, [])
        self.assertEqual(len(control.sent[0]), 48)  # 32-byte header + padded auth
        request = control.sent[-1]
        self.assertEqual(len(request), 32)
        self.assertEqual(request[8], 2)
        self.assertEqual(struct.unpack_from("<I", request, 17)[0], 235208705)
        self.assertEqual(struct.unpack_from("<I", data.sent[0], 8)[0], 42)

    def test_disconnect_without_terminal_record_fails(self):
        with self.assertRaises(ArchiveError):
            self.run_transfer(b"")

    def test_missing_data_attach_confirmation_fails(self):
        with self.assertRaises(ArchiveError):
            self.run_transfer(b"", confirmed=False)

    def test_unknown_data_header_fails(self):
        with self.assertRaises(ArchiveError):
            self.run_transfer(bytes(32))

    def test_varying_rate_estimate_uses_source_timestamps(self):
        recording = Recording.parse(FILENAME)
        records = []
        for index, rate in enumerate((68, 67, 68)):
            frame = bytearray(24)
            frame[:4] = b"\0\0\x01" + bytes((0xe1 if index == 0 else 0xe0,))
            struct.pack_into("<I", frame, 4, 4)
            struct.pack_into("<I", frame, 8, packed_time(recording.start))
            struct.pack_into("<H", frame, 12, index * 58)
            frame[14:16] = bytes((2, rate))
            frame[20:] = b"data"
            records.append(bytes(frame))
        with tempfile.TemporaryDirectory() as folder, \
                patch("quii_archive.archive_frames", return_value=iter(records)):
            codec, fps, count = save_video("device", 34567, "user", "secret",
                [(recording, recording.start, recording.start + timedelta(seconds=1))],
                Path(folder) / "payload.bin")
        self.assertEqual((codec, count), ("hevc", 3))
        self.assertAlmostEqual(fps, 1 / 0.058)

    def test_save_video_emits_monotonic_progress_and_bytes(self):
        recording = Recording.parse(FILENAME)
        records = []
        for index in range(6):
            frame = bytearray(30)
            frame[:4] = b"\0\0\x01" + bytes((0xe1 if index == 0 else 0xe0,))
            struct.pack_into("<I", frame, 4, 10)
            struct.pack_into("<I", frame, 8, packed_time(recording.start + timedelta(seconds=index * 2)))
            struct.pack_into("<H", frame, 12, 0)
            frame[14:16] = bytes((1, 100))
            frame[20:] = b"0123456789"
            records.append(bytes(frame))
        events = []
        fake_clock = iter([0.0, 0.1, 0.4, 0.5, 0.8, 1.1, 1.5, 2.0])
        with tempfile.TemporaryDirectory() as folder, \
                patch("quii_archive.archive_frames", return_value=iter(records)), \
                patch("quii_archive.time.monotonic", side_effect=lambda: next(fake_clock)):
            save_video(
                "device", 34567, "user", "secret",
                [(recording, recording.start, recording.start + timedelta(seconds=10))],
                Path(folder) / "payload.bin",
                progress_callback=lambda frac, total, clip_done, clip_tot: events.append(
                    (frac, total, clip_done, clip_tot)
                ),
            )
        self.assertGreaterEqual(len(events), 4)
        fractions = [item[0] for item in events]
        byte_totals = [item[1] for item in events]
        self.assertEqual(fractions, sorted(fractions))
        self.assertEqual(byte_totals, sorted(byte_totals))
        self.assertEqual(fractions[-1], 1.0)
        self.assertEqual(byte_totals[-1], 50)

    def test_extract_archive_jpeg_stops_immediately_after_first_keyframe(self):
        recording = Recording.parse(FILENAME)
        consumed = 0

        def frame_stream():
            nonlocal consumed
            for index in range(50):
                consumed += 1
                frame = bytearray(28)
                frame[:4] = b"\0\0\x01" + bytes((0xe1 if index == 1 else 0xe0,))
                struct.pack_into("<I", frame, 4, 8)
                struct.pack_into("<I", frame, 8, packed_time(recording.start + timedelta(seconds=index)))
                struct.pack_into("<H", frame, 12, 0)
                frame[14:16] = bytes((1, 100))
                frame[20:] = b"12345678"
                yield bytes(frame)

        fake_proc = unittest.mock.MagicMock(returncode=0, stdout=b"\xff\xd8fake-jpeg-bytes\xff\xd9")
        with patch("quii_archive.archive_frames", side_effect=lambda *args, **kwargs: frame_stream()), \
                patch("quii_archive.shutil.which", return_value="/usr/bin/ffmpeg"), \
                patch("quii_archive.subprocess.run", return_value=fake_proc):
            jpeg, stamp = extract_archive_jpeg("device", 34567, "user", "secret", recording, recording.start)
        self.assertTrue(jpeg.startswith(b"\xff\xd8"))
        self.assertEqual(stamp, recording.start + timedelta(seconds=1))
        # Consumed only pre-keyframe (1) + keyframe (1) + 2 follow-up frames = 4 out of 50
        self.assertEqual(consumed, 4)

    def test_merge_motion_intervals_expands_clamps_and_merges(self):
        from quii_archive import merge_motion_intervals

        self.assertEqual(merge_motion_intervals([], 120.0), [])
        self.assertEqual(
            merge_motion_intervals([(1.0, 2.0), (118.0, 119.5)], 120.0, pre_roll=3.0, post_roll=3.0),
            [(0.0, 5.0), (115.0, 120.0)],
        )
        # Nearby events merge after pre/post-roll expansion.
        self.assertEqual(
            merge_motion_intervals([(10.0, 12.0), (17.0, 19.0)], 60.0, pre_roll=3.0, post_roll=3.0, merge_gap=1.0),
            [(7.0, 22.0)],
        )
        # Unordered input events are sorted properly.
        self.assertEqual(
            merge_motion_intervals([(40.0, 41.0), (10.0, 11.0)], 60.0, pre_roll=2.0, post_roll=2.0, merge_gap=1.0),
            [(8.0, 13.0), (38.0, 43.0)],
        )


if __name__ == "__main__":
    unittest.main()
