"""Qualvision archive transport verified against a real uCMS download.

The HTTP search filename is kept intact. Its fields identify the recording in
the binary file request; credentials and packet payloads must never be logged.
"""
from contextlib import ExitStack
from dataclasses import dataclass
from datetime import datetime, timedelta
from pathlib import Path
from collections import deque
from statistics import median
import os
import select
import shutil
import socket
import struct
import subprocess
import tempfile
import time


class ArchiveError(Exception):
    pass


class ArchiveCancelled(ArchiveError):
    pass


def anonymize_worker_count() -> int:
    """Choose a safe OpenCV worker count for this host/container.

    Archive preparation permits two simultaneous jobs, so each job gets half
    of the CPUs assigned to this process. Eight workers is the useful ceiling
    for the small YuNet inference batches; more threads add scheduling cost.
    A numeric ARCHIVE_ANONYMIZE_THREADS explicitly overrides auto-selection.
    """
    configured = os.environ.get("ARCHIVE_ANONYMIZE_THREADS", "auto").strip().lower()
    if configured != "auto":
        try:
            return max(1, min(int(configured), os.cpu_count() or 1))
        except ValueError:
            pass
    try:
        available = len(os.sched_getaffinity(0))
    except (AttributeError, OSError):
        available = os.cpu_count() or 1
    concurrent_jobs = max(1, int(os.environ.get("ARCHIVE_MAX_CONCURRENT_JOBS", "2")))
    return max(1, min(8, (available + concurrent_jobs - 1) // concurrent_jobs))


def compute_covering_tiles(width, height, tile_size=640):
    """Return minimal start coordinates that cover the entire frame without excessive tile overlap."""
    x_starts = [0]
    while x_starts[-1] + tile_size < width:
        x_starts.append(min(width - tile_size, x_starts[-1] + tile_size))
    x_starts = sorted(list(set(x_starts)))
    y_starts = [0]
    while y_starts[-1] + tile_size < height:
        y_starts.append(min(height - tile_size, y_starts[-1] + tile_size))
    y_starts = sorted(list(set(y_starts)))
    return x_starts, y_starts


def openvino_yolo_head_detector(model: Path, cv2, np):
    """Return a YOLOv8 head detector using OpenVINO CPU inference, or None."""
    if not model.exists():
        return None
    try:
        from openvino import Core
        compiled = Core().compile_model(str(model), "CPU")
        input_layer, output_layer = compiled.input(0), compiled.output(0)
    except Exception:
        return None

    def detect(frame, conf_threshold=0.20):
        height, width = frame.shape[:2]
        x_starts, y_starts = compute_covering_tiles(width, height, 640)

        boxes, scores = [], []
        for top in y_starts:
            for left in x_starts:
                tile = frame[top:min(height, top + 640), left:min(width, left + 640)]
                tile_height, tile_width = tile.shape[:2]
                if tile_height != 640 or tile_width != 640:
                    padded = np.zeros((640, 640, 3), dtype=tile.dtype)
                    padded[:tile_height, :tile_width] = tile
                    tile = padded
                blob = np.ascontiguousarray((tile.astype(np.float32) / 255.0).transpose(2, 0, 1)[None])
                preds = compiled({input_layer: blob})[output_layer][0].T
                mask = preds[:, 4] >= conf_threshold
                filtered = preds[mask]
                if len(filtered) > 0:
                    cx, cy = filtered[:, 0], filtered[:, 1]
                    bw, bh = filtered[:, 2], filtered[:, 3]
                    bx = np.maximum(0, (left + cx - bw / 2).astype(np.int32))
                    by = np.maximum(0, (top + cy - bh / 2).astype(np.int32))
                    bw_i = np.minimum(width - bx, bw.astype(np.int32))
                    bh_i = np.minimum(height - by, bh.astype(np.int32))
                    valid = (bw_i >= 10) & (bh_i >= 10) & (cx >= 0) & (cx < tile_width) & (cy >= 0) & (cy < tile_height)
                    if np.any(valid):
                        boxes.extend(np.column_stack([bx[valid], by[valid], bw_i[valid], bh_i[valid]]).tolist())
                        scores.extend(filtered[valid, 4].tolist())
        kept = cv2.dnn.NMSBoxes(boxes, scores, conf_threshold, 0.40) if boxes else []
        return [(boxes[int(i)], scores[int(i)]) for i in (kept.flatten() if len(kept) > 0 else [])]

    return detect


def openvino_face_detector(model: Path, cv2, np):
    """Return Intel Open Model Zoo face detection, or ``None`` if unavailable."""
    if not model.exists() or not model.with_suffix(".bin").exists():
        return None
    try:
        from openvino import Core
        compiled = Core().compile_model(str(model), "CPU")
        input_layer, output_layer = compiled.input(0), compiled.output(0)
        _, _, input_height, input_width = (int(value) for value in input_layer.shape)
    except Exception:
        return None

    def detect(frame, conf_threshold=0.30):
        height, width = frame.shape[:2]
        x_starts, y_starts = compute_covering_tiles(width, height, 640)
        boxes, scores = [], []
        for top in y_starts:
            for left in x_starts:
                tile = frame[top:min(height, top + 640), left:min(width, left + 640)]
                tile_height, tile_width = tile.shape[:2]
                resized = cv2.resize(tile, (input_width, input_height))
                blob = np.ascontiguousarray(resized.transpose(2, 0, 1)[None])
                result = compiled({input_layer: blob})[output_layer].reshape(-1, 7)
                for _, _, confidence, x1, y1, x2, y2 in result:
                    if confidence < conf_threshold:
                        continue
                    x1_val, y1_val = left + max(0, x1 * tile_width), top + max(0, y1 * tile_height)
                    x2_val, y2_val = left + min(tile_width, x2 * tile_width), top + min(tile_height, y2 * tile_height)
                    if x2_val - x1_val >= 10 and y2_val - y1_val >= 10:
                        boxes.append([int(x1_val), int(y1_val), int(x2_val - x1_val), int(y2_val - y1_val)])
                        scores.append(float(confidence))
        kept = cv2.dnn.NMSBoxes(boxes, scores, conf_threshold, 0.35) if boxes else []
        return [(boxes[int(i)], scores[int(i)]) for i in (kept.flatten() if len(kept) > 0 else [])]

    return detect


def openvino_person_detector(model: Path, cv2, np):
    """Return a CPU person detector using tiling and full-frame analysis."""
    if not model.exists() or not model.with_suffix(".bin").exists():
        return None
    try:
        from openvino import Core
        compiled = Core().compile_model(str(model), "CPU")
        input_layer, output_layer = compiled.input(0), compiled.output(0)
        _, _, input_height, input_width = (int(value) for value in input_layer.shape)
    except Exception:
        return None

    def detect(frame, conf_threshold=0.35):
        height, width = frame.shape[:2]
        x_starts, y_starts = compute_covering_tiles(width, height, 640)

        boxes, scores = [], []
        # Native resolution tiles for small / seated people
        for top in y_starts:
            for left in x_starts:
                tile = frame[top:min(height, top + 640), left:min(width, left + 640)]
                tile_height, tile_width = tile.shape[:2]
                resized = cv2.resize(tile, (input_width, input_height))
                blob = np.ascontiguousarray(resized.transpose(2, 0, 1)[None])
                result = compiled({input_layer: blob})[output_layer].reshape(-1, 7)
                for _, label, confidence, x1, y1, x2, y2 in result:
                    if int(label) == 0 and confidence >= conf_threshold:
                        bx = left + max(0, int(x1 * tile_width))
                        by = top + max(0, int(y1 * tile_height))
                        bw = int((x2 - x1) * tile_width)
                        bh = int((y2 - y1) * tile_height)
                        if bw >= 20 and bh >= 30:
                            boxes.append([bx, by, bw, bh])
                            scores.append(float(confidence))

        # Full-frame pass for large / nearby people
        resized_full = cv2.resize(frame, (input_width, input_height))
        blob_full = np.ascontiguousarray(resized_full.transpose(2, 0, 1)[None])
        res_full = compiled({input_layer: blob_full})[output_layer].reshape(-1, 7)
        for _, label, confidence, x1, y1, x2, y2 in res_full:
            if int(label) == 0 and confidence >= conf_threshold:
                bx = max(0, int(x1 * width))
                by = max(0, int(y1 * height))
                bw = int((x2 - x1) * width)
                bh = int((y2 - y1) * height)
                if bw >= 20 and bh >= 30:
                    boxes.append([bx, by, bw, bh])
                    scores.append(float(confidence))

        kept = cv2.dnn.NMSBoxes(boxes, scores, conf_threshold, 0.40) if boxes else []
        return [(boxes[int(i)], scores[int(i)]) for i in (kept.flatten() if len(kept) > 0 else [])]

    return detect


def extract_torso_appearance(frame, head_box, cv2, np):
    """Compute an HSV color histogram of the torso/clothing area directly below the head."""
    height, width = frame.shape[:2]
    hx, hy, hw, hh = head_box
    tx = max(0, int(hx - 0.25 * hw))
    ty = min(height - 1, int(hy + hh * 0.75))
    tw = min(width - tx, int(hw * 1.5))
    th = min(height - ty, int(hh * 1.6))
    if tw < 8 or th < 8:
        return None
    torso_crop = frame[ty:ty + th, tx:tx + tw]
    hsv = cv2.cvtColor(torso_crop, cv2.COLOR_BGR2HSV)
    hist = cv2.calcHist([hsv], [0, 1], None, [16, 8], [0, 180, 0, 256])
    cv2.normalize(hist, hist, alpha=0, beta=1, norm_type=cv2.NORM_MINMAX)
    return hist


@dataclass(frozen=True)
class Recording:
    raw_filename: str
    channel: int
    start: datetime
    end: datetime
    stream: int
    file_id: int
    flags: int

    @classmethod
    def parse(cls, raw_filename: str):
        parts = raw_filename.split("_")
        try:
            if len(parts) != 11 or len(raw_filename) > 512:
                raise ValueError
            numeric = [int(parts[i]) for i in (0, 2, 3, 4, 5, 6, 7, 8, 9, 10)]
            channel, duration, stream, _, file_id, _, flags, _, _, _ = numeric
            start = datetime.strptime(parts[1], "%Y-%m-%d-%H-%M-%S")
            if not (0 <= channel < 255 and 0 < duration <= 172800
                    and 0 <= stream <= 255 and 0 <= file_id <= 0xffffffff
                    and 0 <= flags <= 255):
                raise ValueError
            return cls(raw_filename, channel + 1, start,
                       start + timedelta(seconds=duration), stream, file_id, flags)
        except (ValueError, OverflowError) as exc:
            raise ArchiveError("Nieobsługiwane metadane pliku archiwalnego.") from exc


def packed_time(value: datetime) -> int:
    if not 2000 <= value.year <= 2063:
        raise ArchiveError("Data poza zakresem protokołu archiwum.")
    return ((value.year - 2000) << 26 | value.month << 22 | value.day << 17
            | value.hour << 12 | value.minute << 6 | value.second)


def frame_time(payload):
    value = struct.unpack_from("<I", payload, 8)[0]
    milliseconds = struct.unpack_from("<H", payload, 12)[0]
    try:
        if milliseconds > 999:
            raise ValueError
        return datetime(2000 + (value >> 26), (value >> 22) & 15,
                        (value >> 17) & 31, (value >> 12) & 31,
                        (value >> 6) & 63, value & 63, milliseconds * 1000)
    except ValueError as exc:
        raise ArchiveError("Nieprawidłowy znacznik czasu ramki archiwum.") from exc


def read_exact(connection, count):
    result = bytearray()
    while len(result) < count:
        chunk = connection.recv(count - len(result))
        if not chunk:
            raise ArchiveError("Rejestrator przerwał transfer przed jego zakończeniem.")
        result.extend(chunk)
    return bytes(result)


def control_packet(command, channel=0):
    result = bytearray(32)
    result[0] = command
    struct.pack_into("<I", result, 8, channel)
    return result


def read_reply(connection):
    header = read_exact(connection, 32)
    length = struct.unpack_from("<I", header, 4)[0]
    if length > 2 * 1024 * 1024:
        raise ArchiveError("Nieprawidłowa długość odpowiedzi rejestratora.")
    return header, read_exact(connection, length)


def archive_frames(ip, port, user, password, recording, start, end):
    """Yield verified media records. An explicit terminal record marks success."""
    if end <= start or start < recording.start or end > recording.end:
        raise ArchiveError("Zakres wykracza poza wybrany plik archiwalny.")
    auth_body = (user + "&&" + password).encode("utf-8") + b"\0"
    auth_body += b"\0" * ((-len(auth_body)) % 16)
    if len(auth_body) > 1024:
        raise ArchiveError("Dane logowania przekraczają limit protokołu.")
    auth = bytearray.fromhex(
        "0a01015000000000ff433030323300000000000000000000040100000000a1aa"
    )
    struct.pack_into("<I", auth, 4, len(auth_body))
    try:
        idle_timeout = max(30, int(os.environ.get("ARCHIVE_SOCKET_IDLE_TIMEOUT", "180")))
    except ValueError:
        idle_timeout = 180
    with ExitStack() as stack:
        control = stack.enter_context(socket.create_connection((ip, port), timeout=15))
        if hasattr(control, "settimeout"):
            control.settimeout(idle_timeout)
        control.sendall(auth + auth_body)
        reply, _ = read_reply(control)
        session = struct.unpack_from("<I", reply, 16)[0]
        if reply[0] != 0xb0 or reply[8] != 0 or session == 0:
            raise ArchiveError("Rejestrator odrzucił logowanie do archiwum.")
        auth[0] = 0xa0
        control.sendall(auth + auth_body)
        config = control_packet(0xa4, 26)
        config[2] = 1
        control.sendall(config)
        for _ in range(128):
            reply, _ = read_reply(control)
            if reply[0] == 0xb4:
                break
            if reply[0] != 0x73:  # asynchronous channel-status notifications
                raise ArchiveError("Rejestrator nie potwierdził sesji archiwum.")
        else:
            raise ArchiveError("Brak potwierdzenia sesji archiwum.")
        data = stack.enter_context(socket.create_connection((ip, port), timeout=20))
        # Long recordings can pause between GOPs.  The connect timeout is not
        # a safe read timeout and caused false failures after 20 seconds.
        if hasattr(data, "settimeout"):
            data.settimeout(idle_timeout)
        attach = control_packet(0xf1, session)
        attach[12:14] = b"\x02\x11"
        data.sendall(attach)
        mode = control_packet(0xc9, recording.channel)
        mode[22:24] = b"\x05\x01"
        control.sendall(mode)
        # The data connection is attached asynchronously. Starting C2 before
        # F3 can race the attach on older recorders, producing an idle or
        # misaligned data stream. Wait for the device's explicit confirmation.
        for _ in range(128):
            reply, _ = read_reply(control)
            if reply[0] == 0xf3:
                break
            if reply[0] != 0x73:
                raise ArchiveError("Rejestrator nie potwierdził połączenia danych archiwum.")
        else:
            raise ArchiveError("Brak potwierdzenia połączenia danych archiwum.")
        request = control_packet(0xc2)
        request[8] = recording.channel
        struct.pack_into("<H", request, 9, start.year)
        request[11:16] = bytes((start.month, start.day, start.hour, start.minute, start.second))
        request[16] = recording.stream
        struct.pack_into("<I", request, 17, recording.file_id)
        request[21] = recording.flags
        request[22:24] = b"\x05\x01"
        request[27] = 1
        struct.pack_into("<I", request, 28, packed_time(end))
        control.sendall(request)
        deadline = time.monotonic() + int(os.environ.get("ARCHIVE_TRANSFER_TIMEOUT", "7200"))
        while True:
            if time.monotonic() > deadline:
                raise ArchiveError("Przekroczono limit czasu pobierania archiwum.")
            header = read_exact(data, 32)
            if header[:4] != b"\xbb\x11\xee\0":
                raise ArchiveError("Nieprawidłowy nagłówek danych archiwum.")
            if header[8] != recording.channel:
                raise ArchiveError("Rejestrator zwrócił dane innej kamery.")
            length = struct.unpack_from("<I", header, 4)[0]
            if length == 0 and header[15] == 0x12:
                return
            if not 0 < length <= 16 * 1024 * 1024:
                raise ArchiveError("Nieprawidłowa długość ramki archiwum.")
            payload = read_exact(data, length)
            ack = control_packet(0x68, recording.channel)
            sequence = struct.unpack_from("<I", header, 8)[0] >> 8
            struct.pack_into("<I", ack, 12, sequence + 1)
            control.sendall(ack)
            while select.select([control], [], [], 0)[0]:
                if not control.recv(65536):
                    raise ArchiveError("Zamknięto sesję sterującą archiwum.")
            yield payload


def save_video(ip, port, user, password, selections, target: Path, is_cancelled=None, progress_callback=None):
    """Remove the vendor envelope, preserving real H.264/HEVC video bytes."""
    codec = nominal_fps = None
    count = total = 0
    duration = 0.0
    limit = int(os.environ.get("ARCHIVE_MAX_BYTES", str(4 * 1024**3)))
    total_clip_sec = sum(max(0.0, (end - start).total_seconds()) for _, start, end in selections)
    completed_clip_sec = 0.0
    last_progress_at = 0.0
    with target.open("wb") as output:
        for recording, start, end in selections:
            have_keyframe = False
            first_timestamp = last_timestamp = None
            intervals = deque(maxlen=256)
            segment_count = 0
            seg_span_sec = max(0.0, (end - start).total_seconds())
            for payload in archive_frames(ip, port, user, password, recording, start, end):
                if is_cancelled and is_cancelled():
                    raise ArchiveCancelled("Pobieranie materiału zostało anulowane przez użytkownika.")
                # E0/E1 are the inter/key video frames observed in uCMS.
                # Other media types (including audio) are not repackaged yet.
                if len(payload) < 24 or payload[:3] != b"\0\0\x01" or payload[3] not in (0xe0, 0xe1):
                    continue
                size = struct.unpack_from("<I", payload, 4)[0]
                if size != len(payload) - 20:
                    raise ArchiveError("Niekompletna ramka obrazu w archiwum.")
                timestamp = frame_time(payload)
                if timestamp < start or timestamp >= end:
                    continue
                if payload[3] == 0xe1:
                    have_keyframe = True
                if not have_keyframe:
                    continue
                frame_codec = {1: "h264", 2: "hevc"}.get(payload[14])
                if frame_codec is None:
                    raise ArchiveError("Nieobsługiwany kodek archiwum.")
                if codec is not None and codec != frame_codec:
                    raise ArchiveError("W nagraniu zmienił się kodek obrazu. Wybierz krótszy zakres.")
                codec = frame_codec
                # This byte is a varying rate estimate on some NVRs (e.g.
                # 67/68 on recorder 103), not a fixed format identifier.
                # Derive the AVI/MP4 average frame rate from source timestamps.
                if 1 <= payload[15] / 4 <= 120:
                    nominal_fps = payload[15] / 4
                if first_timestamp is None:
                    first_timestamp = timestamp
                if last_timestamp is not None:
                    delta = (timestamp - last_timestamp).total_seconds()
                    if delta > 0:
                        intervals.append(delta)
                last_timestamp = timestamp
                segment_count += 1
                total += size
                if total > limit:
                    raise ArchiveError("Nagranie przekracza limit rozmiaru. Wybierz krótszy zakres.")
                output.write(payload[20:])
                count += 1
                if progress_callback:
                    now = time.monotonic()
                    if count == 1 or (now - last_progress_at) >= 0.25:
                        seg_done = min(seg_span_sec, max(0.0, (timestamp - start).total_seconds()))
                        elapsed_clip_sec = completed_clip_sec + seg_done
                        fraction = min(1.0, elapsed_clip_sec / total_clip_sec) if total_clip_sec > 0 else 0.0
                        progress_callback(fraction, total, elapsed_clip_sec, total_clip_sec)
                        last_progress_at = now
            if segment_count:
                frame_duration = median(intervals) if intervals else (
                    1 / nominal_fps if nominal_fps else None)
                if frame_duration is None:
                    raise ArchiveError("Brak znaczników tempa obrazu w archiwum.")
                duration += (last_timestamp - first_timestamp).total_seconds() + frame_duration
            completed_clip_sec += seg_span_sec
            if progress_callback and count > 0:
                fraction = min(1.0, completed_clip_sec / total_clip_sec) if total_clip_sec > 0 else 1.0
                progress_callback(fraction, total, completed_clip_sec, total_clip_sec)
                last_progress_at = time.monotonic()
    if count == 0:
        raise ArchiveError("Brak obrazu w wybranym zakresie archiwum.")
    if duration <= 0:
        raise ArchiveError("Nieprawidłowy czas trwania obrazu w archiwum.")
    return codec, count / duration, count


def extract_archive_jpeg(ip, port, user, password, recording: Recording,
                         target_time: datetime) -> tuple[bytes, datetime]:
    """Fetch a single keyframe around target_time from NVR archive and decode a 640px JPEG."""
    binary = os.environ.get("FFMPEG_BIN") or shutil.which("ffmpeg")
    if not binary:
        raise ArchiveError("Brak FFmpeg na serwerze do wygenerowania miniatury.")
    snap_start = max(recording.start, min(target_time, recording.end - timedelta(seconds=5)))
    snap_end = min(recording.end, snap_start + timedelta(seconds=12))
    if snap_end <= snap_start:
        snap_start, snap_end = recording.start, recording.end

    raw_bytes = bytearray()
    codec = None
    captured_at = snap_start
    frames_after_keyframe = 0

    for payload in archive_frames(ip, port, user, password, recording, snap_start, snap_end):
        if len(payload) < 24 or payload[:3] != b"\0\0\x01" or payload[3] not in (0xe0, 0xe1):
            continue
        size = struct.unpack_from("<I", payload, 4)[0]
        if size != len(payload) - 20:
            continue
        if codec is None:
            if payload[3] != 0xe1:
                continue
            codec = {1: "h264", 2: "hevc"}.get(payload[14])
            if codec is None:
                raise ArchiveError("Nieobsługiwany kodek obrazu dla miniatury.")
            captured_at = frame_time(payload)
            raw_bytes.extend(payload[20:])
        else:
            raw_bytes.extend(payload[20:])
            frames_after_keyframe += 1
            if frames_after_keyframe >= 2 or len(raw_bytes) >= 768 * 1024:
                break

    if not raw_bytes or codec is None:
        raise ArchiveError("Nie znaleziono klatki kluczowej w wybranym miejscu archiwum.")

    proc = subprocess.run(
        [
            binary, "-hide_banner", "-loglevel", "error", "-nostdin",
            "-f", codec, "-i", "pipe:0",
            "-frames:v", "1",
            "-vf", "scale='min(640,iw)':-2",
            "-q:v", "4",
            "-f", "image2", "-vcodec", "mjpeg", "pipe:1",
        ],
        input=bytes(raw_bytes),
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        timeout=10,
        check=False,
    )
    if proc.returncode != 0 or not proc.stdout.startswith(b"\xff\xd8"):
        raise ArchiveError("Nie udało się zdekodować miniatury JPEG z klatki archiwum.")
    return proc.stdout, captured_at


def convert_video(source: Path, target: Path, codec, fps, preview=False, quality="original",
                  source_is_container=False, target_fps=None, progress_callback=None,
                  expected_duration_sec: float | None = None, is_cancelled=None):
    if quality not in ("original", "1080p", "720p", "480p"):
        raise ArchiveError("Nieprawidłowy profil jakości nagrania.")
    binary = os.environ.get("FFMPEG_BIN") or shutil.which("ffmpeg")
    if not binary:
        raise ArchiveError("Brak FFmpeg na serwerze. Zainstaluj FFmpeg lub ustaw FFMPEG_BIN.")
    arguments = [binary, "-hide_banner", "-loglevel", "error", "-nostdin", "-y"]
    if source_is_container:
        arguments += ["-i", str(source)]
    else:
        arguments += ["-r", str(fps), "-f", codec, "-i", str(source)]
    arguments += ["-an"]
    if preview or quality != "original" or target_fps:
        height = 720 if preview else {"1080p": 1080, "720p": 720, "480p": 480}.get(quality)
        vf_parts = []
        if height is not None:
            vf_parts.append(f"scale=w=-2:h='min({height},ih)'")
        if target_fps:
            vf_parts.append(f"fps={target_fps}")
        if vf_parts:
            arguments += ["-vf", ",".join(vf_parts)]
        arguments += ["-c:v", "libx264", "-preset", "veryfast", "-crf", "24" if preview else "22",
                      "-pix_fmt", "yuv420p"]
    else:
        arguments += ["-c:v", "copy"]
        if codec == "hevc" and target.suffix.lower() == ".avi":
            arguments += ["-tag:v", "HEVC"]
        elif codec == "hevc" and target.suffix.lower() == ".mp4":
            arguments += ["-tag:v", "hvc1"]
    if target.suffix.lower() == ".mp4":
        arguments += ["-movflags", "+faststart"]
    timeout_sec = (600 if preview or (quality == "original" and not target_fps)
                   else int(os.environ.get("ARCHIVE_CONVERT_TIMEOUT", "3600")))
    if progress_callback is None and is_cancelled is None:
        arguments += [str(target)]
        try:
            result = subprocess.run(arguments, stdout=subprocess.DEVNULL, stderr=subprocess.PIPE,
                                    timeout=timeout_sec, check=False)
        except subprocess.TimeoutExpired as exc:
            raise ArchiveError("Przekroczono czas konwersji nagrania.") from exc
        if result.returncode or not target.exists() or target.stat().st_size == 0:
            raise ArchiveError("FFmpeg nie zdołał przetworzyć rzeczywistego nagrania.")
        return

    arguments += ["-progress", "pipe:1", "-stats_period", "0.3", str(target)]
    process = subprocess.Popen(arguments, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL)
    deadline = time.monotonic() + timeout_sec
    pending = b""
    try:
        fd = process.stdout.fileno() if process.stdout is not None else -1
        while fd >= 0:
            if is_cancelled and is_cancelled():
                process.kill()
                process.wait()
                raise ArchiveCancelled("Konwersja materiału została anulowana przez użytkownika.")
            if time.monotonic() > deadline:
                process.kill()
                process.wait()
                raise ArchiveError("Przekroczono czas konwersji nagrania.")
            ready, _, _ = select.select([fd], [], [], 0.25)
            if not ready:
                if process.poll() is not None:
                    break
                continue
            chunk = os.read(fd, 4096)
            if not chunk:
                break
            pending += chunk
            while b"\n" in pending:
                line, pending = pending.split(b"\n", 1)
                line = line.strip()
                if line.startswith(b"out_time_us="):
                    raw_val = line.split(b"=", 1)[1].strip()
                    if raw_val.lstrip(b"-").isdigit():
                        out_sec = max(0.0, int(raw_val) / 1_000_000.0)
                        if progress_callback and expected_duration_sec and expected_duration_sec > 0:
                            progress_callback(min(1.0, out_sec / expected_duration_sec), out_sec)
                elif line == b"progress=end":
                    if progress_callback:
                        progress_callback(1.0, float(expected_duration_sec or 0.0))
        remaining = max(1.0, deadline - time.monotonic())
        process.wait(timeout=remaining)
    except subprocess.TimeoutExpired as exc:
        process.kill()
        process.wait()
        raise ArchiveError("Przekroczono czas konwersji nagrania.") from exc
    finally:
        if process.stdout is not None:
            process.stdout.close()
    if process.returncode or not target.exists() or target.stat().st_size == 0:
        raise ArchiveError("FFmpeg nie zdołał przetworzyć rzeczywistego nagrania.")


def merge_motion_intervals(
    events: list[tuple[float, float]],
    duration_sec: float,
    pre_roll: float = 3.0,
    post_roll: float = 3.0,
    merge_gap: float = 1.0,
    min_clip: float = 1.0,
) -> list[tuple[float, float]]:
    """Expand raw motion events by pre/post-roll, clamp to duration, and merge overlaps."""
    if not events or duration_sec <= 0:
        return []
    expanded: list[tuple[float, float]] = []
    for raw_start, raw_end in events:
        if raw_end < raw_start:
            raw_start, raw_end = raw_end, raw_start
        start = max(0.0, float(raw_start) - max(0.0, float(pre_roll)))
        end = min(float(duration_sec), float(raw_end) + max(0.0, float(post_roll)))
        if end > start:
            expanded.append((start, end))
    if not expanded:
        return []
    expanded.sort(key=lambda pair: (pair[0], pair[1]))
    merged: list[tuple[float, float]] = [expanded[0]]
    gap = max(0.0, float(merge_gap))
    for start, end in expanded[1:]:
        prev_start, prev_end = merged[-1]
        if start <= prev_end + gap:
            merged[-1] = (prev_start, max(prev_end, end))
        else:
            merged.append((start, end))
    min_len = min(max(0.0, float(min_clip)), float(duration_sec))
    return [(round(s, 3), round(e, 3)) for s, e in merged if (e - s) >= min_len]


def detect_motion_intervals(
    source: Path,
    progress_callback=None,
    is_cancelled=None,
    pre_roll: float | None = None,
    post_roll: float | None = None,
    merge_gap: float = 1.0,
    min_area_ratio: float | None = None,
    sample_fps: float | None = None,
) -> tuple[list[tuple[float, float]], float]:
    """Scan a video container with OpenCV MOG2 background subtraction and return motion intervals."""
    try:
        import cv2
        import numpy as np
    except ImportError as exc:
        raise ArchiveError("Detekcja ruchu nie jest dostępna: brakuje modułu OpenCV.") from exc

    if pre_roll is None:
        try:
            pre_roll = max(0.0, min(30.0, float(os.environ.get("ARCHIVE_ALARM_PRE_ROLL", "3.0"))))
        except ValueError:
            pre_roll = 3.0
    if post_roll is None:
        try:
            post_roll = max(0.0, min(30.0, float(os.environ.get("ARCHIVE_ALARM_POST_ROLL", "3.0"))))
        except ValueError:
            post_roll = 3.0
    if sample_fps is None:
        try:
            sample_fps = max(1.0, min(15.0, float(os.environ.get("ARCHIVE_ALARM_SAMPLE_FPS", "4.0"))))
        except ValueError:
            sample_fps = 4.0
    if min_area_ratio is None:
        try:
            min_area_ratio = max(0.001, min(0.5, float(os.environ.get("ARCHIVE_ALARM_MIN_AREA_RATIO", "0.008"))))
        except ValueError:
            min_area_ratio = 0.008
    try:
        max_global_change = max(0.2, min(1.0, float(os.environ.get("ARCHIVE_ALARM_MAX_GLOBAL_CHANGE", "0.60"))))
    except ValueError:
        max_global_change = 0.60

    cv2.setNumThreads(max(1, min(2, anonymize_worker_count())))
    capture = cv2.VideoCapture(str(source))
    if not capture.isOpened():
        raise ArchiveError("Nie można odczytać nagrania do detekcji ruchu.")

    try:
        fps = float(capture.get(cv2.CAP_PROP_FPS) or 0.0)
        if fps <= 0 or fps > 240:
            fps = 25.0
        total_frames = max(0, int(capture.get(cv2.CAP_PROP_FRAME_COUNT) or 0))
        width = int(capture.get(cv2.CAP_PROP_FRAME_WIDTH) or 0)
        height = int(capture.get(cv2.CAP_PROP_FRAME_HEIGHT) or 0)
        if width < 1 or height < 1:
            raise ArchiveError("Nagranie nie zawiera prawidłowego obrazu do detekcji ruchu.")

        target_w = min(320, width)
        target_h = max(1, int(round(height * (target_w / width))))
        frame_step = max(1, int(round(fps / sample_fps)))
        kernel = cv2.getStructuringElement(cv2.MORPH_ELLIPSE, (3, 3))
        subtractor = cv2.createBackgroundSubtractorMOG2(history=50, varThreshold=25, detectShadows=False)
        min_active_pixels = max(12, int(round(target_w * target_h * min_area_ratio)))
        max_active_pixels = int(round(target_w * target_h * max_global_change))

        events: list[tuple[float, float]] = []
        active_start: float | None = None
        last_motion_t = 0.0
        frame_idx = 0
        sampled_count = 0
        last_progress_at = 0.0
        last_t = 0.0

        while True:
            if is_cancelled and is_cancelled():
                raise ArchiveCancelled("Detekcja ruchu została anulowana przez użytkownika.")
            if frame_idx % frame_step != 0:
                ok = capture.grab()
                if not ok:
                    break
                frame_idx += 1
                continue
            ok, frame = capture.read()
            if not ok:
                break
            cur_t = frame_idx / fps
            last_t = cur_t

            small = cv2.resize(frame, (target_w, target_h), interpolation=cv2.INTER_AREA)
            gray = cv2.cvtColor(small, cv2.COLOR_BGR2GRAY)
            gray = cv2.GaussianBlur(gray, (5, 5), 0)
            fg_mask = subtractor.apply(gray)
            sampled_count += 1

            # Let the background model settle on the first two sampled frames.
            if sampled_count > 2:
                fg_mask = cv2.morphologyEx(fg_mask, cv2.MORPH_OPEN, kernel)
                changed_pixels = int(np.count_nonzero(fg_mask))
                is_motion = min_active_pixels <= changed_pixels <= max_active_pixels
                if is_motion:
                    if active_start is None:
                        active_start = cur_t
                    last_motion_t = cur_t
                elif active_start is not None:
                    events.append((active_start, last_motion_t + (frame_step / fps)))
                    active_start = None

            frame_idx += 1
            if progress_callback and total_frames > 0:
                now = time.monotonic()
                if now - last_progress_at >= 0.25:
                    progress_callback(min(0.99, frame_idx / total_frames))
                    last_progress_at = now

        duration_sec = max(last_t + (1.0 / fps), total_frames / fps if total_frames > 0 else 0.0)
        if active_start is not None:
            events.append((active_start, min(duration_sec, last_motion_t + (frame_step / fps))))
        if progress_callback:
            progress_callback(1.0)
        intervals = merge_motion_intervals(
            events,
            duration_sec=duration_sec,
            pre_roll=pre_roll,
            post_roll=post_roll,
            merge_gap=merge_gap,
        )
        return intervals, duration_sec
    finally:
        capture.release()


def extract_motion_segments(
    source: Path,
    target: Path,
    intervals: list[tuple[float, float]],
    is_cancelled=None,
) -> float:
    """Cut and concatenate motion intervals from a container video using lossless stream copy."""
    if not intervals:
        raise ArchiveError("Nie wykryto ruchu w wybranym zakresie nagrania.")
    binary = os.environ.get("FFMPEG_BIN") or shutil.which("ffmpeg")
    if not binary:
        raise ArchiveError("Brak FFmpeg na serwerze. Zainstaluj FFmpeg lub ustaw FFMPEG_BIN.")

    seg_dir = Path(tempfile.mkdtemp(prefix="motion-segs-", dir=target.parent))
    seg_paths: list[Path] = []
    retained_sec = 0.0
    try:
        for idx, (start_sec, end_sec) in enumerate(intervals):
            if is_cancelled and is_cancelled():
                raise ArchiveCancelled("Wycinanie fragmentów ruchu zostało anulowane przez użytkownika.")
            dur = max(0.1, end_sec - start_sec)
            retained_sec += dur
            seg_path = seg_dir / f"seg_{idx:05d}.mp4"
            args = [
                binary, "-hide_banner", "-loglevel", "error", "-nostdin", "-y",
                "-ss", f"{start_sec:.3f}",
                "-i", str(source),
                "-t", f"{dur:.3f}",
                "-an",
                "-c:v", "copy",
                "-avoid_negative_ts", "make_zero",
                str(seg_path),
            ]
            result = subprocess.run(args, stdout=subprocess.DEVNULL, stderr=subprocess.PIPE,
                                    timeout=600, check=False)
            if result.returncode or not seg_path.exists() or seg_path.stat().st_size == 0:
                raise ArchiveError("FFmpeg nie zdołał wyciąć fragmentu z ruchem.")
            seg_paths.append(seg_path)

        if len(seg_paths) == 1:
            shutil.move(str(seg_paths[0]), str(target))
            return retained_sec

        concat_list = seg_dir / "concat.txt"
        lines = []
        for seg_path in seg_paths:
            escaped = seg_path.resolve().as_posix().replace("'", "'\\''")
            lines.append(f"file '{escaped}'\n")
        concat_list.write_text("".join(lines), encoding="utf-8")

        concat_args = [
            binary, "-hide_banner", "-loglevel", "error", "-nostdin", "-y",
            "-f", "concat", "-safe", "0",
            "-i", str(concat_list),
            "-an",
            "-c:v", "copy",
        ]
        if target.suffix.lower() == ".mp4":
            concat_args += ["-movflags", "+faststart"]
        concat_args.append(str(target))
        result = subprocess.run(concat_args, stdout=subprocess.DEVNULL, stderr=subprocess.PIPE,
                                timeout=600, check=False)
        if result.returncode or not target.exists() or target.stat().st_size == 0:
            raise ArchiveError("FFmpeg nie zdołał połączyć fragmentów z ruchem.")
        return retained_sec
    finally:
        shutil.rmtree(seg_dir, ignore_errors=True)


def filter_motion_video(
    source: Path,
    target: Path,
    progress_callback=None,
    is_cancelled=None,
) -> tuple[float, float, int]:
    """Detect motion intervals and write a container containing only active segments."""
    intervals, total_duration = detect_motion_intervals(
        source,
        progress_callback=progress_callback,
        is_cancelled=is_cancelled,
    )
    if not intervals:
        raise ArchiveError("Nie wykryto ruchu w wybranym zakresie nagrania.")
    retained = extract_motion_segments(source, target, intervals, is_cancelled=is_cancelled)
    return retained, total_duration, len(intervals)


def anonymize_faces(source: Path, target: Path, progress_callback=None, is_cancelled=None):
    """Write a H.264 copy with detected faces covered by black masks."""
    try:
        import cv2
        import numpy as np
    except ImportError as exc:
        raise ArchiveError("Anonimizacja twarzy nie jest dostępna: brakuje modułu OpenCV.") from exc
    cv2.setNumThreads(anonymize_worker_count())

    capture = cv2.VideoCapture(str(source))
    if not capture.isOpened():
        raise ArchiveError("Nie można odczytać nagrania do anonimizacji.")
    width, height = int(capture.get(cv2.CAP_PROP_FRAME_WIDTH)), int(capture.get(cv2.CAP_PROP_FRAME_HEIGHT))
    fps = capture.get(cv2.CAP_PROP_FPS) or 25.0
    if width < 1 or height < 1:
        capture.release()
        raise ArchiveError("Nagranie nie zawiera prawidłowego obrazu do anonimizacji.")

    models_dir = Path(__file__).resolve().parent / "models"
    yolo_detector = openvino_yolo_head_detector(models_dir / "yolov8n-head.onnx", cv2, np)
    person_detector = openvino_person_detector(models_dir / "person-detection-0202.xml", cv2, np)
    intel_detector = openvino_face_detector(models_dir / "face-detection-retail-0004.xml", cv2, np)
    adas_detector = openvino_face_detector(models_dir / "face-detection-adas-0001.xml", cv2, np)

    yunet = None
    yunet_model = models_dir / "face_detection_yunet_2023mar.onnx"
    if yunet_model.exists() and hasattr(cv2, "FaceDetectorYN"):
        yunet = cv2.FaceDetectorYN.create(str(yunet_model), "", (width, height), 0.30, 0.20, 5000)

    if not yolo_detector and not person_detector and not intel_detector and not adas_detector and yunet is None:
        capture.release()
        raise ArchiveError("Nie można uruchomić modeli detekcji dla anonimizacji.")

    binary = os.environ.get("FFMPEG_BIN") or shutil.which("ffmpeg")
    if not binary:
        capture.release()
        raise ArchiveError("Brak FFmpeg na serwerze. Zainstaluj FFmpeg lub ustaw FFMPEG_BIN.")
    arguments = [binary, "-hide_banner", "-loglevel", "error", "-nostdin", "-y"]
    arguments += ["-f", "rawvideo", "-pixel_format", "bgr24", "-video_size", f"{width}x{height}",
                  "-framerate", str(fps), "-i", "pipe:0", "-an"]
    arguments += ["-c:v", "libx264", "-preset", "superfast", "-crf", "22", "-pix_fmt", "yuv420p"]
    if target.suffix.lower() == ".mp4":
        arguments += ["-movflags", "+faststart"]
    arguments.append(str(target))
    process = subprocess.Popen(arguments, stdin=subprocess.PIPE, stdout=subprocess.DEVNULL,
                               stderr=subprocess.PIPE)

    try:
        default_interval = "5" if fps <= 18 else "3"
        detection_interval = max(1, min(30, int(os.environ.get("ARCHIVE_ANONYMIZE_INTERVAL", default_interval))))
    except ValueError:
        detection_interval = 5 if fps <= 18 else 3

    try:
        lookahead_window = max(10, min(120, int(os.environ.get("ARCHIVE_ANONYMIZE_LOOKAHEAD", "45"))))
    except ValueError:
        lookahead_window = 45

    max_gap = lookahead_window
    max_hold_frames = max(15, min(120, int(fps * 3.5)))
    frame_number = 0
    emitted_count = 0
    total_frames = max(0, int(capture.get(cv2.CAP_PROP_FRAME_COUNT)))
    last_progress_at = 0.0
    buffer = deque()
    tracks = []
    next_track_id = 1

    def report_anonymize_progress(force=False):
        nonlocal last_progress_at, total_frames
        if not progress_callback:
            return
        now = time.monotonic()
        if not force and (now - last_progress_at) < 0.25:
            return
        if total_frames <= 0:
            total_frames = max(0, int(capture.get(cv2.CAP_PROP_FRAME_COUNT)))
        if total_frames > 0:
            denom = max(total_frames, frame_number)
            weighted = (0.80 * frame_number + 0.20 * emitted_count) / denom
            progress_callback(min(1.0, max(0.0, weighted)))
        else:
            progress_callback(None)
        last_progress_at = now

    def detect_frame_candidates(frame):
        # 1. Direct head detections
        direct_heads = list(yolo_detector(frame)) if yolo_detector else []

        # 2. Supplementary face detections
        face_boxes = []
        if intel_detector:
            face_boxes.extend(intel_detector(frame))
        if adas_detector:
            face_boxes.extend(adas_detector(frame))
        if yunet:
            yn_out = yunet.detect(frame)[1]
            if yn_out is not None:
                for face in yn_out:
                    face_boxes.append(([int(face[0]), int(face[1]), int(face[2]), int(face[3])], float(face[-1])))

        # 3. Person silhouette detections
        people = list(person_detector(frame)) if person_detector else []

        candidates = []
        claimed_heads = set()

        # For every detected person, align to a head or estimate head position from posture
        for (px, py, pw, ph), p_conf in people:
            expected_hx = px + pw / 2.0
            expected_hy = py + ph * 0.15
            matched_head, matched_idx, best_dist = None, None, float("inf")
            for idx, ((hx, hy, hw, hh), h_conf) in enumerate(direct_heads):
                if idx in claimed_heads:
                    continue
                hcx, hcy = hx + hw / 2.0, hy + hh / 2.0
                if px - pw * 0.10 <= hcx <= px + pw * 1.10 and py - ph * 0.10 <= hcy <= py + ph * 0.40:
                    dist = ((hcx - expected_hx) ** 2 + (hcy - expected_hy) ** 2) ** 0.5
                    if dist < best_dist:
                        matched_head = [hx, hy, hw, hh]
                        matched_idx = idx
                        best_dist = dist

            if matched_head is None:
                # Check face detections
                best_face_dist = float("inf")
                for (fx, fy, fw, fh), f_conf in face_boxes:
                    fcx, fcy = fx + fw / 2.0, fy + fh / 2.0
                    if px - pw * 0.10 <= fcx <= px + pw * 1.10 and py - ph * 0.10 <= fcy <= py + ph * 0.40:
                        dist = ((fcx - expected_hx) ** 2 + (fcy - expected_hy) ** 2) ** 0.5
                        if dist < best_face_dist:
                            matched_head = [fx, fy, fw, fh]
                            best_face_dist = dist

            if matched_head is not None:
                if matched_idx is not None:
                    claimed_heads.add(matched_idx)
                candidates.append((matched_head, 0.85))
            else:
                # Conservative head derived from upper body posture
                hw = max(16, int(pw * 0.48))
                hh = max(18, int(ph * 0.35))
                hx = int(px + (pw - hw) / 2)
                hy = max(0, int(py - hh * 0.05))
                candidates.append(([hx, hy, hw, hh], float(p_conf)))

        # Also keep any unattached direct heads or faces with strong confidence
        for idx, ((hx, hy, hw, hh), h_conf) in enumerate(direct_heads):
            if idx not in claimed_heads and h_conf >= 0.25:
                candidates.append(([hx, hy, hw, hh], float(h_conf)))

        for (fx, fy, fw, fh), f_conf in face_boxes:
            if f_conf >= 0.30:
                candidates.append(([fx, fy, fw, fh], float(f_conf)))

        if not candidates:
            return []

        c_boxes = [c[0] for c in candidates]
        c_scores = [c[1] for c in candidates]
        kept = cv2.dnn.NMSBoxes(c_boxes, c_scores, 0.20, 0.40)
        return [c_boxes[int(i)] for i in (kept.flatten() if len(kept) > 0 else [])]

    def emit_buffered_frame():
        nonlocal emitted_count, tracks
        target_idx, target_frame = buffer.popleft()
        masks_to_draw = []
        prune_before = target_idx - max_gap * 2

        for track in tracks:
            obs = track["observations"]
            # Prune ancient observations to conserve memory
            for k in list(obs.keys()):
                if k < prune_before:
                    del obs[k]

            if target_idx in obs:
                masks_to_draw.append(obs[target_idx])
                continue

            # Bidirectional gap check: look for nearest past and future observations
            past_keys = [k for k in obs if k < target_idx]
            future_keys = [k for k in obs if k > target_idx]

            if past_keys and future_keys:
                t_prev = max(past_keys)
                t_next = min(future_keys)
                b_prev = obs[t_prev]
                b_next = obs[t_next]
                # Verify reasonable distance bounds between observations
                dcx = (b_next[0] + b_next[2] / 2.0) - (b_prev[0] + b_prev[2] / 2.0)
                dcy = (b_next[1] + b_next[3] / 2.0) - (b_prev[1] + b_prev[3] / 2.0)
                dist = (dcx * dcx + dcy * dcy) ** 0.5
                dt = t_next - t_prev
                is_stationary = dist <= max(b_prev[2], b_prev[3], b_next[2], b_next[3]) * 1.5
                max_dt = max_gap * 2 if is_stationary else max_gap
                if dt <= max_dt and dist <= max(b_prev[2], b_prev[3], b_next[2], b_next[3]) * 3.0 + dt * 8.0:
                    alpha = (target_idx - t_prev) / dt
                    interp_box = [
                        int((1.0 - alpha) * b_prev[0] + alpha * b_next[0]),
                        int((1.0 - alpha) * b_prev[1] + alpha * b_next[1]),
                        int((1.0 - alpha) * b_prev[2] + alpha * b_next[2]),
                        int((1.0 - alpha) * b_prev[3] + alpha * b_next[3]),
                    ]
                    obs[target_idx] = interp_box
                    masks_to_draw.append(interp_box)
                    continue

            if past_keys and not future_keys:
                t_prev = max(past_keys)
                if target_idx - t_prev <= max_hold_frames:
                    cur_hist = extract_torso_appearance(target_frame, obs[t_prev], cv2, np)
                    if cur_hist is not None and track.get("torso_hist") is not None:
                        corr = cv2.compareHist(cur_hist, track["torso_hist"], cv2.HISTCMP_CORREL)
                        if corr >= 0.40:
                            masks_to_draw.append(obs[t_prev])

        # Retire tracks that have expired past the lookahead horizon
        tracks = [t for t in tracks if t["last_seen_frame"] >= target_idx - max_gap * 2]

        for bx, by, bw, bh in masks_to_draw:
            pad_x = max(6, int(bw * 0.16))
            pad_y = max(6, int(bh * 0.18))
            left = max(0, bx - pad_x)
            top = max(0, by - pad_y)
            right = min(width, bx + bw + pad_x)
            bottom = min(height, by + bh + pad_y)
            target_frame[top:bottom, left:right] = 0

        process.stdin.write(target_frame.tobytes())
        emitted_count += 1
        report_anonymize_progress()

    try:
        while True:
            if is_cancelled and is_cancelled():
                process.kill()
                capture.release()
                raise ArchiveCancelled("Anonimizacja została anulowana przez użytkownika.")
            ok, frame = capture.read()
            if not ok:
                break

            is_detection_frame = (frame_number % detection_interval == 0)
            detections = detect_frame_candidates(frame) if is_detection_frame else []

            if is_detection_frame and detections:
                candidate_pairs = []
                for d_idx, d_box in enumerate(detections):
                    dx, dy, dw, dh = d_box
                    dcx, dcy = dx + dw / 2.0, dy + dh / 2.0
                    for t_idx, track in enumerate(tracks):
                        tx, ty, tw, th = track["box"]
                        tcx, tcy = tx + tw / 2.0, ty + th / 2.0
                        dist = ((dcx - tcx) ** 2 + (dcy - tcy) ** 2) ** 0.5
                        gap = frame_number - track["last_seen_frame"]
                        max_allowed = max(35.0, max(dw, dh, tw, th) * 1.2) + min(50.0, gap * 4.0)
                        if dist <= max_allowed:
                            candidate_pairs.append((dist, d_idx, t_idx))

                candidate_pairs.sort(key=lambda item: item[0])
                matched_dets = set()
                matched_tracks = set()
                for dist, d_idx, t_idx in candidate_pairs:
                    if d_idx in matched_dets or t_idx in matched_tracks:
                        continue
                    matched_dets.add(d_idx)
                    matched_tracks.add(t_idx)
                    track = tracks[t_idx]
                    d_box = detections[d_idx]
                    track["box"] = d_box
                    track["last_seen_frame"] = frame_number
                    track["observations"][frame_number] = d_box
                    new_hist = extract_torso_appearance(frame, d_box, cv2, np)
                    if new_hist is not None:
                        if track.get("torso_hist") is None:
                            track["torso_hist"] = new_hist
                        else:
                            track["torso_hist"] = 0.80 * track["torso_hist"] + 0.20 * new_hist

                # Initialize new tracks for unmatched detections
                for d_idx, d_box in enumerate(detections):
                    if d_idx not in matched_dets:
                        hist = extract_torso_appearance(frame, d_box, cv2, np)
                        tracks.append({
                            "id": next_track_id,
                            "box": d_box,
                            "torso_hist": hist,
                            "last_seen_frame": frame_number,
                            "observations": {frame_number: d_box},
                        })
                        next_track_id += 1

            buffer.append((frame_number, frame))
            frame_number += 1
            report_anonymize_progress(force=(frame_number == 1))

            while len(buffer) > lookahead_window:
                emit_buffered_frame()

        # End of stream: flush all remaining buffered frames through the smoother
        while len(buffer) > 0:
            emit_buffered_frame()

        if progress_callback:
            progress_callback(1.0)

        process.stdin.close()
        process.wait(timeout=int(os.environ.get("ARCHIVE_ANONYMIZE_TIMEOUT", "7200")))
    except (BrokenPipeError, subprocess.TimeoutExpired, OSError) as exc:
        process.kill()
        process.wait()
        raise ArchiveError("Nie udało się zanonimizować twarzy w nagraniu.") from exc
    finally:
        capture.release()
        if process.stdin and not process.stdin.closed:
            process.stdin.close()
    if process.returncode or not target.exists() or target.stat().st_size == 0:
        raise ArchiveError("Nie udało się zanonimizować twarzy w nagraniu.")
