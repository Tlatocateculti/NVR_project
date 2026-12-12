from datetime import datetime, timezone
import unittest
from unittest.mock import MagicMock, patch
import xml.etree.ElementTree as ET

import main


def _general_xml(tz: str, dt: str, dst_enabled: str = "false") -> ET.Element:
    return ET.fromstring(
        f"<envelope><body><error>0</error><content><system><general>"
        f"<timezone>{tz}</timezone><datetime>{dt}</datetime>"
        f"<datesplit><value>-</value></datesplit>"
        f"<dateformat><value>yyyymmdd</value></dateformat>"
        f"<timeformat><value>24hour</value></timeformat>"
        f"<dstset><enabled>{dst_enabled}</enabled><type><value>week</value></type>"
        f"<start><year>2026</year><month>03</month><day>00</day><week>-1</week><hour>01</hour><minute>00</minute></start>"
        f"<end><year>2026</year><month>10</month><day>00</day><week>-1</week><hour>01</hour><minute>00</minute></end>"
        f"</dstset></general></system></content></body></envelope>"
    )


class TimeSyncTests(unittest.TestCase):
    def setUp(self):
        main.HIKVISION_NVR_CACHE.clear()

    def test_qualvision_winter_and_summer_timezone_alignment(self):
        ok_xml = ET.fromstring("<envelope><body><error>0</error><content/></body></envelope>")
        calls = []

        def fake_tdk(ip, user, password, command, content="", timeout=12.0):
            calls.append((command, content))
            if command == "get.system.general":
                return (
                    _general_xml("gmt+02:00", "2026-12-09t16:30:00z")
                    if len([c for c, _ in calls if c == "get.system.general"]) == 1
                    else _general_xml("gmt+01:00", "2026-12-09t15:30:00z")
                )
            if command == "set.system.general":
                return ok_xml
            raise AssertionError(f"Unexpected command {command}")

        with patch.dict("os.environ", {"APP_TIMEZONE": "Europe/Warsaw"}), \
                patch("main.tdk_send_command", side_effect=fake_tdk), \
                patch("main.time_module.monotonic", return_value=100.0):
            result = main.tdk_set_recorder_time(
                "192.168.49.253", 34567, "admin", "secret",
                datetime(2026, 12, 9, 14, 30, 0, tzinfo=timezone.utc),
            )

        self.assertEqual(result["timezone"], "gmt+01:00")
        self.assertEqual(result["recorder_local_time"], "2026-12-09T15:30:00")
        set_calls = [content for cmd, content in calls if cmd == "set.system.general"]
        self.assertEqual(
            set_calls,
            ["<system><general><timezone>gmt+01:00</timezone><datetime>2026-12-09t15:30:00z</datetime></general></system>"],
        )

    def test_qualvision_forces_ntp_disable_and_full_dst_override_when_initial_write_is_ignored(self):
        ok_xml = ET.fromstring("<envelope><body><error>0</error><content/></body></envelope>")
        ntp_xml = ET.fromstring(
            "<envelope><body><error>0</error><content><network><ntp>"
            "<enable>true</enable><server>time.nist.gov</server><port>123</port><updatetime>10</updatetime>"
            "</ntp></network></content></body></envelope>"
        )
        calls = []
        get_count = 0

        def fake_tdk(ip, user, password, command, content="", timeout=12.0):
            nonlocal get_count
            calls.append((command, content))
            if command == "get.system.general":
                get_count += 1
                # First pre-read and first+recheck verifications still show stale +1h gmt+02:00 clock;
                # after NTP disable + full DST override, the fourth read reflects gmt+01:00.
                if get_count <= 3:
                    return _general_xml("gmt+02:00", "2026-12-09t16:30:00z")
                return _general_xml("gmt+01:00", "2026-12-09t15:30:00z")
            if command == "get.network.ntp":
                return ntp_xml
            if command in ("set.system.general", "set.network.ntp"):
                return ok_xml
            raise AssertionError(f"Unexpected command {command}")

        with patch.dict("os.environ", {"APP_TIMEZONE": "Europe/Warsaw"}), \
                patch("main.tdk_send_command", side_effect=fake_tdk), \
                patch("main.time_module.sleep"), \
                patch("main.time_module.monotonic", return_value=50.0):
            result = main.tdk_set_recorder_time(
                "192.168.49.253", 34567, "admin", "secret",
                datetime(2026, 12, 9, 14, 30, 0, tzinfo=timezone.utc),
            )

        self.assertEqual(result["recorder_local_time"], "2026-12-09T15:30:00")
        ntp_sets = [content for cmd, content in calls if cmd == "set.network.ntp"]
        self.assertEqual(len(ntp_sets), 1)
        self.assertIn("<enable>false</enable>", ntp_sets[0])
        sys_sets = [content for cmd, content in calls if cmd == "set.system.general"]
        self.assertEqual(len(sys_sets), 2)
        self.assertIn("<dstset><enabled>false</enabled>", sys_sets[1])

    def test_qualvision_raises_when_recorder_still_refuses_clock_change(self):
        ok_xml = ET.fromstring("<envelope><body><error>0</error><content/></body></envelope>")

        def fake_tdk(ip, user, password, command, content="", timeout=12.0):
            if command == "get.system.general":
                return _general_xml("gmt+02:00", "2026-12-09t16:30:00z")
            return ok_xml

        with patch.dict("os.environ", {"APP_TIMEZONE": "Europe/Warsaw"}), \
                patch("main.tdk_send_command", side_effect=fake_tdk), \
                patch("main.time_module.sleep"), \
                patch("main.time_module.monotonic", return_value=10.0):
            with self.assertRaisesRegex(RuntimeError, "nie potwierdził zmiany czasu"):
                main.tdk_set_recorder_time(
                    "192.168.49.253", 34567, "admin", "secret",
                    datetime(2026, 12, 9, 14, 30, 0, tzinfo=timezone.utc),
                )

    def test_hikvision_recorder_time_sync_uses_isapi_put_and_verifies(self):
        before = (
            b'<Time xmlns="http://www.isapi.org/ver20/XMLSchema">'
            b"<timeMode>NTP</timeMode><localTime>2026-07-15T14:00:00+02:00</localTime>"
            b"<timeZone>CST-2:00:00</timeZone></Time>"
        )
        after = (
            b'<Time xmlns="http://www.isapi.org/ver20/XMLSchema">'
            b"<timeMode>manual</timeMode><localTime>2026-07-15T16:00:00+02:00</localTime>"
            b"<timeZone>CST-2:00:00</timeZone></Time>"
        )
        with patch.dict("os.environ", {"APP_TIMEZONE": "Europe/Warsaw"}), \
                patch("main.is_hikvision_nvr", return_value=True), \
                patch("main.hikvision_isapi_get", side_effect=[before, after]), \
                patch("main.hikvision_isapi_post", return_value=b"<ResponseStatus/>") as put:
            protocol, info = main.set_nvr_device_time(
                "192.0.2.10", 8000, "admin", "secret",
                datetime(2026, 7, 15, 14, 0, 0, tzinfo=timezone.utc),
            )
        self.assertEqual(protocol, "Hikvision ISAPI")
        self.assertEqual(info["recorder_local_time"], "2026-07-15T16:00:00+02:00")
        self.assertEqual(put.call_args.kwargs["method"], "PUT")
        self.assertIn(b"<timeZone>CST-2:00:00</timeZone>", put.call_args.args[4])

    def test_run_time_sync_updates_both_recorders_and_cameras(self):
        devices = [
            ("nvr", 5, "TECHNIKUM 192.168.49.253", "192.168.49.253", 34567, "admin", "secret"),
            ("camera", 2, "Kamera 87", "192.168.49.87", 554, "admin", "secret"),
        ]
        settings = {
            "source": "container", "ntp_server": "pool.ntp.org", "manual_time": "",
            "interval_minutes": 10, "target_keys": [], "enabled": True, "last_run_at": 0,
        }
        with patch("main.selected_time_sync_devices", return_value=devices), \
                patch("main.resolve_time_source", return_value=datetime(2026, 12, 9, 14, 45, 0, tzinfo=timezone.utc)), \
                patch("main.set_nvr_device_time", return_value=("Qualvision /tdkcgi", {"recorder_local_time": "2026-12-09T15:45:00", "timezone": "gmt+01:00"})) as set_nvr, \
                patch("main.onvif_set_device_time", return_value={"Hour": "15", "Minute": "45"}) as set_cam, \
                patch("main.time_module.sleep"), \
                patch("main.sqlite3.connect", return_value=MagicMock()):
            report = main.run_time_sync(settings)

        self.assertEqual(set_nvr.call_count, 1)
        self.assertEqual(set_cam.call_count, 1)
        self.assertEqual([r["status"] for r in report["results"]], ["ok", "ok"])
        self.assertEqual(report["results"][0]["protocol"], "Qualvision /tdkcgi")

    def test_qualvision_dst_enabled_in_summer_uses_base_gmt01_and_eu_dst_schedule(self):
        ok_xml = ET.fromstring("<envelope><body><error>0</error><content/></body></envelope>")
        calls = []

        def fake_tdk(ip, user, password, command, content="", timeout=12.0):
            calls.append((command, content))
            if command == "get.system.general":
                return (
                    _general_xml("gmt+01:00", "2026-07-15t15:00:00z", dst_enabled="false")
                    if len([c for c, _ in calls if c == "get.system.general"]) == 1
                    else _general_xml("gmt+01:00", "2026-07-15t16:00:00z", dst_enabled="true")
                )
            if command == "set.system.general":
                return ok_xml
            raise AssertionError(f"Unexpected command {command}")

        with patch.dict("os.environ", {"APP_TIMEZONE": "Europe/Warsaw"}), \
                patch("main.tdk_send_command", side_effect=fake_tdk), \
                patch("main.time_module.monotonic", return_value=200.0):
            result = main.tdk_set_recorder_time(
                "192.168.49.253", 34567, "admin", "secret",
                datetime(2026, 7, 15, 14, 0, 0, tzinfo=timezone.utc),
                settings={"source": "container", "dst_enabled": True},
            )

        self.assertTrue(result["dst_enabled"])
        self.assertEqual(result["timezone"], "gmt+01:00")
        self.assertEqual(result["date"], "2026-07-15")
        self.assertEqual(result["clock"], "16:00:00")
        set_payload = [content for cmd, content in calls if cmd == "set.system.general"][0]
        self.assertIn("<timezone>gmt+01:00</timezone>", set_payload)
        self.assertIn("<datetime>2026-07-15t16:00:00z</datetime>", set_payload)
        self.assertIn("<dstset><enabled>true</enabled><type><value>week</value></type>", set_payload)

    def test_manual_device_sync_sets_exact_wall_date_clock_dst_and_disables_ntp(self):
        ok_xml = ET.fromstring("<envelope><body><error>0</error><content/></body></envelope>")
        ntp_xml = ET.fromstring(
            "<envelope><body><error>0</error><content><network><ntp>"
            "<enable>true</enable><server>time.nist.gov</server><port>123</port><updatetime>10</updatetime>"
            "</ntp></network></content></body></envelope>"
        )
        calls = []

        def fake_tdk(ip, user, password, command, content="", timeout=12.0):
            calls.append((command, content))
            if command == "get.system.general":
                return (
                    _general_xml("gmt+01:00", "2026-12-09t16:00:00z", dst_enabled="true")
                    if len([c for c, _ in calls if c == "get.system.general"]) == 1
                    else _general_xml("gmt+01:00", "2026-12-10t08:15:45z", dst_enabled="false")
                )
            if command == "get.network.ntp":
                return ntp_xml
            if command in ("set.system.general", "set.network.ntp"):
                return ok_xml
            raise AssertionError(f"Unexpected command {command}")

        conn_mock = MagicMock()
        conn_mock.execute.return_value.fetchone.return_value = ("192.168.49.253", 34567, "admin", "secret")
        req = main.DeviceTimeSyncRequest(
            mode="manual",
            manual_date="2026-12-10",
            manual_clock="08:15:45",
            timezone_offset="gmt+01:00",
            dst_enabled=False,
        )
        with patch.dict("os.environ", {"APP_TIMEZONE": "Europe/Warsaw"}), \
                patch("main.sqlite3.connect", return_value=conn_mock), \
                patch("main.load_time_sync_settings", return_value={
                    "source": "container", "ntp_server": "pool.ntp.org", "manual_time": "",
                    "interval_minutes": 10, "target_keys": [], "enabled": True,
                    "last_run_at": 0, "dst_enabled": True,
                }), \
                patch("main.tdk_send_command", side_effect=fake_tdk), \
                patch("main.time_module.monotonic", return_value=300.0):
            res = main.sync_device_time("nvr", 5, req)

        self.assertEqual(res["status"], "ok")
        self.assertEqual(res["mode"], "manual")
        self.assertEqual(res["time"]["date"], "2026-12-10")
        self.assertEqual(res["time"]["clock"], "08:15:45")
        self.assertFalse(res["time"]["dst_enabled"])
        ntp_calls = [content for cmd, content in calls if cmd == "set.network.ntp"]
        self.assertEqual(len(ntp_calls), 1)
        self.assertIn("<enable>false</enable>", ntp_calls[0])
        sys_calls = [content for cmd, content in calls if cmd == "set.system.general"]
        self.assertIn("<datetime>2026-12-10t08:15:45z</datetime>", sys_calls[0])
        self.assertIn("<dstset><enabled>false</enabled>", sys_calls[0])

    def test_onvif_camera_supports_dst_toggle_and_local_datetime_extraction(self):
        read_xml = ET.fromstring(
            '<s:Envelope xmlns:s="http://www.w3.org/2003/05/soap-envelope" '
            'xmlns:tds="http://www.onvif.org/ver10/device/wsdl" '
            'xmlns:tt="http://www.onvif.org/ver10/schema"><s:Body>'
            "<tds:GetSystemDateAndTimeResponse><tds:SystemDateAndTime>"
            "<tt:DateTimeType>Manual</tt:DateTimeType><tt:DaylightSavings>true</tt:DaylightSavings>"
            "<tt:TimeZone><tt:TZ>CET-1CEST,M3.5.0/2,M10.5.0/3</tt:TZ></tt:TimeZone>"
            "<tt:UTCDateTime><tt:Time><tt:Hour>15</tt:Hour><tt:Minute>10</tt:Minute><tt:Second>5</tt:Second></tt:Time>"
            "<tt:Date><tt:Year>2026</tt:Year><tt:Month>12</tt:Month><tt:Day>9</tt:Day></tt:Date></tt:UTCDateTime>"
            "<tt:LocalDateTime><tt:Time><tt:Hour>16</tt:Hour><tt:Minute>10</tt:Minute><tt:Second>5</tt:Second></tt:Time>"
            "<tt:Date><tt:Year>2026</tt:Year><tt:Month>12</tt:Month><tt:Day>9</tt:Day></tt:Date></tt:LocalDateTime>"
            "</tds:SystemDateAndTime></tds:GetSystemDateAndTimeResponse></s:Body></s:Envelope>"
        )
        ok_xml = ET.fromstring('<s:Envelope xmlns:s="http://www.w3.org/2003/05/soap-envelope"><s:Body/></s:Envelope>')
        with patch.dict("os.environ", {"APP_TIMEZONE": "Europe/Warsaw"}), \
                patch("main.onvif_soap_request", side_effect=[ok_xml, read_xml]) as soap:
            info = main.onvif_set_device_time(
                "192.168.49.87", "admin", "secret",
                datetime(2026, 12, 9, 15, 10, 5, tzinfo=timezone.utc),
                dst_enabled=True,
            )
        sent_body = soap.call_args_list[0].args[4]
        self.assertIn("<tds:DaylightSavings>true</tds:DaylightSavings>", sent_body)
        self.assertIn("CET-1CEST,M3.5.0/2,M10.5.0/3", sent_body)
        self.assertEqual(info["date"], "2026-12-09")
        self.assertEqual(info["clock"], "16:10:05")
        self.assertTrue(info["dst_enabled"])

