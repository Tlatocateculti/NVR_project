from io import BytesIO
import json
import unittest
from unittest.mock import MagicMock, patch
import xml.etree.ElementTree as ET

import main


def _sample_channel_cfg_xml() -> ET.Element:
    return ET.fromstring(
        "<envelope><body><error>0</error><content>"
        "<channel><id>1</id><config>"
        "<connection>connected</connection><main>10:1920x1080</main><sub>0:704x576</sub>"
        "<enabled>true</enabled><type>manual</type><ipaddress>192.168.49.41</ipaddress>"
        "<port>34567</port><username>admin</username><password>******</password>"
        "<protocol>QUVII</protocol><timesync>1</timesync><mainparam/><subparam/><remoteid>1</remoteid>"
        "<DeviceModel>KG-2130</DeviceModel><channelname>Wejscie</channelname>"
        "</config></channel>"
        "<channel><id>2</id><config>"
        "<connection>noconfig</connection><main>-1:0x0</main><sub>-1:0x0</sub>"
        "<enabled>false</enabled><type>manual</type><ipaddress/>"
        "<port>34567</port><username>admin</username><password/>"
        "<protocol>QUVII</protocol><timesync>1</timesync><mainparam/><subparam/><remoteid>1</remoteid>"
        "</config></channel>"
        "</content></body></envelope>"
    )


def _sample_osd_xml(show_time: str = "true", show_name: str = "true") -> ET.Element:
    return ET.fromstring(
        f"<envelope><body><error>0</error><content><channel><id>1</id><osd>"
        f"<timeosd><pos><top><value>192</value><max>8192</max></top><left><value>6350</value><max>8192</max></left>"
        f"<right><value>0</value><max>8192</max></right><bottom><value>0</value><max>8192</max></bottom></pos>"
        f"<preview>false</preview><enable>{show_time}</enable></timeosd>"
        f"<channelosd><pos><top><value>7600</value><max>8192</max></top><left><value>160</value><max>8192</max></left>"
        f"<right><value>0</value><max>8192</max></right><bottom><value>0</value><max>8192</max></bottom></pos>"
        f"<preview>false</preview><enable>{show_name}</enable></channelosd>"
        f"</osd></channel></content></body></envelope>"
    )


class ChannelManagementTests(unittest.TestCase):
    def setUp(self):
        main.HIKVISION_NVR_CACHE.clear()
        main.NVR_CHANNEL_CONFIGS_CACHE.clear()

    def test_list_managed_channels_never_exposes_passwords_and_includes_unassigned_slots(self):
        chname_xml = ET.fromstring(
            "<envelope><body><error>0</error><content>"
            "<ch><id>1</id><name>Wejscie glowne</name><type>d</type></ch>"
            "<ch><id>2</id><name>Korytarz</name><type>d</type></ch>"
            "</content></body></envelope>"
        )
        status_xml = ET.fromstring(
            "<envelope><body><error>0</error><content>"
            "<channel><id>1</id><status><connection>connected</connection></status></channel>"
            "<channel><id>2</id><status><connection>noconfig</connection></status></channel>"
            "</content></body></envelope>"
        )

        def fake_tdk(ip, user, password, command, content="", timeout=12.0):
            if command == "get.channelmanagement.config":
                return _sample_channel_cfg_xml()
            if command == "g.enc.chname":
                return chname_xml
            if command == "get.channelmanagement.status":
                return status_xml
            raise AssertionError(f"Unexpected command {command}")

        with patch("main._load_dvr_row", return_value=("TECHNIKUM", "192.168.49.253", 34567, "admin", "nvrsecret")), \
                patch("main._stored_channel_names", return_value={1: "Wejscie", 2: "Kanał 2"}), \
                patch("main.is_hikvision_nvr", return_value=False), \
                patch("main.tdk_send_command", side_effect=fake_tdk):
            result = main.list_nvr_managed_channels(5)

        serialized = json.dumps(result)
        self.assertNotIn("nvrsecret", serialized)
        self.assertNotIn("******", serialized)
        self.assertEqual(result["total_channels"], 2)
        self.assertEqual(result["channels"][0]["name"], "Wejscie glowne")
        self.assertEqual(result["channels"][0]["ip"], "192.168.49.41")
        self.assertTrue(result["channels"][0]["connected"])
        self.assertEqual(result["channels"][1]["ip"], "")
        self.assertFalse(result["channels"][1]["connected"])

    def test_update_channel_name_and_osd_skips_camera_reconnect_when_ip_credentials_unchanged(self):
        ok_xml = ET.fromstring("<envelope><body><error>0</error><content/></body></envelope>")
        commands = []
        osd_state = ["true", "true"]

        def fake_tdk(ip, user, password, command, content="", timeout=12.0):
            commands.append((command, content))
            if command == "get.channelmanagement.config":
                return _sample_channel_cfg_xml()
            if command == "g.enc.chname":
                return ET.fromstring(
                    "<envelope><body><error>0</error><content>"
                    "<ch><id>1</id><name>Nowa nazwa kamery</name></ch></content></body></envelope>"
                )
            if command == "get.channelmanagement.status":
                return ET.fromstring("<envelope><body><error>0</error><content/></body></envelope>")
            if command == "get.encode.osd":
                return _sample_osd_xml(osd_state[0], osd_state[1])
            if command == "set.encode.channelname":
                return ok_xml
            if command == "set.encode.osd":
                osd_state[0] = "false"
                osd_state[1] = "true"
                return ok_xml
            raise AssertionError(f"Unexpected command {command}")

        update = main.ChannelConfigUpdate(
            name="Nowa nazwa kamery",
            ip="192.168.49.41",
            port=34567,
            user="admin",
            password="",
            protocol="QUVII",
            timesync=True,
            osd_show_time=False,
            osd_show_name=True,
        )
        with patch("main._load_dvr_row", return_value=("TECHNIKUM", "192.168.49.253", 34567, "admin", "nvrsecret")), \
                patch("main._stored_channel_names", return_value={}), \
                patch("main._persist_channel_name") as persist_name, \
                patch("main.is_hikvision_nvr", return_value=False), \
                patch("main.tdk_send_command", side_effect=fake_tdk):
            res = main.endpoint_update_nvr_channel(5, 1, update)

        cmd_names = [c for c, _ in commands]
        self.assertNotIn("set.channelmanagement.config", cmd_names)
        self.assertIn("set.encode.channelname", cmd_names)
        self.assertIn("set.encode.osd", cmd_names)
        persist_name.assert_called_once_with(5, 1, "Nowa nazwa kamery")
        osd_payload = next(cnt for cmd, cnt in commands if cmd == "set.encode.osd")
        self.assertIn("<timeosd><enable>false</enable></timeosd>", osd_payload)
        self.assertIn("<channelosd><enable>true</enable></channelosd>", osd_payload)
        self.assertFalse(res["channel"]["osd_show_time"])
        self.assertTrue(res["channel"]["osd_show_name"])

    def test_update_channel_camera_encrypts_new_password_with_r008_salt(self):
        ok_xml = ET.fromstring("<envelope><body><error>0</error><content/></body></envelope>")
        sec_xml = ET.fromstring(
            "<envelope><body><error>0</error><content><version>1</version>"
            "<salt>test-salt-123</salt></content></body></envelope>"
        )
        sent_cfg_payloads = []

        def fake_tdk(ip, user, password, command, content="", timeout=12.0):
            if command == "get.channelmanagement.config":
                return _sample_channel_cfg_xml()
            if command == "g.secure.ability":
                return sec_xml
            if command == "set.channelmanagement.config":
                sent_cfg_payloads.append(content)
                return ok_xml
            if command in ("set.encode.channelname", "get.channelmanagement.status", "g.enc.chname", "get.encode.channelname"):
                return ok_xml
            if command == "get.encode.osd":
                return _sample_osd_xml()
            raise AssertionError(f"Unexpected command {command}")

        update = main.ChannelConfigUpdate(
            name="Kamera 1",
            ip="192.168.49.99",
            port=34567,
            user="admin",
            password="NewCamPassword!",
            protocol="Kenik",
            timesync=True,
        )
        with patch("main._load_dvr_row", return_value=("OCHRONA", "192.168.49.248", 34567, "admin", "nvrsecret")), \
                patch("main._stored_channel_names", return_value={}), \
                patch("main._persist_channel_name"), \
                patch("main._save_channel_password_override") as save_pw, \
                patch("main.is_hikvision_nvr", return_value=False), \
                patch("main.tdk_aes_encrypt_with_key", return_value="SALTED_AES_BASE64") as enc_mock, \
                patch("main.tdk_send_command", side_effect=fake_tdk):
            main.endpoint_update_nvr_channel(2, 1, update)

        self.assertEqual(len(sent_cfg_payloads), 1)
        self.assertIn("<ipaddress>192.168.49.99</ipaddress>", sent_cfg_payloads[0])
        self.assertIn("<password>SALTED_AES_BASE64</password>", sent_cfg_payloads[0])
        self.assertNotIn("NewCamPassword!", sent_cfg_payloads[0])
        enc_mock.assert_called_once()
        save_pw.assert_called_once_with(2, 1, "NewCamPassword!")

    def test_substream_thumbnail_fetches_jpeg_from_go2rtc_substream(self):
        fake_jpeg = b"\xff\xd8\xff\xe0test-jpeg-bytes"
        with patch("main.ensure_go2rtc_stream", return_value="nvr_5_ch_1_s_2") as ensure_mock, \
                patch("main.urllib.request.urlopen", return_value=BytesIO(fake_jpeg)):
            response = main.endpoint_nvr_channel_thumbnail(5, 1)
        ensure_mock.assert_called_once_with(5, 1, stream=2)
        self.assertEqual(response.media_type, "image/jpeg")
        self.assertEqual(response.body, fake_jpeg)

    def test_channel_camera_clock_mismatch_detection_and_sync_to_recorder(self):
        meta = {
            "nvr_ip": "192.168.49.253", "nvr_port": 34567, "nvr_user": "admin", "nvr_password": "secret",
            "cam_ip": "192.168.49.41", "cam_port": 34567, "cam_user": "admin", "cam_protocol": "QUVII",
            "timesync": True,
        }
        nvr_time = ("Qualvision /tdkcgi", {
            "device_local_time": "2026-12-12T11:55:00", "date": "2026-12-12", "clock": "11:55:00",
            "timezone": "gmt+01:00", "dst_enabled": True,
        })
        cam_shifted = ("ONVIF", {
            "device_local_time": "2026-12-12T12:55:00", "date": "2026-12-12", "clock": "12:55:00",
        }, "secret")
        cam_aligned = ("ONVIF", {
            "device_local_time": "2026-12-12T11:55:00", "date": "2026-12-12", "clock": "11:55:00",
        }, "secret")

        with patch("main._resolve_channel_camera_endpoint", return_value=(meta, ["secret"])), \
                patch("main.read_nvr_device_time", return_value=nvr_time), \
                patch("main.probe_channel_camera_clock", return_value=cam_shifted):
            before = main.compare_channel_camera_and_nvr_time(5, 1)

        self.assertTrue(before["mismatch"])
        self.assertEqual(before["delta_seconds"], 3600)

        with patch("main._resolve_channel_camera_endpoint", return_value=(meta, ["secret"])), \
                patch("main.read_nvr_device_time", return_value=nvr_time), \
                patch("main.tdk_set_recorder_time", return_value=None), \
                patch("main.onvif_set_device_time", return_value=cam_aligned[1]) as onvif_sync, \
                patch("main.probe_channel_camera_clock", return_value=cam_aligned):
            after = main.endpoint_sync_nvr_channel_camera_time(5, 1, None)

        onvif_sync.assert_called_once()
        self.assertFalse(after["mismatch"])
        self.assertEqual(after["delta_seconds"], 0)

    def test_offline_recorder_returns_502_on_time_check_and_offline_inventory_flag(self):
        with patch("main._load_dvr_row", return_value=("TECHNIKUM", "192.168.49.253", 34567, "admin", "secret")), \
                patch("main._stored_channel_names", return_value={1: "Kanał 1", 2: "Kanał 2"}), \
                patch("main.is_hikvision_nvr", return_value=False), \
                patch("main.tdk_send_command", return_value=None):
            inv = main.list_nvr_managed_channels(5)
            self.assertFalse(inv["recorder_online"])
            self.assertEqual(inv["total_channels"], 2)
            self.assertFalse(inv["channels"][0]["connected"])

        meta = {
            "nvr_ip": "192.168.49.253", "nvr_port": 34567, "nvr_user": "admin", "nvr_password": "secret",
            "cam_ip": "192.168.49.41", "cam_port": 34567, "cam_user": "admin", "cam_protocol": "QUVII",
            "timesync": True,
        }
        with patch("main._resolve_channel_camera_endpoint", return_value=(meta, ["secret"])), \
                patch("main.read_nvr_device_time", side_effect=OSError("unreachable")):
            with self.assertRaises(main.HTTPException) as ctx:
                main.compare_channel_camera_and_nvr_time(5, 1)
            self.assertEqual(ctx.exception.status_code, 502)

