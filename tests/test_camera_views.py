import sqlite3
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from fastapi import HTTPException

import main


class CameraViewsTests(unittest.TestCase):
    def setUp(self):
        self.tmpdir = tempfile.TemporaryDirectory()
        self.db_path = Path(self.tmpdir.name) / "test_dvrs.db"

        def _connect_db(timeout=5.0):
            return sqlite3.connect(str(self.db_path), timeout=timeout)

        self.connect_patcher = patch.object(main, "connect_db", side_effect=_connect_db)
        self.connect_patcher.start()
        main.init_db()

    def tearDown(self):
        self.connect_patcher.stop()
        self.tmpdir.cleanup()

    def test_create_list_update_delete_camera_view(self):
        self.assertEqual(main.list_camera_views(), [])

        created = main.create_camera_view(
            main.CameraViewPayload(
                name="  Brama główna  ",
                layout="2x2",
                slots=[
                    main.CameraViewSlot(key="nvr:1:1", label="Wejście", hq=True),
                    None,
                    main.CameraViewSlot(key="camera:5", label="Podjazd", hq=False),
                ],
            )
        )
        self.assertEqual(created["name"], "Brama główna")
        self.assertEqual(created["layout"], "2x2")
        self.assertEqual(len(created["slots"]), 4)
        self.assertEqual(created["slots"][0], {"key": "nvr:1:1", "label": "Wejście", "hq": True})
        self.assertIsNone(created["slots"][1])
        self.assertEqual(created["slots"][2], {"key": "camera:5", "label": "Podjazd", "hq": False})
        self.assertIsNone(created["slots"][3])

        views = main.list_camera_views()
        self.assertEqual(len(views), 1)
        self.assertEqual(views[0]["id"], created["id"])

        updated = main.update_camera_view(
            created["id"],
            main.CameraViewPayload(
                name="Brama i parking",
                layout="2x1",
                slots=[
                    main.CameraViewSlot(key="nvr:1:2", label="Parking", hq=False),
                    main.CameraViewSlot(key="nvr:1:3", label="Wjazd", hq=True),
                    main.CameraViewSlot(key="nvr:1:4", label="Trimmed", hq=False),
                ],
            ),
        )
        self.assertEqual(updated["name"], "Brama i parking")
        self.assertEqual(updated["layout"], "2x1")
        self.assertEqual(len(updated["slots"]), 2)
        self.assertEqual(updated["slots"][1]["key"], "nvr:1:3")

        res = main.delete_camera_view(created["id"])
        self.assertEqual(res["status"], "success")
        self.assertEqual(main.list_camera_views(), [])

    def test_duplicate_name_conflict_case_insensitive(self):
        first = main.create_camera_view(
            main.CameraViewPayload(name="Recepcja", layout="1x1", slots=[])
        )
        with self.assertRaises(HTTPException) as ctx:
            main.create_camera_view(
                main.CameraViewPayload(name="recepcja", layout="2x2", slots=[])
            )
        self.assertEqual(ctx.exception.status_code, 409)

        second = main.create_camera_view(
            main.CameraViewPayload(name="Magazyn", layout="2x2", slots=[])
        )
        with self.assertRaises(HTTPException) as ctx:
            main.update_camera_view(
                second["id"],
                main.CameraViewPayload(name="RECEPCJA", layout="2x2", slots=[]),
            )
        self.assertEqual(ctx.exception.status_code, 409)

        # Updating the same view with its own name (different casing) is allowed.
        renamed = main.update_camera_view(
            first["id"],
            main.CameraViewPayload(name="RECEPCJA", layout="1x1", slots=[]),
        )
        self.assertEqual(renamed["name"], "RECEPCJA")

    def test_validation_errors(self):
        with self.assertRaises(HTTPException) as ctx:
            main.create_camera_view(
                main.CameraViewPayload(name="   ", layout="2x2", slots=[])
            )
        self.assertEqual(ctx.exception.status_code, 422)

        with self.assertRaises(HTTPException) as ctx:
            main.create_camera_view(
                main.CameraViewPayload(name="Zły układ", layout="5x5", slots=[])
            )
        self.assertEqual(ctx.exception.status_code, 422)

        with self.assertRaises(HTTPException) as ctx:
            main.update_camera_view(
                999,
                main.CameraViewPayload(name="Brak", layout="1x1", slots=[]),
            )
        self.assertEqual(ctx.exception.status_code, 404)

        with self.assertRaises(HTTPException) as ctx:
            main.delete_camera_view(999)
        self.assertEqual(ctx.exception.status_code, 404)
