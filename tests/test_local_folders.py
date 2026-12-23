"""Local Windows picker integration with temporary files and a stubbed dialog."""
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch
from uuid import uuid4

from app import create_app
from app.extensions import db
from app.models import User
from app.local_folders import VAULT


class LocalFolderTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        base = Path(tmp.name).resolve()
        self.root = base / "selected"
        self.root.mkdir()
        self.app = create_app(dict(
            TESTING=True, AUTH_PROVIDER="local", LOCAL_WINDOWS_PICKER=True, WTF_CSRF_ENABLED=False,
            SQLALCHEMY_DATABASE_URI="sqlite://", MONITOR_TARGET_PATH=base / "server",
            QUARANTINE_PATH=base / "vault", LOCAL_AGENT_FOLDER=base / "agent",
            RUNS_PATH=base / "runs", SMTP_HOST="", RESPONSE_EMAIL_FROM="", RESPONSE_EMAIL_TO="",
            RESPONSE_WEBHOOK_URL="", AUTO_QUARANTINE=False, MONITOR_POLICY_PATH=None,
            MONITOR_RUNTIME_SETTINGS_PATH=None))
        with self.app.app_context():
            user = User(full_name="Local", email="picker@localhost.test", password_hash="unused",
                        email_notifications_enabled=False)
            db.session.add(user)
            db.session.commit()
            self.uid = str(user.id)
            service = self.app.extensions["monitoring_service"]
            service.update_policy({**service.policy, "modify_threshold": 3})
        platform = patch("app.local_folders.sys")
        platform.start().platform = "win32"
        self.addCleanup(platform.stop)
        dialog = patch("app.local_folders.choose_directory", return_value=str(self.root))
        self.dialog = dialog.start()
        self.addCleanup(dialog.stop)
        self.client = self.login()
        self.headers = {"Origin": "http://localhost"}

    def login(self):
        client = self.app.test_client()
        with client.session_transaction() as session:
            session["_user_id"] = self.uid
            session["_fresh"] = True
        return client

    def post(self, op, **body):
        return self.client.post("/api/local-folder/" + op, json=body, headers=self.headers)

    def test_session_renewal_does_not_bypass_csrf(self):
        self.app.config["WTF_CSRF_ENABLED"] = True
        self.assertEqual(self.post("choose").json["code"], "csrf_invalid")
        self.dialog.assert_not_called()
        fresh = self.client.get("/api/dashboard-session")
        self.assertEqual(fresh.json["user"], self.uid)
        self.assertIn("no-store", fresh.headers["Cache-Control"])
        self.headers["X-CSRFToken"] = fresh.json["token"]
        self.app.config["WTF_CSRF_TIME_LIMIT"] = -1
        self.assertEqual(self.post("choose").json["code"], "csrf_expired")
        self.dialog.assert_not_called()
        self.app.config["WTF_CSRF_TIME_LIMIT"] = 3600
        self.assertEqual(self.post("choose").status_code, 200)

    def test_new_bursts_during_email_cooldown_use_fresh_evidence(self):
        key = self.post("choose").json["watch"]

        def report(*names):
            events = [dict(operation="modified", event_id=str(uuid4()), path=p) for p in names]
            result = self.client.post("/api/browser-folder/events", json=dict(
                folder_id=key, folder_name=self.root.name, events=events))
            return result.json["alert"]

        first = report("a", "b", "c")
        self.assertIsNotNone(first)
        self.assertIsNone(report("d"))
        second = report("e", "f")
        self.assertNotEqual(first["id"], second["id"])
        self.assertEqual(second["response"]["notifications"]["email"], "suppressed")
        trace = {r["signal"]: r["value"] for r in second["rule_trace"]}
        self.assertEqual([entry["path"] for entry in trace["affected_files"]], ["d", "e", "f"])

    def test_local_only(self):
        for headers, remote in [({}, "127.0.0.1"), ({"Origin": "https://elsewhere.test"}, "127.0.0.1"),
                                (self.headers, "192.0.2.2"), ({**self.headers, "Forwarded": "for=host"}, "127.0.0.1")]:
            res = self.client.post("/api/local-folder/choose", json={}, headers=headers,
                                   environ_overrides={"REMOTE_ADDR": remote})
            self.assertEqual(res.status_code, 403)
        self.app.config["LOCAL_WINDOWS_PICKER"] = False
        self.assertEqual(self.post("choose").status_code, 403)
        self.dialog.assert_not_called()

    def test_cancel_and_overlap(self):
        self.dialog.return_value = ""
        self.assertTrue(self.post("choose", path=str(self.root)).json["cancelled"])
        for name in ("agent", "server", "vault"):
            path = self.root.parent / name
            path.mkdir(exist_ok=True)
            self.dialog.return_value = str(path)
            self.assertEqual(self.post("choose").status_code, 422)

    def test_session_expiry_and_stop(self):
        key = self.post("choose").json["watch"]
        other = self.login()
        self.assertEqual(other.post("/api/local-folder/scan", headers=self.headers,
                                    json={"watch": key}).status_code, 422)
        self.assertEqual(self.post("stop", watch=key).status_code, 200)
        self.assertEqual(self.post("scan", watch=key).status_code, 422)
        key = self.post("choose").json["watch"]
        self.app.extensions["windows_watches"][key]["seen"] -= 901
        self.assertEqual(self.post("scan", watch=key).status_code, 422)

    def test_snapshot_skips_vaults(self):
        for folder in (VAULT, "RansomShield Quarantine"):
            (self.root / folder).mkdir()
            (self.root / folder / "hidden").write_text("skip")
        (self.root / "doc").write_text("initial")
        chosen = self.post("choose").json
        self.assertEqual(list(chosen["files"]), ["doc"])
        self.assertNotIn("initial", chosen["files"]["doc"])
        (self.root / "doc").unlink()
        self.assertEqual(self.post("scan", watch=chosen["watch"]).json["files"], {})

    def test_file_moves_require_alert_and_fresh_scan(self):
        paths = [self.root / f"doc-{i}.txt" for i in range(3)]
        for path in paths:
            path.write_text("before")
        key = self.post("choose").json["watch"]
        for path in paths:
            path.write_text("updated")
        events = [dict(operation="modified", event_id=str(uuid4()), path=p.name) for p in paths]
        result = self.client.post("/api/browser-folder/events", json=dict(
            folder_id=key, folder_name=self.root.name, events=events))
        request = dict(watch=key, alert=result.json["alert"]["id"], path=paths[0].name)
        self.assertEqual(self.post("quarantine", **request).status_code, 422)
        self.post("scan", watch=key)
        paths[0].write_text("newer")
        self.assertEqual(self.post("quarantine", **request).status_code, 422)
        self.post("scan", watch=key)
        self.assertEqual(self.post("quarantine", **request).status_code, 422)
        self.assertFalse((self.root / VAULT).exists())
        destination = self.root.parent / "separate"
        destination.mkdir()
        self.dialog.return_value = str(destination)
        self.assertEqual(self.post("destination", watch=key).json["location"], str(destination))
        item = self.post("quarantine", **request).json["item"]
        self.assertFalse((self.root / VAULT).exists())
        self.assertTrue((destination / VAULT).is_dir())
        self.assertFalse(paths[0].exists())
        self.post("stop", watch=key)
        self.dialog.return_value = str(self.root)
        reopened = self.post("choose").json
        self.assertEqual(reopened["records"], [])
        self.dialog.return_value = str(destination)
        self.assertEqual(self.post("destination", watch=reopened["watch"]).json["records"], [item])
        restore = dict(watch=reopened["watch"], id=item["id"])
        paths[0].write_text("keep")
        self.assertEqual(self.post("restore", **restore).status_code, 422)
        self.assertEqual(paths[0].read_text(), "keep")
        paths[0].unlink()
        self.assertEqual(self.post("restore", **restore).json["item"]["status"], "restored")
        self.assertEqual(paths[0].read_text(), "newer")
        self.assertEqual(self.post("restore", **restore).status_code, 422)

    def test_separate_destination_required_for_quarantine_exercise(self):
        key = self.post("choose").json["watch"]
        nested = self.root / "nested"
        nested.mkdir()
        for path in (self.root, self.root.parent, nested):
            self.dialog.return_value = str(path)
            self.assertEqual(self.post("destination", watch=key).status_code, 422)
        target = self.root.parent / "outside"
        target.mkdir()
        self.dialog.return_value = str(target)
        self.assertEqual(self.post("destination", watch=key).status_code, 200)
        plan = dict(target="browser", native=True, watch=key, action="quarantine", count=3)
        response = self.client.post("/api/activity-tests/plan", headers=self.headers, json=plan)
        token = response.json["token"]
        self.assertIsNone(self.post("destination", watch=key, reset=True).json["location"])
        denied = self.client.post("/api/activity-tests/run", headers=self.headers, json={"token": token})
        self.assertIn(denied.status_code, (400, 422))
        self.assertFalse(list(self.root.glob("RS-Test-*")))
        self.assertFalse((self.root / VAULT).exists())
        self.post("destination", watch=key)
        result = self.client.post("/api/activity-tests/run", headers=self.headers, json={"token": token})
        self.assertEqual(result.json["restored"], 1)
        self.assertTrue((target / VAULT).is_dir())
        self.assertFalse((self.root / VAULT).exists())

    def test_exercise_rechecks_watch(self):
        key = self.post("choose").json["watch"]
        plan = self.client.post("/api/activity-tests/plan", headers=self.headers,
                                json=dict(target="browser", native=True, watch=key, action="create", count=1))
        self.post("stop", watch=key)
        result = self.client.post("/api/activity-tests/run", headers=self.headers, json={"token": plan.json["token"]})
        self.assertIn(result.status_code, (400, 422))
        self.assertFalse(list(self.root.iterdir()))
