"""Regression tests for the isolated dashboard exercises and controlled recovery."""
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch
from uuid import uuid4

from flask import g

from app import create_app
from app.extensions import db
from app.models import Alert, MonitoringEvent, QuarantineItem, User


class ActivityTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        base = Path(tmp.name)
        self.root = base / "watch"
        self.vault = base / "vault"
        self.app = create_app(dict(TESTING=True, AUTH_PROVIDER="local", WTF_CSRF_ENABLED=False,
                                   SQLALCHEMY_DATABASE_URI="sqlite://", MONITOR_TARGET_PATH=self.root,
                                   QUARANTINE_PATH=self.vault, RUNS_PATH=base / "runs",
                                   RESPONSE_WEBHOOK_URL="", RESPONSE_EMAIL_TO="", SMTP_HOST="",
                                   SMTP_PASSWORD="", AUTO_QUARANTINE=False))
        context = self.app.app_context()
        context.push()
        self.addCleanup(context.pop)
        self.monitor = self.app.extensions["monitoring_service"]
        self.monitor.update_policy({**self.monitor.policy, "modify_threshold": 3, "delete_threshold": 2,
                                    "quarantine_folder": "Review"})
        self.client = self.app.test_client()
        self.login("local")
        self.watch = str(uuid4())
        self.monitor._owner_id = self.owner
        active = patch.object(type(self.monitor), "is_running", new=True)
        active.start()
        self.addCleanup(active.stop)

    def login(self, name):
        user = User(full_name=name, email=f"{name}@localhost.test", password_hash="unused",
                    email_notifications_enabled=False)
        db.session.add(user)
        db.session.commit()
        g.pop("_login_user", None)
        self.owner = user.id
        with self.client.session_transaction() as session:
            session["_user_id"] = str(user.id)
            session["_fresh"] = True

    def post(self, op, **data):
        return self.client.post(f"/api/activity-tests/{op}", json=data)

    def plan(self, action, target="server", count=4):
        response = self.post("plan", action=action, target=target, watch=self.watch, count=count)
        self.assertEqual(response.status_code, 200, response.json)
        return response.json["token"], self.root / response.json["plan"]["folder"]

    def test_real_operations_and_no_live_window_contamination(self):
        existing = self.root / "stay.txt"
        existing.write_text("original")
        self.monitor._snapshot = {"stay.txt": (existing.stat().st_mtime_ns, existing.stat().st_size)}
        for action in ("create", "modify", "delete", "rename", "copy", "move", "mixed",
                       "random", "normal", "alert", "quarantine"):
            with self.subTest(action=action):
                token, path = self.plan(action)
                result = self.post("run", token=token)
                self.assertEqual(result.status_code, 200, result.json)
                self.assertTrue(result.json["passed"], result.json)
                self.monitor._collect_once()
                if action == "quarantine":
                    self.assertEqual(result.json["restored"], 1)
                    self.assertEqual(result.json["moved"], 1)
                    item = QuarantineItem.query.one()
                    self.assertIn(self.vault / "Review", Path(item.quarantine_path).parents)
                    self.assertIsNotNone(item.restored_at)
                if action == "normal":
                    self.assertIsNone(result.json["alert"])
                if action in ("move", "rename"):
                    self.assertEqual(result.json["counts"], dict(created=4, modified=0, deleted=4))
                self.assertEqual(self.post("cleanup", token=token).status_code, 200)
                self.monitor._queue.put(("deleted", path.name))
                self.monitor._queue.put(("deleted", path.name + "/moved"))
                self.monitor._collect_once()
                self.assertFalse(path.exists())
        filtered = self.client.get("/api/events?source=test&action=deleted").json["events"]
        self.assertTrue(filtered)
        self.assertTrue(all(change["operation"] == "deleted" for event in filtered for change in event["file_activity"]))
        self.assertEqual(existing.read_text(), "original")
        self.assertEqual(MonitoringEvent.query.count(), 11)
        self.assertEqual(Alert.query.filter_by(resolved_at=None).count(), 0)
        self.assertFalse(Alert.query.filter_by(model_version="rolling-file-burst-v1").first())
        self.assertEqual(len(self.client.get("/api/events?source=test&limit=20").json["events"]), 11)

    def test_tampered_samples_and_extra_files_survive_cleanup(self):
        token, path = self.plan("create")
        self.post("run", token=token)
        (path / "sample-0.txt").write_text("retained")
        (path / "extra.txt").write_text("unrelated")
        self.assertEqual(self.post("cleanup", token=token).status_code, 422)
        self.assertEqual((path / "sample-0.txt").read_text(), "retained")
        self.assertTrue((path / "extra.txt").exists())
        self.assertEqual(self.post("run", token=token).status_code, 422)

    def test_limits_authorization_and_signed_scope(self):
        for count in (0, 501, False, -1, "4"):
            self.assertEqual(self.post("plan", target="server", action="create", count=count).status_code, 422)
        token, _ = self.plan("modify")
        self.assertEqual(self.post("run", token=token + "bad").status_code, 400)
        self.login("another")
        self.assertEqual(self.post("run", token=token).status_code, 403)
        self.assertEqual(self.post("plan", target="server", action="create", count=1).status_code, 409)
        g.pop("_login_user", None)
        self.assertEqual(self.app.test_client().post("/api/activity-tests/plan", json={}).status_code, 302)

    def test_browser_observations_fail_if_missing_and_never_move_server_files(self):
        token, path = self.plan("alert", "browser")
        self.assertFalse(self.post("run", token=token, events=[]).json["passed"])
        self.assertEqual(self.post("run", token=token, events=[dict(operation="modified", path="../a")]).status_code, 422)
        response = self.post("run", token=token, events=[
            dict(operation="modified", path=f"sample-{i}.txt") for i in range(3)])
        self.assertTrue(response.json["passed"])
        self.assertEqual(response.json["alert"]["model_version"], "browser-test-v1")
        self.assertEqual(response.json["email"], "disabled")
        self.assertFalse(path.exists())
        self.assertEqual(QuarantineItem.query.count(), 0)

    def test_account_notification_and_test_cooldown(self):
        self.app.config.update(RESPONSE_EMAIL_FROM="monitor@localhost.test", SMTP_SECURITY="starttls",
                               SMTP_HOST="localhost", SMTP_USERNAME="")
        db.session.get(User, self.owner).email_notifications_enabled = True
        db.session.commit()
        with patch("app.response.smtplib.SMTP") as smtp:
            for state in ("accepted_by_smtp", "suppressed"):
                token, _ = self.plan("alert")
                result = self.post("run", token=token)
                self.assertEqual(result.json["email"], state)
                self.assertTrue(result.json["passed"])
            send = smtp.return_value.__enter__.return_value.send_message
            send.assert_called_once()
            message = send.call_args.args[0]
            self.assertEqual(message["To"], "local@localhost.test")
            self.assertIn("Test activity", message["Subject"])
            self.assertIn("sample-0.txt", message.get_body().get_content())

    def test_browser_alert_returns_only_this_users_evidence(self):
        response = self.client.post("/api/browser-folder/events", json=dict(
            folder_id=self.watch, folder_name="Selected", events=[
                dict(operation="modified", event_id=str(uuid4()), path=f"doc-{i}") for i in range(3)]))
        self.assertTrue(response.json["alert_created"])
        trace = {s["signal"]: s["value"] for s in response.json["alert"]["rule_trace"]}
        self.assertEqual(trace["selected_folder_id"], self.watch)
        self.assertEqual(len(trace["affected_files"]), 3)
        self.assertEqual(QuarantineItem.query.count(), 0)

    def test_alternate_restore_guards_and_changed_destination(self):
        for folder in ("..", "C:\\temp", "a/b", "7", "a.b", None):
            with self.assertRaises(ValueError):
                self.monitor.validate_policy({**self.monitor.policy, "quarantine_folder": folder})
        (self.root / "doc.txt").write_text("original")
        alert = self.monitor._persist_alert("Burst", "test", "medium", 60, {"doc.txt"},
                                           file_activity=[dict(path="doc.txt", operations=["modified"])])
        response = self.client.post(f"/api/alerts/{alert['id']}/quarantine", json={"path": "doc.txt"})
        self.assertEqual(response.status_code, 200, response.json)
        item = response.json["item"]
        self.assertIn(self.vault / "Review", Path(item["quarantine_path"]).parents)
        self.monitor.policy["quarantine_folder"] = "Other"
        endpoint = f"/api/quarantine/{item['id']}/restore"
        self.assertEqual(self.client.post(endpoint, json=dict(folder="../other")).status_code, 422)
        (self.root / "doc.txt").write_text("new")
        self.assertEqual(self.client.post(endpoint).status_code, 422)
        self.assertEqual(self.client.post(endpoint, json=dict(folder="Recovered")).status_code, 200)
        self.assertEqual((self.root / "Recovered/doc.txt").read_text(), "original")
        self.assertEqual((self.root / "doc.txt").read_text(), "new")
