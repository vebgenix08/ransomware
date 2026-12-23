"""Authenticated, isolated filesystem exercises using the live burst evaluator."""
from datetime import datetime, timedelta, timezone
from pathlib import Path
from secrets import choice, token_hex
from uuid import uuid4

from flask import Blueprint, current_app, jsonify, request
from flask_login import current_user, login_required
from itsdangerous import BadData, URLSafeTimedSerializer

from .burst_rules import OPERATIONS, burst_details, evaluate_burst
from .extensions import db
from .models import Alert, MonitoringEvent
from .monitor import take_snapshot
from .response import quarantine_alert_file, restore_quarantine

activity_tests = Blueprint("activity_tests", __name__, url_prefix="/api/activity-tests")
ACTIONS = ("create", "modify", "delete", "rename", "copy", "move")


def plan_step(action, count, policy):
    if type(count) is not int or not 1 <= count <= 500:
        raise ValueError("Choose between 1 and 500 files.")
    if action in ACTIONS:
        return [action] * count
    if action == "normal":
        return ["create"] * count
    if action == "mixed":
        return [ACTIONS[i % 3] for i in range(max(3, count))]
    if action == "random":
        return [choice(ACTIONS) for _ in range(count)]
    if action in ("alert", "quarantine"):
        size = min(policy["modify_threshold"], policy["mixed_threshold"])
        if size > 500:
            raise ValueError("Save a modification or total change limit of 500 or less for this exercise.")
        return ["modify"] * size
    raise ValueError("Unknown test action.")


def samples(plan):
    for i, action in enumerate(plan["actions"]):
        name = f"sample-{i}.txt"
        target = {"rename": f"renamed-{i}.txt", "copy": f"copy-{i}.txt",
                  "move": f"moved/{name}"}.get(action)
        yield action, name, target


def expected_paths(plan):
    paths = {key: set() for key in OPERATIONS}
    for action, name, target in samples(plan):
        if action == "create":
            paths["created"].add(name)
        if action == "modify":
            paths["modified"].add(name)
        if action in ("delete", "rename", "move"):
            paths["deleted"].add(name)
        if target:
            paths["created"].add(target)
    return paths


def payload(plan, name):
    return f"RansomShield {plan['folder']} {name}\n".encode()


def verify(path, data):
    if (path.is_symlink() or path.resolve() != path or not path.is_file()
            or path.stat().st_nlink != 1 or path.stat().st_size != len(data) or path.read_bytes() != data):
        raise ValueError("A sample was replaced or edited. It was left untouched.")


def write_new(path, data):
    with path.open("xb") as stream:
        stream.write(data)


def server_step(monitor, plan, cleanup=False, watch=None):
    base = monitor.target_path
    if watch:
        from .local_folders import validate_root
        base = validate_root(watch["root"])
    root = base / plan["folder"]
    if not cleanup:
        root.mkdir()
    elif not root.exists():
        return
    if root.is_symlink() or root.resolve() != root or (root / "moved").resolve() != root / "moved":
        raise ValueError("Cannot use a linked test folder.")
    names = [p for _, name, target in samples(plan) for p in (name, target) if p]
    # On Windows, Watchdog may label a removed directory as a deleted file.
    if not watch:
        monitor.register_samples([root.name, f"{root.name}/moved", *(f"{root.name}/{name}" for name in names)])
    if cleanup:
        for action, name, target in samples(plan):
            data = payload(plan, name)
            for path in (root / name, root / target if target else None):
                if path and path.exists():
                    verify(path, data + b"edited\n" if action == "modify" and path.stat().st_size != len(data) else data)
                    path.unlink()
        if (root / "moved").exists():
            (root / "moved").rmdir()
        root.rmdir()  # Never recursively delete an unexpected file.
        return

    if "move" in plan["actions"]:
        (root / "moved").mkdir()
    for action, name, _ in samples(plan):
        if action != "create":
            write_new(root / name, payload(plan, name))
    before = take_snapshot(root)
    for action, name, target in samples(plan):
        path = root / name
        data = payload(plan, name)
        if action == "create":
            write_new(path, data)
            continue
        verify(path, data)
        if action == "modify":
            with path.open("ab") as stream:
                stream.write(b"edited\n")
        elif action == "delete":
            path.unlink()
        elif action == "copy":
            write_new(root / target, path.read_bytes())
        else:
            destination = root / target
            if destination.resolve() != destination or destination.exists():
                raise ValueError("The sample destination is occupied.")
            path.rename(destination)
    return dict(zip(OPERATIONS, monitor.diff_snapshots(before, take_snapshot(root))))


def report(monitor, plan, paths, watch=None):
    expected = expected_paths(plan)
    evaluation = evaluate_burst(paths, monitor.policy)
    predicted_counts = {op: len(group) for op, group in expected.items()}
    policy = monitor.policy
    predicted = (predicted_counts["deleted"] >= policy["delete_threshold"]
                 or predicted_counts["modified"] >= policy["modify_threshold"]
                 or (sum(predicted_counts.values()) >= policy["mixed_threshold"]
                     and predicted_counts["deleted"] + predicted_counts["modified"] >= policy["mixed_destructive_minimum"]))
    counts = evaluation["operation_counts"]
    source = plan["target"]
    label = f"Test activity ({source}): {plan['action']}"
    files = [{"operation": op, "path": f"{plan['folder']}/{path}"}
             for op in OPERATIONS for path in sorted(paths[op])]
    db.session.add(MonitoringEvent(user_id=current_user.id, source=f"{source}-test",
                                  event_id=str(uuid4()), event_type="file_activity",
                                  details=burst_details(evaluation, label), file_activity=files,
                                  risk_score=evaluation["score"]))
    db.session.commit()
    alert = None
    if evaluation["triggered"]:
        # Keep test alerts out of the production cooldown and never feed a
        # browser-supplied filename into a server filesystem operation.
        recent = Alert.query.filter(Alert.user_id == current_user.id,
                                    Alert.model_version.in_(("server-test-v1", "browser-test-v1")),
                                    Alert.created_at >= datetime.now(timezone.utc) - timedelta(seconds=60)).first()
        evidence = [{"path": f["path"], "operations": [f["operation"]]} for f in files]
        alert = monitor._persist_alert(
            label, burst_details(evaluation, label) + " Controlled exercise with generated files.",
            "medium", max(60, evaluation["score"]), {f["path"] for f in files},
            model_version=f"{source}-test-v1", owner_id=current_user.id, file_activity=evidence,
            extra_rule_trace=[{"signal": "rule_evaluation", "value": evaluation},
                              {"signal": "selected_folder_id", "value": plan["watch"]}],
            notify=recent is None)
    email = alert["response"]["notifications"].get("email") if alert else "none"
    result = dict(ok=True, counts=counts, expected_counts=predicted_counts,
                  expected=predicted, alert=alert, email=email, moved=0, restored=0,
                  passed=paths == expected and bool(alert) == predicted and email != "failed")
    if plan["action"] == "quarantine" and source == "server" and alert and paths == expected:
        name = "sample-0.txt"
        relative = f"{plan['folder']}/{name}"
        data = payload(plan, name) + b"edited\n"
        verify(monitor.target_path / relative, data)
        item = quarantine_alert_file(current_app, db.session.get(Alert, alert["id"]),
                                     monitor.target_path, relative, sample=True)
        verify(Path(item.quarantine_path), data)
        result["moved"] = 1
        restore_quarantine(current_app, item, monitor.target_path)
        verify(monitor.target_path / relative, data)
        result["restored"] = 1
    if watch and plan["action"] == "quarantine" and alert and paths == expected:
        from .local_folders import contain, restore
        name = "sample-0.txt"
        relative = f"{plan['folder']}/{name}"
        data = payload(plan, name) + b"edited\n"
        file = watch["root"] / relative
        verify(file, data)
        info = file.stat()
        watch["files"][relative] = f"{info.st_size}:{info.st_mtime_ns}"
        record = db.session.get(Alert, alert["id"])
        item = contain(watch, record, relative)
        restore(watch, item)
        verify(file, data)
        result.update(moved=1, restored=1)
    if alert and result["passed"] and (plan["action"] != "quarantine" or result["restored"]):
        # Exercise alerts remain available under Resolved and All, without
        # hiding open incidents from the dashboard's limited live feed.
        record = db.session.get(Alert, alert["id"])
        record.acknowledged = True
        record.resolved_at = datetime.now(timezone.utc)
        db.session.commit()
        result["alert"] = record.to_dict()
    return jsonify(result)


@activity_tests.post("/<operation>")
@login_required
def exercise(operation):
    body = request.get_json(silent=True)
    if not isinstance(body, dict):
        return jsonify(message="Provide test settings."), 400
    monitor = current_app.extensions["monitoring_service"]
    signer = URLSafeTimedSerializer(current_app.secret_key, salt="activity-tests-v1")
    try:
        if operation == "plan":
            target = body.get("target")
            if target not in ("browser", "server"):
                raise ValueError("Choose a monitored folder.")
            watch = body.get("watch", "")
            if not isinstance(watch, str) or len(watch) > 64 or (target == "browser" and not watch):
                raise ValueError("Choose a folder first.")
            native = target == "browser" and body.get("native") is True
            action = body.get("action")
            if native:
                from .local_folders import separate_destination, watch_for
                selection = watch_for(watch)
                if action == "quarantine":
                    separate_destination(selection["root"], selection["parent"])
            plan = dict(native=native, owner=current_user.id, target=target, watch=watch, action=action,
                        actions=plan_step(action, body.get("count"), monitor.policy),
                        folder="RS-Test-" + token_hex(12))
        else:
            if not isinstance(body.get("token"), str) or len(body["token"]) > 8192:
                raise ValueError("Missing test identifier.")
            plan = signer.loads(body["token"], max_age=86400)
            if plan["owner"] != current_user.id:
                return jsonify(message="This test belongs to another account."), 403
        server = plan["target"] == "server"
        if server and ((monitor.is_running and not monitor.owned_by(current_user.id))
                       or (not monitor.is_running and operation != "cleanup")):
            return jsonify(message="Start server monitoring with this account first."), 409
        if operation == "plan":
            return jsonify(plan=plan, token=signer.dumps(plan))
        if plan.get("native") and operation in ("run", "cleanup"):
            from .local_folders import separate_destination, watch_for
            watch = watch_for(plan["watch"])
            with watch["lock"]:
                if operation == "run" and plan["action"] == "quarantine":
                    separate_destination(watch["root"], watch["parent"])
                paths = server_step(monitor, plan, cleanup=operation == "cleanup", watch=watch)
                if operation == "cleanup":
                    return jsonify(ok=True)
                return report(monitor, plan, paths, watch)
        if operation == "cleanup" and server:
            server_step(monitor, plan, cleanup=True)
            return jsonify(ok=True)
        if operation != "run":
            raise ValueError("Unknown test operation.")
        if server:
            paths = server_step(monitor, plan)
        else:
            events = body.get("events")
            if not isinstance(events, list) or len(events) > 1000:
                raise ValueError("Invalid browser observations.")
            paths = {key: set() for key in OPERATIONS}
            allowed = {p for _, name, target in samples(plan) for p in (name, target) if p}
            for event in events:
                if (not isinstance(event, dict) or event.get("operation") not in OPERATIONS
                        or not isinstance(event.get("path"), str) or event["path"] not in allowed):
                    raise ValueError("Unexpected sample path or action.")
                paths[event["operation"]].add(event["path"])
        return report(monitor, plan, paths)
    except BadData:
        return jsonify(message="Invalid or expired test identifier."), 400
    except (OSError, ValueError) as exc:
        return jsonify(message=str(exc)), 422
