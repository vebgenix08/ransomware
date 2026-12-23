"""Windows fallback for browsers that do not implement showDirectoryPicker."""
import hashlib
import json
import os
import secrets
import subprocess
import sys
from pathlib import Path
from threading import Lock
from time import monotonic
from urllib.parse import urlsplit
from uuid import uuid4

from flask import Blueprint, current_app, jsonify, request, session
from flask_login import current_user, login_required

from .audit import record_audit
from .extensions import db
from .models import Alert, AuditLog

local_folders = Blueprint("local_folders", __name__, url_prefix="/api/local-folder")
_dialog = Lock()
_registry = Lock()
VAULT = "RansomShield Windows Quarantine"
VAULT_NAMES = {VAULT.casefold(), "ransomshield quarantine"}


def local_access():
    return (current_app.config.get("LOCAL_WINDOWS_PICKER") and sys.platform == "win32"
            and request.remote_addr in {"127.0.0.1", "::1"}
            and urlsplit(request.host_url).hostname in {"localhost", "127.0.0.1", "::1"}
            and request.headers.get("Origin") == request.host_url.rstrip("/")
            and request.headers.get("Sec-Fetch-Site", "same-origin") == "same-origin"
            and not any(k in request.headers for k in ("Forwarded", "X-Forwarded-For", "X-Forwarded-Host")))


def choose_directory(title):
    # Isolate Tk's GUI event loop from the Flask request threads.
    if not _dialog.acquire(blocking=False):
        raise ValueError("A Windows picker is already open. Check the taskbar.")
    try:
        result = subprocess.run(
            [sys.executable, str(Path(__file__).with_name("windows_picker.py")), title, str(Path.home())],
            capture_output=True, text=True, timeout=180, check=True,
            creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0))
        return json.loads(result.stdout)
    except (OSError, subprocess.SubprocessError, ValueError) as exc:
        raise ValueError("Windows could not open the picker or it timed out. Run the app on your desktop and try again.") from exc
    finally:
        _dialog.release()


def linked(path):
    return path.is_symlink() or bool(getattr(path.lstat(), "st_file_attributes", 0) & 0x400)


def validate_root(path):
    root = Path(path)
    if (not root.is_absolute() or root == Path(root.anchor) or str(root).startswith("\\\\")
            or not root.is_dir() or linked(root) or root.resolve(strict=True) != root):
        raise ValueError("Choose an existing local data folder, outside drive roots and links.")
    app = current_app
    project = Path(app.root_path).parent.resolve()
    if any(part.casefold() in VAULT_NAMES for part in root.parts):
        raise ValueError("Choose a data folder outside quarantine.")
    if root == project or root in project.parents or root == Path.home() or root == Path(app.instance_path):
        raise ValueError("Choose a smaller data folder outside the application files.")
    for area in (app.config["QUARANTINE_PATH"], app.config["MONITOR_TARGET_PATH"],
                 app.config.get("LOCAL_AGENT_FOLDER"), Path(app.instance_path) / "secrets",
                 app.root_path, project / ".git", project / ".venv"):
        if not area:
            continue
        other = (project / area).resolve()
        if root == other or root in other.parents or other in root.parents:
            raise ValueError("Select a separate folder outside the server, agent and application data folders.")
    return root


def snapshot(root):
    validate_root(root)
    result = {}
    pending = [root]
    while pending:
        directory = pending.pop()
        if linked(directory) or directory.resolve(strict=True) != directory:
            raise ValueError("Folder changed during the scan. Select it again.")
        for path in directory.iterdir():
            try:
                if linked(path) or (directory == root and path.name.casefold() in VAULT_NAMES):
                    continue
                if path.is_dir():
                    pending.append(path)
                elif path.is_file():
                    info = path.stat()
                    result[path.relative_to(root).as_posix()] = f"{info.st_size}:{info.st_mtime_ns}"
                    if len(result) >= 5000:
                        raise ValueError("Choose a folder with fewer than 5,000 files.")
            except FileNotFoundError:
                continue
    return result


def watch_for(key):
    if not local_access() or not isinstance(key, str):
        raise ValueError("Use the signed-in dashboard on this Windows computer.")
    with _registry:
        watches = current_app.extensions.setdefault("windows_watches", {})
        now = monotonic()
        for old in [k for k, w in watches.items() if now - w["seen"] > 900]:
            del watches[old]
        watch = watches.get(key)
        if (not watch or watch["owner"] != current_user.id
                or watch["session"] != session.get("picker_session")):
            raise ValueError("Folder selection expired. Choose the folder again.")
        watch["seen"] = now
        return watch


def separate_destination(root, parent):
    if not parent or parent.is_relative_to(root) or root.is_relative_to(parent):
        raise ValueError("Choose a separate quarantine folder outside the monitored folder.")


def vault_info(watch):
    root = validate_root(watch["root"])
    # Older versions stored files inside the watched folder. Allow recovery only.
    parent = validate_root(watch["parent"] or root)
    vault = parent / VAULT
    if vault.is_symlink() or (vault.exists() and (linked(vault) or not vault.is_dir())):
        raise ValueError("The quarantine directory cannot be a link or file.")
    scope = hashlib.sha256(f"{current_user.id}:{root}:{parent}".encode()).hexdigest()
    if vault.exists() and (vault / scope).exists() and linked(vault / scope):
        raise ValueError("The quarantine folder cannot contain links.")
    return vault, scope


def history(watch):
    _, scope = vault_info(watch)
    rows = AuditLog.query.filter_by(user_id=current_user.id).filter(
        AuditLog.action.in_(("local_file_quarantined", "local_file_restored"))).order_by(AuditLog.id).all()
    records = {}
    for row in rows:
        if row.details.get("scope") == scope:
            records[row.details["item"]["id"]] = row.details["item"]
    return list(records.values())


def contain(watch, alert, path):
    from scripts.windows_endpoint_agent import execute_endpoint_command, safe_relative_path
    safe_relative_path(path)
    separate_destination(watch["root"], watch["parent"])
    vault, scope = vault_info(watch)
    source = watch["root"] / path
    if path not in watch["files"] or source.resolve(strict=True) != source:
        raise ValueError("Choose a file observed in this watch.")
    info = source.stat()
    if watch["files"][path] != f"{info.st_size}:{info.st_mtime_ns}" or info.st_size > 100 * 1024**2:
        raise ValueError("File has changed since the scan or exceeds 100 MB.")
    uid = str(uuid4())
    result = execute_endpoint_command({"command_id": uid, "action": "quarantine", "payload": {"path": path}},
                                      watch["root"], vault, scope)
    item = dict(id=uid, alert_id=alert.id, original_path=path, quarantine_path=result["quarantine_key"],
                size_bytes=result["size_bytes"], sha256=result["sha256"], status="quarantined")
    watch["files"].pop(path, None)
    watch["changed"].discard(path)
    record_audit("local_file_quarantined", scope=scope, item=item)
    db.session.commit()
    return item


def restore(watch, item, alternate=None):
    from scripts.windows_endpoint_agent import execute_endpoint_command
    from datetime import datetime, timezone
    vault, scope = vault_info(watch)
    target = alternate or watch["root"]
    name = Path(item["original_path"]).name if alternate else item["original_path"]
    execute_endpoint_command({"command_id": str(uuid4()), "action": "restore", "payload": {
        "path": name, "quarantine_command_id": item["id"], "quarantine_key": item["quarantine_path"],
        "expected_sha256": item["sha256"], "expected_size_bytes": item["size_bytes"]}},
        target, vault, scope)
    restored = dict(item, status="restored", restored_at=datetime.now(timezone.utc).isoformat())
    record_audit("local_file_restored", scope=scope, item=restored)
    db.session.commit()
    return restored


@local_folders.post("/<operation>")
@login_required
def handle(operation):
    if not local_access():
        return jsonify(message="The Windows picker requires the local Windows app. Use Chrome or Edge for this connection."), 403
    body = request.get_json(silent=True)
    if not isinstance(body, dict):
        return jsonify(message="Invalid folder request."), 400
    try:
        if operation == "choose":
            selection = choose_directory("RansomShield - Choose a folder to monitor")
            if not selection:
                return jsonify(cancelled=True)
            root = validate_root(selection)
            key = str(uuid4())
            watch = dict(root=root, parent=None, owner=current_user.id, seen=monotonic(), lock=Lock(), changed=set(),
                         session=session.setdefault("picker_session", secrets.token_hex(24)), files=snapshot(root))
            records = history(watch)
            with _registry:
                watches = current_app.extensions.setdefault("windows_watches", {})
                for old in [k for k, w in watches.items() if monotonic() - w["seen"] > 900]:
                    del watches[old]
                if len(watches) >= 20:
                    raise ValueError("Stop an existing watch before choosing another folder.")
                watches[key] = watch
            return jsonify(watch=key, name=root.name, location=str(root), vault=VAULT, files=watch["files"], records=records)
        key = body.get("watch")
        watch = watch_for(key)
        with watch["lock"]:
            if operation == "stop":
                with _registry:
                    current_app.extensions["windows_watches"].pop(key, None)
                return jsonify(ok=True)
            if operation == "scan":
                latest = snapshot(watch["root"])
                for name, metadata in latest.items():
                    if watch["files"].get(name) != metadata:
                        watch["changed"].add(name)
                watch["changed"].intersection_update(latest)
                watch["files"] = latest
                return jsonify(files=latest)
            if operation == "destination":
                target = None
                if not body.get("reset"):
                    selection = choose_directory("RansomShield - Choose a separate quarantine destination")
                    if not selection:
                        return jsonify(cancelled=True)
                    target = validate_root(selection)
                    separate_destination(watch["root"], target)
                records = history({**watch, "parent": target})
                watch["parent"] = target
                return jsonify(name=target.name if target else None, location=str(target) if target else None, records=records)
            if operation == "quarantine":
                alert = db.session.get(Alert, body["alert"]) if type(body.get("alert")) is int else None
                if (not alert or alert.user_id != current_user.id or alert.resolved_at
                        or alert.model_version != "browser-folder-burst-v1"):
                    raise ValueError("Choose an open selected-folder alert.")
                trace = {entry["signal"]: entry["value"] for entry in alert.rule_trace}
                path = body.get("path")
                if (trace.get("selected_folder_id") != key or not isinstance(path, str)
                        or path not in watch["changed"]
                        or not any(f["path"] == path and "deleted" not in f["operations"]
                                   for f in trace.get("affected_files", []))):
                    raise ValueError("Only a file from this watch and alert can be moved.")
                return jsonify(item=contain(watch, alert, path))
            if operation == "restore":
                item = next((r for r in history(watch) if r["id"] == body.get("id") and r["status"] == "quarantined"), None)
                if not item:
                    raise ValueError("Choose an existing quarantine record.")
                target = None
                if body.get("alternate"):
                    selection = choose_directory("RansomShield - Choose restore destination")
                    if not selection:
                        return jsonify(cancelled=True)
                    target = validate_root(selection)
                    if target.is_relative_to(vault_info(watch)[0]):
                        raise ValueError("Choose a folder outside quarantine.")
                restored = restore(watch, item, target)
                if not target:
                    name = item["original_path"]
                    info = (watch["root"] / name).stat()
                    watch["files"][name] = f"{info.st_size}:{info.st_mtime_ns}"
                return jsonify(item=restored, files=watch["files"])
        raise ValueError("Unknown folder operation.")
    except (OSError, ValueError) as exc:
        return jsonify(message=str(exc)), 422
