"""Launch the endpoint agent on the same machine as the local RansomShield app."""
import os
import sys
from pathlib import Path

from dotenv import dotenv_values

from windows_endpoint_agent import main

ROOT = Path(__file__).resolve().parent.parent


def start():
    config = dotenv_values(ROOT / ".env", interpolate=False)
    token = config.get("AGENT_API_TOKEN")
    if not token or not config.get("AGENT_OWNER_EMAIL"):
        raise SystemExit("Set AGENT_API_TOKEN and AGENT_OWNER_EMAIL in .env, then restart the app.")
    port = 5000 if config.get("FLASK_DEBUG", "").lower() == "true" else int(config.get("PORT") or 5000)
    folder = ROOT / (config.get("LOCAL_AGENT_FOLDER") or "instance/windows-agent")
    if folder == ROOT / "instance/windows-agent":
        folder.mkdir(parents=True, exist_ok=True)
    monitored = ROOT / (config.get("MONITOR_TARGET_PATH") or "instance/monitor_target")
    vault = ROOT / (config.get("QUARANTINE_PATH") or "instance/quarantine")
    for other in (monitored.resolve(), vault.resolve()):
        if folder.resolve().is_relative_to(other) or other.is_relative_to(folder.resolve()):
            raise SystemExit("Use an agent folder separate from server monitoring and quarantine.")
    if not folder.is_dir():
        raise SystemExit(f"Create the local agent folder first: {folder}")
    # This shortcut never takes a remote URL or places a token in command arguments.
    os.environ["RANSHIELD_AGENT_TOKEN"] = token
    sys.argv = [__file__, "--server", f"http://127.0.0.1:{port}", "--agent", "Local-Windows",
                "--folder", str(folder), "--queue-path", str(ROOT / "instance" / "local-agent.sqlite3")]
    return main()


if __name__ == "__main__":
    raise SystemExit(start())
