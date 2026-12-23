# RansomShield User Guide

RansomShield is a local Flask research prototype for directory activity monitoring and labeled CSV evaluation. Live monitoring uses explicit rolling file-change burst rules; it reports an activity anomaly, not a ransomware verdict. The temporal TCN + XGBoost detector was trained on synthetic sequences and is used only for offline telemetry CSV evaluation. Neither path is production endpoint protection.

## Download and set up on Windows

These steps assume Git and Python are installed. Run each command in PowerShell. The `.env` file and Firebase private key belong to each installation; they are intentionally not downloaded from Git.

```powershell
git clone https://github.com/vebgenix08/ransomware.git
cd ransomware
py -m venv .venv
.\.venv\Scripts\python.exe -m pip install --upgrade pip
.\.venv\Scripts\python.exe -m pip install -r requirements.txt
Copy-Item .env.example .env
.\.venv\Scripts\python.exe -c "import secrets; print(secrets.token_hex(32))"
```

Open `.env` in a text editor. Paste the generated random value after `SECRET_KEY=`. For a basic local run, leave `DATABASE_URL` blank (SQLite is created automatically), keep `AUTH_PROVIDER=local`, and leave SMTP/Firebase fields blank. Save the file. Never commit or share `.env`.

## Run and sign in

From the project folder in PowerShell:

```powershell
.\.venv\Scripts\python.exe run.py
```

The terminal prints the exact local URL and port when the server starts. Open the printed address (normally <http://127.0.0.1:5000>), create an account with an email you can access, and sign in. Keep the terminal open while using the app; press **Ctrl+C** there to stop it. In PowerShell, enter the command on one line with no backslash at the end. If the port was customized in `.env`, use the port shown in the terminal.

## Configure Firebase and email

Both services are optional for a local first run. Configure only the services you want, in the project-root `.env`, then restart the app.

- **Firebase sign-in:** follow [FIREBASE_SETUP_WALKTHROUGH.md](FIREBASE_SETUP_WALKTHROUGH.md). It explains creating a Firebase project, enabling Email/Password, filling the `FIREBASE_*` web settings, and securely configuring the Firebase Admin service-account file. Keep `AUTH_PROVIDER=local` until every Firebase step is complete; then set it to `firebase`. Never commit or send the Admin JSON key.
- **Email alerts:** configure `SMTP_HOST`, `SMTP_PORT`, `SMTP_SECURITY`, `SMTP_USERNAME`, `SMTP_PASSWORD`, and `RESPONSE_EMAIL_FROM`. For Gmail, use a Google App Password, not the normal account password. Alerts for signed-in users are sent to their account email; `RESPONSE_EMAIL_TO` is only a fallback. See [INTEGRATIONS_SETUP.md](INTEGRATIONS_SETUP.md) for the exact `.env` example and SMTP settings. Restart the app after saving changes.

An email is sent only when the application creates an alert and email notification is enabled for that account. An SMTP “sent” result means the mail server accepted the message; check Inbox and Spam to confirm arrival. Firebase Firestore, Firebase Storage, and Firebase Hosting are not needed for the current local app. Firebase Authentication does not replace the app's SQLite/PostgreSQL database.

## Use the dashboard

For click-by-click instructions on watching, quarantining, and restoring files in a browser-selected folder, see the [Selected-Folder Quarantine User Manual](SELECTED_FOLDER_USER_MANUAL.md).

- **Run the online benchmark:** select **Prepare benchmark on server**, wait for setup to finish, then select **Run online benchmark**. The app trains on the published SILRAD data and scores its separate test stream prequentially. On Render, set `SILRAD_DATA_DIR` to a persistent-disk path if you have one; otherwise prepare again after a redeploy that clears local files.
- **Set and preview live alert limits:** in **Monitor files**, stop the server monitor and set the rolling time window (5–300 seconds), deletion limit, modification limit, total-change limit, and minimum modified/deleted count for a mixed burst. **Replay saved activity (unlabeled)** estimates how many alert windows would fire from recent events; it cannot label real activity as benign or harmful. **Validate labeled synthetic scenarios** reports false alerts on hand-authored examples, including a legitimate batch-edit case. This synthetic result is not a real-world performance estimate. Then choose **Save settings**. Alerts show distinct file count separately from distinct path-operation types and list each tested threshold. The displayed burst intensity is a heuristic, not a probability. Alerts have a 60-second cooldown.
- **Configure the app-server folder:** set `MONITOR_TARGET_PATH` in the project-root `.env` file. The dashboard displays the configured folder as read-only; it cannot change it. Restart RansomShield after editing `.env`. The demo script reads the same `MONITOR_TARGET_PATH` value and does not prompt for a separate folder. Keep `MONITOR_POLICY_PATH` and `MONITOR_RUNTIME_SETTINGS_PATH` unchanged unless you intend to relocate those settings files.
- **Monitor the app server:** the default is `instance/monitor_target`. Server-folder quarantine is manual by default: choose **Quarantine file** beside an existing file listed in an alert. Automatic mode is optional and requires confirmation; it moves eligible files immediately when a server-folder alert triggers. Set the maximum files per alert, excluded extensions and excluded relative folders before enabling it. The default cap is 20 files per alert. Deleted files cannot be moved. Alerts record each moved, excluded, skipped, or failed file; restore moved files from **Email & history**. Test using a disposable folder first.
- **Quarantine a browser-selected folder file:** choose the folder in **Monitor files** and grant read/write access. First use **Choose quarantine folder** to select a separate folder outside the watched folder. When a selected-folder burst alert is recorded, choose **Move to quarantine** beside a created or modified file. The app verifies a copy under that destination before removing the source file. Select **Auto quarantine for selected folder** to move eligible changed files on new alerts. It is a tab session setting. A browser-page reload switches it off. The saved maximum and exclusions apply. Use **Restore file** under the folder monitor; existing files are never overwritten. The browser needs an open page and permission. It supports files up to 100 MB and keeps their contents local. Deleted files cannot be quarantined. Dataset results cannot be quarantined.
- **Try the six-step file activity walkthrough:** run `scripts/demo_folder_activity.bat`, then start the server-folder monitor and follow the prompts. The script uses `MONITOR_TARGET_PATH` from `.env` and runs six stages in its own `RS-G-*` folder: create files, modify a few, modify enough to reach the saved limit, create a second set, delete files, then create/modify/delete a mixed set. After each of the first five stages, review Recent activity and press Enter; the script waits out the configured alert window before continuing. It leaves the demo folder in place for review. Automatic quarantine may move modified demo files; restore them from Email & history if needed. Deleted demo files cannot be restored from quarantine. The random scenario uses the same short naming style with the `RS-R-*` prefix.
- **Choose a folder in the dashboard:** on Chrome or Edge over HTTPS (or localhost), select **Choose folder** to monitor a folder on the computer running your browser. The browser polls file names, sizes, and modification times and sends relative-path activity summaries to your account; it does not upload file contents. Monitoring runs only while the dashboard page remains open, can miss short-lived changes between scans, and supports folders with fewer than 5,000 files. The browser asks for read/write access so you can quarantine and restore files locally. Auto quarantine for selected folders is separate from the server-folder setting. Fresh selected-folder alerts continue during the email cooldown, with repeat notifications suppressed. The server-folder monitor above remains separate and watches only the host machine.
- **Brave on the local Windows PC** — Start the app with `run.py`, open <http://127.0.0.1:5000/dashboard#monitor> and click **Choose folder**. When the browser picker is unavailable, a separate window opens. Click **Browse** or paste the full path, then **Select folder**. Check the taskbar if the window is hidden. Keep this page open. Reselect the folder after a restart or page reload. For a hosted dashboard, use Chrome or Edge.
- **Windows agent on this computer** — Follow [local agent setup](WINDOWS_ENDPOINT_AGENT.md#run-on-the-same-windows-pc). This folder stays active with the browser closed. The agent has no **Test activity** target. In File Explorer, create a text file there, save a change and delete the file. Check **Monitor files → Recent activity → Source → Windows agent**.
- **Monitor another Windows computer:** use the [Windows endpoint-agent guide](WINDOWS_ENDPOINT_AGENT.md). The agent watches one chosen folder while its terminal runs and sends file actions and relative paths to the account configured on the server. It sends no file contents, keeps an offline queue, reports device check-ins, and can receive confirmed manual quarantine or restore requests while online. Quarantined file contents stay in the endpoint's local quarantine folder.
- **Review results:** the dashboard refreshes events, alerts, and runs automatically. Benchmark predictions can be downloaded as a CSV. Dataset analysis never moves local files.
- **Filter and export activity:** in **Recent activity**, filter by device, source, action, and time range, then choose **Export CSV**. Export respects the selected filters.
- **Check endpoint status:** in **Monitor files → Devices**, online means an agent checked in within 90 seconds. Quarantine and restore requests wait for an online device and require confirmation.
- **Review alerts:** filter by open/resolved state and severity. **Acknowledge** marks an alert reviewed; **Resolve** closes it. Failed email attempts can be retried, but an SMTP-accepted email cannot be resent from the dashboard. The account-level email toggle is on by default and its changes appear in the audit history.
- **Audit history:** the dashboard records sign-ins, email preference changes, monitoring start/stop, dataset analyses, incoming folder activity, and alert actions for the signed-in account. SMTP credentials remain in `.env` and are never displayed or stored in the account record.
- **Laptop transfer:** follow [TWO_LAPTOP_SETUP.md](TWO_LAPTOP_SETUP.md) to receive CSVs over SFTP. The receiver validates the transfer manifest and checksum before analysis.

### RansomShield Online Benchmark

The dashboard includes **Prepare benchmark on server** and **Run online benchmark** actions. The setup fetches the published SILRAD dataset at runtime and stores it under `SILRAD_DATA_DIR` (default `instance/silrad/`). It is not bundled in Git or the Docker image. You can also prepare it locally:

```powershell
.\.venv\Scripts\python.exe scripts\setup_silrad.py
```

The setup downloads the publisher's separate training and test CSVs. The primary benchmark uses an Adaptive Random Forest with ADWIN drift detectors on the publisher's five numeric SILRAD features. It chooses a recall-weighted F2 threshold using only the final 20% of the training file. Test evaluation is prequential: each event is predicted first, then its known SILRAD label updates the model for the next event. The report also includes a frozen-model diagnostic and a static hashed-text XGBoost comparison; these scores use different learning methods and should not be treated as a controlled head-to-head comparison. This offline dataset provides labels; the live endpoint does not have immediate verified labels, so this benchmark does not validate live detection. The implementation follows core SILRAD ideas but is not a bit-for-bit reproduction of the paper. The app provides aggregate results and row predictions without copying raw command lines or other Sysmon text into the database.

The source repository does not declare a redistribution license. The setup script keeps the data and derived models local under `instance/`; do not redistribute them without checking the publisher's terms. Sources: [SILRAD dataset](https://github.com/JamilIsp/SILRAD-dataset), [SILRAD paper](https://arxiv.org/abs/2501.01089).

### Dataset formats

The dashboard benchmark uses the published SILRAD Sysmon event CSVs. The setup script downloads separate train and test splits; arbitrary CSV uploads are not part of this benchmark workflow. Other legacy CSV API routes remain for compatibility but are not shown in the dashboard.

The bundled MLRan dataset is published research data. Its scores are specific to that dataset and inherit its sampling limitations. The TCN telemetry artifact is synthetic-trained and used only for offline CSV runs. No live endpoint detector here has been prospectively validated against real ransomware; burst alerts can still have false positives and misses.

## Test activity

1. Sign in and open **Monitor files**. For **Selected folder**, choose a temporary folder and grant read/write access. For **Server folder**, press **Start monitoring**. The button changes to **Stop monitoring**. Use one monitor per folder so another watcher cannot treat an exercise as ordinary activity.
2. For a selected folder, click **Choose quarantine folder** and select a separate folder before running **Complete** or **Quarantine**. Open **Test activity** from the matching card. Choose **Complete** to run all eleven steps or choose one action. Start with five files and one repeat.
3. Choose **Automatic** to wait 1 to 60 seconds between steps or **Manual** to select **Next step** yourself. Set 1 to 500 files and 1 to 100 repeats. **Pause**, **Resume** and **Stop test** act between steps. Keep the page open.
4. Select **Start test**. Each step prepares new samples in a unique `RS-Test-*` folder. Only the changes after the baseline scan count. Each step uses a separate scan window and the saved live rules. Other files never become test quarantine candidates.
5. Check the result rows. **Download CSV** before starting another run. **Clean up** removes remaining unchanged samples. Cleanup leaves edited samples and unexpected files in place. Closing the page loses the cleanup controls for that run. Review any leftover test folders manually.

| Action | What to expect |
| --- | --- |
| Create, Modify, Delete | One matching change per file |
| Rename, Move | A deletion at the old path and creation at the new path |
| Copy | A new file with the same content |
| Mixed | Creations, modifications and deletions across at least three samples |
| Random | A randomly selected operation per sample |
| Normal | Only creations, which do not satisfy the destructive-change condition |
| Alert | Enough edits to reach the smaller of the modification and total-change limits |
| Quarantine | Same alert test followed by a verified move and restore of one generated sample |
| Complete | All eleven actions in sequence |

Alert and Quarantine choose their own count. At least one of the two relevant limits must be 500 or lower. The Quarantine exercise explicitly moves a sample even when automatic moves are off. It never enables automatic moves for live files.

The application compares observed paths and alert decisions against the plan. A failed email attempt fails the step. Disabled email and cooldown suppression are reported separately. Successful exercises close their test alerts automatically. Find them under **Alerts** by choosing **Resolved** or **All**. Test notifications are limited to one per minute across both test targets. SMTP acceptance does not prove delivery. To check normal polling separately, make changes to disposable files outside the test directory and check **Alerts** and **Recent activity**.

### Quarantine locations

- **Server folder**. Stop monitoring, enter a name such as `Review` under **Server quarantine subfolder**, save the settings, then restart monitoring. Leave it blank to use the base location. The default base is `instance/quarantine`. To relocate it, set `QUARANTINE_PATH` in the project configuration and restart the app. Use a writable folder on the same drive outside the monitored tree. Restore outstanding items before changing the base path. Changing only the subfolder preserves access to earlier records.
- **Selected folder**. See [selected-folder quarantine](SELECTED_FOLDER_USER_MANUAL.md) for the destination picker and local restore options.

## Email notifications

Email is configured per installation in the local `.env` file. The repository does not include anyone's sender address, recipient, or password. Copy `.env.example` to `.env`, enter values for your email provider, and restart the Flask app and SFTP receiver after editing it.

For Gmail, set values like these in your local `.env`:

```dotenv
APP_NAME=RansomShield
SMTP_HOST=smtp.gmail.com
SMTP_PORT=587
SMTP_SECURITY=starttls
SMTP_USERNAME=your-gmail-address
SMTP_PASSWORD='your-16-character-app-password'
RESPONSE_EMAIL_FROM='RansomShield <your-gmail-address>'
# Optional fallback only for alerts without an account owner
RESPONSE_EMAIL_TO=
```

Use a Google App Password, not your Google account password. Alerts for signed-in users go to that account's email; `RESPONSE_EMAIL_TO` is only a fallback for alerts without an account owner. Email alerts are sent as readable plain text and distinguish offline CSV results from live folder activity. Dataset notices state that flagged records do not indicate an infected computer. A `sent` status means Gmail accepted the message; it does not prove inbox delivery or reading. Automated tests mock SMTP and do not send email.

For reusable per-installation email settings and the Firebase/hosting workflow, see [INTEGRATIONS_SETUP.md](INTEGRATIONS_SETUP.md). Firebase Authentication is optional; enable it only after entering that installation's web config and configuring trusted Firebase Admin credentials.

If you are new to Firebase, follow the [click-by-click Firebase setup guide](FIREBASE_SETUP_WALKTHROUGH.md). It starts with a no-billing staging project and Authentication only.

## Quarantine policy

Automatic quarantine is off until enabled in **Monitor files**. In automatic mode, eligible created or modified files are moved from the folder configured by `MONITOR_TARGET_PATH` in `.env` to the separate quarantine folder, subject to the saved file limit, extension exclusions and folder exclusions. Each move records a SHA-256 hash. The alert and response history show affected paths and why a file was skipped. Use **Restore** in **Email & history** if the hash matches and the original path is clear. Use **Restore to subfolder** to place the file in a named subfolder inside the monitored root. Browser-selected folder quarantine defaults to manual and has a separate opt-in switch for each session. Dataset alerts never move files. The saved monitor policy is stored locally in `instance/monitor_policy.json`. The app writes its effective policy and quarantine mode to `instance/monitor_runtime.json`; the PowerShell demo reads this snapshot for policy settings while taking its watched path directly from `.env`. Email state **Accepted by SMTP** means only that the SMTP server accepted the message; inbox delivery needs a provider delivery event and is otherwise unconfirmed. Attempts, timestamps, message IDs, and safe failure reasons are recorded on the alert.

## Install as a PWA

Run locally at `http://127.0.0.1:5000` or serve over HTTPS, then use the browser's **Install RansomShield** prompt or its install menu. The service worker caches static interface assets and an offline page. It never caches the authenticated dashboard, API responses, uploaded datasets, or incident evidence. Offline mode does not expose cached account data.

## Test the application

Run the automated suite from the project directory:

```powershell
.\.venv\Scripts\python.exe -m unittest discover -s tests -v
```

The suite checks authentication, schema validation, model inference, incident ownership, notification outcomes with mocks, quarantine and restore behavior, SFTP integrity handling, and PWA routes. It does not test real Gmail delivery or a physical two-laptop transfer.

To check Gmail delivery manually, run the RansomShield Online Benchmark from the signed-in dashboard. If it creates a suspicious incident, check the incident's email status and then the inbox for the signed-in account. A successful SMTP status is not a delivery receipt.

## Project folders

- `app/` Flask routes, models, dashboard, detector, PWA assets, and response logic
- `app/artifacts/` frozen model artifacts
- `data/mlran/` published MLRan data and dataset metadata
- `instance/` local database, monitor target, SILRAD files/model, received data, quarantine, and run reports; ignored by Git
- `scripts/` training, evaluation, and SFTP sender/receiver utilities
- `tests/` isolated automated tests

## Documentation

- This guide: dashboard use, setup details, and current limits.
- [INTEGRATIONS_SETUP.md](INTEGRATIONS_SETUP.md): per-installation environment settings and hosting notes.
- [FIREBASE_SETUP_WALKTHROUGH.md](FIREBASE_SETUP_WALKTHROUGH.md): Firebase Authentication setup.
- [TWO_LAPTOP_SETUP.md](TWO_LAPTOP_SETUP.md): transfer a dataset between Windows devices.

The project presentation and research paper are retained as academic deliverables. Their historical methodology and results may not describe the current implementation; use this README for current application behavior.

## Optional project tools

The Windows endpoint agent has its own small dependency file at `scripts/requirements-agent.txt` so a second computer does not need the full server stack. The presentation generator uses `requirements-presentation.txt`; neither optional file is needed for normal app setup.

## Known limits

This is a research prototype. Live alerts are conservative rolling file-change rules and can still produce false positives or miss activity. Filesystem monitoring does not provide process attribution or content-based encryption confirmation. No live endpoint tests or physical laptop transfer have been verified. Do not rely on it to protect production data or replace endpoint security software.
