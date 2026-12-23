// Only the selected-folder branch handles local file contents.
function folderChanges(previous, current) {
    const changes = [];
    for (const [path, metadata] of current) {
        if (!previous.has(path)) changes.push({operation: 'created', path});
        else if (previous.get(path) !== metadata) changes.push({operation: 'modified', path});
    }
    for (const path of previous.keys()) if (!current.has(path)) changes.push({operation: 'deleted', path});
    return changes;
}

async function missingEntry(root, name) {
    try { await root.getFileHandle(name); return false; }
    catch (error) { if (error.name === 'NotFoundError') return true; throw error; }
}

async function writeSample(root, name, text, previous = null) {
    if (previous === null && !await missingEntry(root, name)) throw new Error('A sample path is occupied.');
    const handle = await root.getFileHandle(name, {create: previous === null});
    if (previous !== null) await verifySample(handle, previous);
    const writer = await handle.createWritable();
    await writer.write(text);
    await writer.close();
}

async function verifySample(handle, expected) {
    const file = await handle.getFile();
    if (file.size !== expected.length || await file.text() !== expected)
        throw new Error('A sample was edited or replaced. It was left untouched.');
}

function sampleInfo(plan, i) {
    const name = 'sample-' + i + '.txt';
    const action = plan.actions[i];
    const target = action === 'copy' ? 'copy-' + i + '.txt' :
        action === 'rename' ? 'renamed-' + i + '.txt' : action === 'move' ? name : null;
    const text = 'RansomShield ' + plan.folder + ' ' + name + '\n';
    return {name, action, target, text};
}

async function browserStep(app, plan, clean = false) {
    const root = app.folderHandle;
    if (!root || plan.watch !== app.folderId) throw new Error('The selected folder has changed.');
    let dir;
    try { dir = await root.getDirectoryHandle(plan.folder); }
    catch (error) { if (error.name !== 'NotFoundError') throw error; }
    if (!clean && dir) throw new Error('The test directory is already in use.');
    if (clean && !dir) return;
    if (!dir) dir = await root.getDirectoryHandle(plan.folder, {create: true});
    let moved;
    if (plan.actions.includes('move')) {
        try { moved = await dir.getDirectoryHandle('moved', {create: !clean}); }
        catch (error) { if (error.name !== 'NotFoundError') throw error; }
    }
    for (let i = 0; i < plan.actions.length; i++) {
        const {name, action, target, text} = sampleInfo(plan, i);
        if (clean) {
            const dest = action === 'move' ? moved : dir;
            for (const [parent, file] of [[dir, name], [dest, target]]) {
                if (!parent || !file || await missingEntry(parent, file)) continue;
                const handle = await parent.getFileHandle(file);
                const edited = action === 'modify' && (await handle.getFile()).size !== text.length;
                await verifySample(handle, edited ? text + 'edited\n' : text);
                await parent.removeEntry(file);
            }
        } else if (action !== 'create') await writeSample(dir, name, text);
    }
    if (clean) {
        if (moved) await dir.removeEntry('moved');
        await root.removeEntry(plan.folder);
        return;
    }
    const before = await app.scanFolder(dir);
    for (let i = 0; i < plan.actions.length; i++) {
        const {name, action, target, text} = sampleInfo(plan, i);
        if (action === 'create') await writeSample(dir, name, text);
        else if (action === 'modify') await writeSample(dir, name, text + 'edited\n', text);
        else {
            const handle = await dir.getFileHandle(name);
            await verifySample(handle, text);
            if (target) {
                const dest = action === 'move' ? moved : dir;
                await writeSample(dest, target, await (await handle.getFile()).text());
                await verifySample(await dest.getFileHandle(target), text);
            }
            if (action !== 'copy') {
                await verifySample(handle, text);
                await dir.removeEntry(name);
            }
        }
    }
    const after = await app.scanFolder(dir);
    return folderChanges(before, after);
}

function activityTests() {
    const scenarios = ['create','modify','delete','rename','copy','move','mixed','random','normal','alert','quarantine'];
    const sleep = ms => new Promise(resolve => setTimeout(resolve, ms));
    const samples = new Set();
    const pendingChanges = new Map();
    return {
        scenarios,
        exercise: {target:'browser', action:'complete', count:5, interval:2, repeats:1, mode:'automatic'},
        testBusy:false, paused:false, stopping:false, testMessage:'', testRows:[], pendingSamples:[],
        testStep:0, testTotal:0, monitorPending:'', browserVaultParent:null, browserAuto:false,
        autoBusy:false, autoResult:'',
        async toggleServer() {
            if (this.monitorPending) return;
            const stop = this.status.running;
            this.monitorPending = stop ? 'Stopping…' : 'Starting…';
            try {
                const result = await (stop ? this.stopMonitor() : this.startMonitor());
                if (result?.status) Object.assign(this.status, result.status);
            } finally { this.monitorPending = ''; }
        },
        vaultLabel() {
            const parent = this.browserVaultParent;
            if (!parent) return 'Not selected';
            return parent.location ? parent.location + '\\' + this.browserQuarantineDirectory
                : parent.name + ' / ' + this.browserQuarantineDirectory;
        },
        needsTestVault() {
            return this.exercise.target === 'browser' && this.folderWatching && !this.browserVaultParent
                && ['complete','quarantine'].includes(this.exercise.action);
        },
        async chooseVault(reset = false) {
            if (!this.folderWatching || this.folderBusy || this.autoBusy || this.testBusy || this.folderChecking) return;
            const old = this.browserVaultParent, records = this.folderQuarantineRecords;
            this.folderBusy = true;
            try {
                if (this.nativeWatch) {
                    await this.pauseFolderPolling();
                    const result = await this.windowsRequest('destination', {reset});
                    if (!result.cancelled) {
                        this.browserVaultParent = reset ? null : {name: result.name, location: result.location};
                        this.folderQuarantineRecords = result.records;
                        this.resetBrowserAuto();
                        this.folderMessage = reset ? 'Destination cleared. Existing files stay in their previous location.' : 'Quarantine destination set. Reopen the same destination to see its history.';
                        this.folderMessageType = 'info';
                    }
                    return;
                }
                const parent = reset ? null : await window.showDirectoryPicker({mode:'readwrite'});
                if (parent && (await parent.isSameEntry(this.folderHandle) || await parent.resolve(this.folderHandle)
                        || await this.folderHandle.resolve(parent) || ['ransomshield quarantine','ransomshield windows quarantine'].includes(parent.name.toLowerCase())))
                    throw new Error('Choose a separate folder outside the watched folder.');
                await this.pauseFolderPolling();
                this.browserVaultParent = parent;
                await this.loadBrowserQuarantineRecords(parent || this.folderHandle);
                this.resetBrowserAuto();
                this.folderMessageType = 'info';
                this.folderMessage = reset ? 'Destination cleared. Existing files stay in their previous location.' : 'Quarantine destination set. Reopen the same destination to see its history.';
            } catch (error) {
                this.browserVaultParent = old;
                this.folderQuarantineRecords = records;
                if (error.name !== 'AbortError') {
                    this.folderMessage = error.message;
                    this.folderMessageType = 'error';
                }
            } finally { this.folderBusy = false; this.resumeFolderPolling(); }
        },
        resetBrowserAuto() {
            this.browserAuto = false;
            this.autoResult = '';
            pendingChanges.clear();
        },
        toggleBrowserAuto(input) {
            this.resetBrowserAuto();
            this.browserAuto = !!this.browserVaultParent && input.checked && window.confirm(
                'Enable automatic quarantine for ' + this.folderName + '?\n\nDestination: ' + this.vaultLabel()
                + '\n\nNew live alerts can move legitimate files. Saved exclusions and the per-alert maximum apply. Deleted files cannot be moved.');
            input.checked = this.browserAuto;
        },
        trackAutoChanges(changes, current) {
            const now = Date.now();
            const cutoff = now - (this.status.policy?.window_seconds || 30) * 1000;
            for (const [path, item] of pendingChanges) {
                if (item.time < cutoff || current.get(path) !== item.metadata) pendingChanges.delete(path);
            }
            for (const change of changes) {
                if (change.operation !== 'deleted' && change.path.length <= 400) {
                    pendingChanges.set(change.path, {time:now, metadata:current.get(change.path)});
                }
            }
        },
        async autoMove(alert) {
            if (!this.browserAuto || !this.browserVaultParent || !this.folderMatchesAlert(alert)) return;
            const policy = this.status.policy;
            if (!policy) {
                this.autoResult = 'Monitoring rules unavailable. Review the alert manually.';
                return;
            }
            const entries = alert.rule_trace.find(r => r.signal === 'affected_files')?.value || [];
            let count = 0, skipped = 0, failed = 0;
            let reason = '';
            this.autoBusy = true;
            try {
                for (const entry of entries) {
                    if (!this.browserAuto) break;
                    const path = entry.path, lower = path.toLowerCase();
                    const pending = pendingChanges.get(path);
                    pendingChanges.delete(path);
                    if (!pending || pending.metadata !== this.folderSnapshot.get(path)
                        || count >= policy.auto_quarantine_max_files || entry.operations.includes('deleted')
                        || policy.auto_quarantine_excluded_extensions.some(ext => lower.endsWith(ext.toLowerCase()))
                        || policy.auto_quarantine_excluded_paths.some(p => lower === p.toLowerCase() || lower.startsWith(p.toLowerCase() + '/'))) {
                        skipped++;
                        continue;
                    }
                    const item = await this.quarantineBrowserFile(alert, path, true);
                    if (item) count++;
                    else {
                        failed++;
                        reason = this.folderMessage || 'Review the alert manually.';
                    }
                }
                this.autoResult = 'Alert #' + alert.id + ' · ' + count + ' moved · ' + skipped + ' skipped · ' + failed + ' failed. ' + reason;
            } finally { this.autoBusy = false; }
        },
        releaseBrowserSamples() {
            const pending = this.pendingSamples.find(s => s.plan.target === 'browser');
            if (pending) this.testMessage = 'Monitoring stopped. Any remaining samples are in ' + pending.plan.folder + '.';
            this.pendingSamples = this.pendingSamples.filter(s => s.plan.target !== 'browser');
            samples.clear();
        },
        samplePath(path) { return samples.has(path); },
        markSamples(plan, enable) {
            for (let i = 0; i < plan.actions.length; i++) {
                const {name, target, action} = sampleInfo(plan,i);
                for (const file of [name, target && (action === 'move' ? 'moved/' : '') + target]) {
                    if (!file) continue;
                    const path = plan.folder + '/' + file;
                    if (enable) samples.add(path);
                    else { samples.delete(path); this.folderSnapshot.delete(path); }
                }
            }
        },
        postTest(route, data) {
            return this.fetchJson('/api/activity-tests/' + route, {method:'POST',
                headers:{'Content-Type':'application/json'},body:JSON.stringify(data)});
        },
        async cleanSamples() {
            while (this.pendingSamples.length) {
                const {plan, token} = this.pendingSamples[0];
                if (plan.target === 'browser') {
                    await this.pauseFolderPolling();
                    try {
                        if (plan.native) await this.postTest('cleanup', {token});
                        else await browserStep(this, plan, true);
                        this.markSamples(plan, false);
                    } finally { this.resumeFolderPolling(); }
                } else await this.postTest('cleanup', {token});
                this.pendingSamples.shift();
            }
        },
        async cleanupTests() {
            this.testBusy = true;
            try {
                await this.cleanSamples();
                this.testMessage = 'Generated files removed. History and reports are retained.';
            } catch (error) { this.testMessage = error.message; }
            finally { this.testBusy = false; }
        },
        async executeStep(action, settings) {
            const begin = performance.now();
            const browser = settings.target === 'browser';
            const {plan,token} = await this.postTest('plan', {...settings,action,native:browser && this.nativeWatch,watch:browser ? this.folderId : ''});
            this.pendingSamples.push({plan,token});
            if (browser) this.markSamples(plan,true);
            let events;
            if (browser && !plan.native) {
                await this.pauseFolderPolling();
                try { events = await browserStep(this,plan); }
                finally { this.resumeFolderPolling(); }
            }
            if (plan.native) await this.pauseFolderPolling();
            let result;
            try { result = await this.postTest('run',{token,events}); }
            finally { if (plan.native) this.resumeFolderPolling(); }
            if (browser && !plan.native && action === 'quarantine' && result.alert && result.counts.modified === plan.actions.length) {
                const path = plan.folder + '/sample-0.txt';
                const dir = await this.folderHandle.getDirectoryHandle(plan.folder);
                const expected = sampleInfo(plan,0).text + 'edited\n';
                await verifySample(await dir.getFileHandle('sample-0.txt'),expected);
                const item = await this.quarantineBrowserFile(result.alert,path,true);
                if (!item) throw new Error(this.folderMessage || 'Sample quarantine failed.');
                result.moved = 1;
                if (!await this.restoreBrowserFile(item,false,true)) throw new Error(this.folderMessage || 'Sample restore failed.');
                await verifySample(await dir.getFileHandle('sample-0.txt'),expected);
                result.restored = 1;
                if (result.passed) await this.fetchJson('/api/alerts/' + result.alert.id + '/resolve',{method:'POST'});
            }
            if (action === 'quarantine') result.passed = result.passed && result.restored === 1;
            this.testRows.push({step:this.testStep, target:settings.target, action, folder:plan.folder,
                ...result.counts, planned_created:result.expected_counts.created, planned_modified:result.expected_counts.modified, planned_deleted:result.expected_counts.deleted, expected:result.expected, alert:result.alert?.id || '', email:result.email,
                moved:result.moved, restored:result.restored, seconds:((performance.now()-begin)/1000).toFixed(2),
                result:result.passed ? 'Pass' : 'Fail'});
        },
        async startTests() {
            if (this.testBusy) return;
            if (this.needsTestVault()) {
                this.testMessage = 'Choose a separate quarantine folder before starting this test.';
                return;
            }
            if (this.policyDirty) {
                this.testMessage = 'Save your changes in Monitor files before testing.';
                return;
            }
            const settings = {...this.exercise};
            const sequence = settings.action === 'complete' ? scenarios : [settings.action];
            this.testBusy = true;
            this.stopping = this.paused = false;
            this.testStep = 0;
            this.testTotal = sequence.length * settings.repeats;
            this.testRows = [];
            try {
                for (let i=0; i<this.testTotal; i++) {
                    if (i) {
                        this.paused = this.paused || settings.mode === 'manual';
                        let remaining = settings.mode === 'manual' ? 0 : settings.interval * 10;
                        while (!this.stopping && (this.paused || remaining > 0)) {
                            if (!this.paused) remaining--;
                            await sleep(100);
                        }
                    }
                    if (this.stopping) break;
                    await this.cleanSamples();
                    if (this.stopping) break;
                    const action = sequence[i % sequence.length];
                    this.testStep = i+1;
                    this.testMessage = 'Step ' + this.testStep + ' of ' + this.testTotal + ' · ' + action;
                    await this.executeStep(action,settings);
                }
                const pass = this.testRows.filter(r => r.result === 'Pass').length;
                this.testMessage = (this.stopping ? 'Stopped. ' : 'Finished. ') + pass + ' of ' + this.testRows.length + ' steps passed.';
            } catch (error) {
                this.testMessage = 'Failed · ' + error.message;
                this.testRows.push({step:this.testStep || 1, target:settings.target, action:sequence[Math.max(0,this.testStep-1)%sequence.length],result:'Fail'});
            } finally {
                this.testBusy = this.paused = this.stopping = false;
                await this.refreshAll(false);
            }
        },
        downloadTests() {
            const cols = ['step','target','action','folder','planned_created','planned_modified','planned_deleted','created','modified','deleted','expected','alert','email','moved','restored','seconds','result'];
            const csv = [cols.join(','),...this.testRows.map(row => cols.map(col => row[col] ?? '').join(','))].join('\r\n');
            const link = document.createElement('a');
            link.href = URL.createObjectURL(new Blob([csv], {type:'text/csv'}));
            link.download = 'RansomShield-activity-' + Date.now() + '.csv';
            link.click();
            setTimeout(() => URL.revokeObjectURL(link.href),1000);
        }
    };
}
