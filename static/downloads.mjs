const DEFAULTS = Object.freeze({ format: 'avi', quality: 'original', fps: 'original', askEveryTime: false, anonymize: false, alarmOnly: false });
const STORAGE_KEY = 'nvr.downloads.v1';
const FORMATS = { avi: 'video/x-msvideo', mp4: 'video/mp4' };

export function normalizeSettings(value = {}) {
    return {
        format: Object.hasOwn(FORMATS, value?.format) ? value.format : DEFAULTS.format,
        quality: ['original', '1080p', '720p', '480p'].includes(value?.quality) ? value.quality : DEFAULTS.quality,
        fps: ['original', '15', '10'].includes(value?.fps) ? value.fps : DEFAULTS.fps,
        askEveryTime: value?.askEveryTime === true,
        anonymize: value?.anonymize === true,
        alarmOnly: value?.alarmOnly === true,
    };
}

export function suggestedFilename(params, format) {
    const date = params.date || 'nagranie';
    const range = `${params.start_time || '00:00:00'}_${params.end_time || '23:59:59'}`;
    return `nvr-${params.dvr_id}-kamera-${params.channel}_${date}_${range}`
        .replace(/[\\/:*?"<>|\x00-\x1f]/g, '-').slice(0, 170) + '.' + format;
}

export async function createUniqueFile(directory, filename) {
    const dot = filename.lastIndexOf('.');
    for (let index = 0; index < 10000; index++) {
        const name = index ? `${filename.slice(0, dot)} (${index})${filename.slice(dot)}` : filename;
        try {
            await directory.getFileHandle(name);
        } catch (error) {
            if (error.name !== 'NotFoundError') throw error;
            return { handle: await directory.getFileHandle(name, { create: true }), name };
        }
    }
    throw new Error('W folderze jest zbyt wiele plików o tej samej nazwie.');
}

export async function streamToFile(response, handle, onProgress = () => {}, signal) {
    if (!response.body) throw new Error('Przeglądarka nie udostępniła danych nagrania.');
    const writer = await handle.createWritable({ keepExistingData: false });
    const reader = response.body.getReader();
    const total = Number(response.headers.get('Content-Length')) || 0;
    let received = 0;
    let committed = false;
    try {
        while (true) {
            if (signal?.aborted) throw new DOMException('Anulowano zapis.', 'AbortError');
            const { value, done } = await reader.read();
            if (done) break;
            await writer.write(value);
            received += value.byteLength;
            onProgress(received, total);
        }
        if (signal?.aborted) throw new DOMException('Anulowano zapis.', 'AbortError');
        if (!received || (total && received !== total)) throw new Error('Nagranie nie zostało pobrane w całości.');
        await writer.close();
        committed = true;
        return received;
    } finally {
        if (!committed) {
            try { await writer.abort(); } catch (_) {}
            try { await reader.cancel(); } catch (_) {}
        }
        reader.releaseLock();
    }
}

function openDatabase() {
    return new Promise((resolve, reject) => {
        const request = indexedDB.open('nvr-user-settings', 1);
        request.onupgradeneeded = () => request.result.createObjectStore('handles');
        request.onsuccess = () => resolve(request.result);
        request.onerror = () => reject(request.error);
    });
}

async function directoryStorage(value, write = false) {
    const database = await openDatabase();
    try {
        return await new Promise((resolve, reject) => {
            const transaction = database.transaction('handles', write ? 'readwrite' : 'readonly');
            const store = transaction.objectStore('handles');
            const request = write ? store.put(value, 'downloads') : store.get('downloads');
            transaction.oncomplete = () => resolve(request.result);
            transaction.onerror = () => reject(transaction.error);
            transaction.onabort = () => reject(transaction.error || new Error('Nie zapisano ustawień folderu.'));
        });
    } finally {
        database.close();
    }
}

let settings = { ...DEFAULTS };
let directory = null;
let ready = false;
let activeDownload = null;
let localTransferJobId = null;
let trackedNoticeJobId = null;
let lastJobs = [];
let lastJobsFetchedAtMs = 0;
let refreshInFlight = false;
let lastActiveSignature = '';
let lastHistorySignature = '';
const pendingDestinations = new Map();
const DOWNLOAD_CLIENT_KEY = 'nvr.download-client-id.v1';
const element = id => (typeof document !== 'undefined' ? document.getElementById(id) : null);

export function durationText(seconds) {
    seconds = Math.max(0, Math.round(Number(seconds) || 0));
    if (seconds >= 3600) {
        const hours = Math.floor(seconds / 3600);
        const minutes = Math.floor((seconds % 3600) / 60);
        return `${hours} godz. ${minutes} min`;
    }
    const minutes = Math.floor(seconds / 60);
    return minutes ? `${minutes} min ${seconds % 60} s` : `${seconds} s`;
}

export function formatSpeedBps(bps) {
    const val = Number(bps) || 0;
    if (val <= 0) return '';
    if (val >= 1048576) return `${(val / 1048576).toFixed(1)} MB/s`;
    if (val >= 1024) return `${Math.round(val / 1024)} KB/s`;
    return `${Math.round(val)} B/s`;
}

export function formatMegabytes(bytes) {
    return `${(Math.max(0, Number(bytes) || 0) / 1048576).toFixed(1)} MB`;
}

export function formatJobTelemetry(job) {
    const rawPct = Math.max(0, Math.min(100, Number(job?.progress) || 0));
    const percentText = job?.status === 'ready'
        ? '100%'
        : `${rawPct.toFixed(1)}%`;

    if (job?.status === 'queued') {
        const waitSec = Number(job.queue_wait_seconds) || 0;
        const waitPart = waitSec > 0 ? `start za ok. ${durationText(waitSec)}` : 'zaraz startuje';
        const primaryMeta = `Kolejka: #${job.queue_position || 1} · ${waitPart} · łącznie: ok. ${durationText(job.eta_seconds)}`;
        let breakdownMeta = '';
        if (job.anonymized) {
            breakdownMeta = `Szacowany czas: pobieranie ok. ${durationText(job.download_eta_seconds)} + anonimizacja ok. ${durationText(job.anonymize_eta_seconds)} + kodowanie ok. ${durationText(job.encode_eta_seconds)}`;
        } else if ((Number(job.download_eta_seconds) || 0) > 0) {
            breakdownMeta = `Szacowany czas: pobieranie ok. ${durationText(job.download_eta_seconds)} + zapis pliku ok. ${durationText(job.encode_eta_seconds)}`;
        }
        return { progressValue: 0, percentText: 'Kolejka', speedText: '', primaryMeta, breakdownMeta };
    }

    const speedText = job?.phase === 'download' || (Number(job?.speed_bps) || 0) > 0
        ? formatSpeedBps(job.speed_bps)
        : '';
    const parts = [];
    const dlBytes = Number(job?.downloaded_bytes) || 0;
    const expBytes = Number(job?.expected_bytes) || 0;
    if (dlBytes > 0 && (job?.phase === 'download' || !job?.phase)) {
        parts.push(expBytes >= dlBytes && expBytes > 0
            ? `${formatMegabytes(dlBytes)} / ${formatMegabytes(expBytes)}`
            : formatMegabytes(dlBytes));
    }
    parts.push(`trwa: ${durationText(job?.elapsed_seconds)}`);
    parts.push(`do końca: ok. ${durationText(job?.eta_seconds)}`);

    let breakdownMeta = '';
    if (job?.anonymized) {
        const dlRem = Number(job.download_eta_seconds) || 0;
        const anonRem = Number(job.anonymize_eta_seconds) || 0;
        const encRem = Number(job.encode_eta_seconds) || 0;
        if (job.phase === 'download' || dlRem > 0.4) {
            breakdownMeta = `Pozostało pobierania: ok. ${durationText(dlRem)} · następnie anonimizacja i kodowanie: ok. ${durationText(anonRem + encRem)}`;
        } else if (job.phase === 'prep' || job.phase === 'anonymize' || anonRem > 0.4) {
            breakdownMeta = `Anonimizacja: ok. ${durationText(anonRem)} · kodowanie końcowe: ok. ${durationText(encRem)}`;
        } else if (encRem > 0) {
            breakdownMeta = `Finalizacja pliku wynikowego: ok. ${durationText(encRem)}`;
        }
    } else {
        const dlRem = Number(job?.download_eta_seconds) || 0;
        const encRem = Number(job?.encode_eta_seconds) || 0;
        if ((job?.phase === 'download' || dlRem > 0.4) && encRem >= 2) {
            breakdownMeta = `Pobieranie z rejestratora: ok. ${durationText(dlRem)} · konwersja pliku: ok. ${durationText(encRem)}`;
        }
    }

    return {
        progressValue: rawPct,
        percentText,
        speedText,
        primaryMeta: parts.join(' · '),
        breakdownMeta,
    };
}

function downloadClientId() {
    let value = localStorage.getItem(DOWNLOAD_CLIENT_KEY);
    if (!value) {
        value = crypto.randomUUID ? crypto.randomUUID() : `${Date.now().toString(16)}-${Math.random().toString(16).slice(2)}`;
        localStorage.setItem(DOWNLOAD_CLIENT_KEY, value);
    }
    return value;
}

function downloadHeaders(extra = {}) {
    return { 'X-Download-Client': downloadClientId(), ...extra };
}

function supported() {
    return window.isSecureContext && typeof window.showDirectoryPicker === 'function'
        && typeof window.showSaveFilePicker === 'function';
}

function settingsMessage(text, error = false) {
    element('download-settings-status').textContent = text;
    element('download-settings-status').classList.toggle('settings-error', error);
}

function drawSettings() {
    element('download-folder').value = directory?.name || 'Filmy / Wideo — wybierz folder przy pierwszym zapisie';
    element('download-ask').checked = settings.askEveryTime;
    element('download-format').value = settings.format;
    element('download-quality').value = settings.quality;
    if (element('download-fps')) element('download-fps').value = settings.fps || 'original';
    element('download-anonymize').checked = settings.anonymize;
    if (element('download-alarm-only')) element('download-alarm-only').checked = settings.alarmOnly;
    element('download-format-note').textContent = settings.quality === 'original'
        ? 'Oryginał zachowuje kodek, rozdzielczość i jakość nagrania. MP4 z HEVC wymaga odtwarzacza obsługującego HEVC.'
        : 'Obraz zostanie zapisany w H.264. Rozdzielczość będzie zmniejszona do wybranego limitu; mniejszych nagrań nie powiększamy.';
    window.nvrDownloadSettings = { ...settings };
    document.querySelectorAll('[data-download-label]').forEach(button => {
        const labels = { file: '⬇ Pobierz', current: '⬇ Pobierz ten plik', range: '⬇ Pobierz wskazany przedział' };
        button.textContent = `${labels[button.dataset.downloadLabel]} (${settings.format.toUpperCase()})`;
    });
    const heading = element('download-range-heading');
    if (heading) heading.textContent = `Pobierz przedział czasowy (${settings.format.toUpperCase()})`;
}

function saveSettings() {
    const next = normalizeSettings({
        format: element('download-format').value,
        quality: element('download-quality').value,
        fps: element('download-fps') ? element('download-fps').value : 'original',
        askEveryTime: element('download-ask').checked,
        anonymize: element('download-anonymize').checked,
        alarmOnly: element('download-alarm-only') ? element('download-alarm-only').checked : false,
    });
    try {
        localStorage.setItem(STORAGE_KEY, JSON.stringify(next));
        settings = next;
        settingsMessage('Ustawienia zapisane w tej przeglądarce.');
        drawSettings();
    } catch (_) {
        drawSettings();
        settingsMessage('Przeglądarka zablokowała zapis ustawień. Sprawdź dostęp do pamięci witryny.', true);
    }
}

async function chooseDirectory() {
    if (!supported()) throw new Error('Ta przeglądarka nie obsługuje kontrolowanego zapisu nagrań.');
    const chosen = await window.showDirectoryPicker({
        id: 'nvr-recordings', mode: 'readwrite', startIn: directory || 'videos',
    });
    await directoryStorage(chosen, true);
    directory = chosen;
    drawSettings();
    settingsMessage(`Domyślny folder: ${directory.name}.`);
    return chosen;
}

async function chooseDestination(filename, selected) {
    if (selected.askEveryTime) {
        const handle = await window.showSaveFilePicker({
            id: 'nvr-save-recording', startIn: directory || 'videos', suggestedName: filename,
            excludeAcceptAllOption: true,
            types: [{ description: `Nagranie ${selected.format.toUpperCase()}`,
                      accept: { [FORMATS[selected.format]]: ['.' + selected.format] } }],
        });
        if (!handle.name.toLowerCase().endsWith('.' + selected.format)) {
            throw new Error(`Nazwa pliku musi kończyć się na .${selected.format}.`);
        }
        return { handle, name: handle.name };
    }
    if (!directory) await chooseDirectory();
    const permission = { mode: 'readwrite' };
    if (await directory.queryPermission(permission) !== 'granted'
        && await directory.requestPermission(permission) !== 'granted') {
        throw new Error('Nie udzielono dostępu do wybranego folderu. Wybierz folder ponownie w Ustawieniach.');
    }
    return { directory, name: filename };
}

function transferMessage(text, state = 'working') {
    const notice = element('download-notice');
    notice.hidden = false;
    notice.dataset.state = state;
    element('download-transfer-message').textContent = text;
    element('download-cancel').hidden = state !== 'working';
    element('download-dismiss').hidden = state === 'working';
    element('download-progress').hidden = state !== 'working';
}

async function saveResponse(response, destination, controller) {
    let target = destination;
    let created = false;
    const startedMs = performance.now();
    let lastUiMs = 0;
    try {
        if (destination.directory) {
            target = { ...destination, ...await createUniqueFile(destination.directory, destination.name) };
            created = true;
        }
        await streamToFile(response, target.handle, (received, total) => {
            const nowMs = performance.now();
            if (received < total && (nowMs - lastUiMs) < 180) return;
            lastUiMs = nowMs;
            const progress = element('download-progress');
            if (progress && total) { progress.max = total; progress.value = received; }
            const elapsedSec = Math.max(0.05, (nowMs - startedMs) / 1000);
            const bps = received / elapsedSec;
            const speedStr = formatSpeedBps(bps);
            const etaStr = (total > received && bps > 1024)
                ? ` · do końca: ok. ${durationText((total - received) / bps)}`
                : '';
            const pctStr = total ? ` (${((received / total) * 100).toFixed(1)}%)` : '';
            transferMessage(
                `Zapisywanie na dysku: ${formatMegabytes(received)}${total ? ' / ' + formatMegabytes(total) : ''}${pctStr}${speedStr ? ' · ' + speedStr : ''}${etaStr}`
            );
        }, controller.signal);
        transferMessage(`Zapisano: ${target.directory ? target.directory.name + ' / ' : ''}${target.name}`, 'success');
    } catch (error) {
        if (created) {
            try { await destination.directory.removeEntry(target.name); } catch (_) {}
        }
        throw error;
    }
}

async function requestDownload(params) {
    if (!ready) { transferMessage('Trwa wczytywanie ustawień. Spróbuj za chwilę.', 'error'); return; }
    if (!supported()) {
        transferMessage(window.isSecureContext
            ? 'Kontrolowany zapis wymaga przeglądarki obsługującej wybór folderów, np. Chrome lub Edge. Nie rozpoczęto pobierania.'
            : 'Aby wybrać miejsce zapisu na swoim komputerze, otwórz aplikację przez HTTPS lub localhost.', 'error');
        return;
    }
    const selected = { ...settings };
    try {
        // The picker must run in this click. The server job continues in the
        // background and does not keep a camera/archive HTTP request open.
        const destination = await chooseDestination(suggestedFilename(params, selected.format), selected);
        transferMessage('Dodawanie nagrania do kolejki…');
        const response = await fetch('/api/download-jobs', {
            method: 'POST', cache: 'no-store', headers: downloadHeaders({ 'Content-Type': 'application/json' }),
            body: JSON.stringify({ ...params, format: selected.format, quality: selected.quality, fps: selected.fps, anonymize: selected.anonymize, alarm_only: selected.alarmOnly }),
        });
        if (!response.ok) {
            let message = `Nie udało się pobrać nagrania (${response.status}).`;
            try { message = (await response.json()).detail || message; } catch (_) {}
            throw new Error(message);
        }
        const job = await response.json();
        pendingDestinations.set(job.id, destination);
        trackedNoticeJobId = job.id;
        transferMessage('Łączenie z rejestratorem — obliczanie postępu pobierania…', 'working');
        const progressEl = element('download-progress');
        if (progressEl) { progressEl.max = 100; progressEl.value = 0; }
        element('download-cancel').hidden = true;
        element('download-dismiss').hidden = false;
        await refreshDownloadJobs();
    } catch (error) {
        trackedNoticeJobId = null;
        transferMessage(error.name === 'AbortError' ? 'Anulowano pobieranie.' : error.message || 'Nie udało się zapisać nagrania.',
                        error.name === 'AbortError' ? 'cancelled' : 'error');
    }
}

function escapeHtml(value) {
    const node = document.createElement('span');
    node.textContent = value || '';
    return node.innerHTML;
}

async function saveQueuedJob(jobId, filename = `nagranie-${jobId}.mp4`) {
    if (activeDownload) return transferMessage('Trwa już zapisywanie pliku.', 'error');
    const destination = pendingDestinations.get(jobId) || await chooseDestination(filename, settings);
    const controller = new AbortController();
    activeDownload = controller;
    localTransferJobId = jobId;
    refreshDownloadJobs();
    try {
        const response = await fetch(`/api/download-jobs/${encodeURIComponent(jobId)}/file`, {
            signal: controller.signal, cache: 'no-store', headers: downloadHeaders(),
        });
        if (!response.ok) throw new Error('Plik nie jest już dostępny.');
        const save = () => saveResponse(response, destination, controller);
        if (navigator.locks) await navigator.locks.request('nvr-recording-save', save); else await save();
        pendingDestinations.delete(jobId);
    } catch (error) {
        transferMessage(error.name === 'AbortError' ? 'Anulowano pobieranie.' : error.message || 'Nie udało się zapisać nagrania.', 'error');
    } finally {
        activeDownload = null;
        localTransferJobId = null;
        refreshDownloadJobs();
    }
}

export async function cancelDownloadJob(jobId) {
    if (!confirm('Czy na pewno chcesz zatrzymać to pobieranie?')) return;
    try {
        const response = await fetch(`/api/download-jobs/${encodeURIComponent(jobId)}/cancel`, {
            method: 'POST',
            cache: 'no-store',
            headers: downloadHeaders(),
        });
        if (!response.ok) {
            let message = 'Nie udało się zatrzymać pobierania.';
            try { message = (await response.json()).detail || message; } catch (_) {}
            alert(message);
        }
        await refreshDownloadJobs();
    } catch (error) {
        alert('Błąd podczas zatrzymywania: ' + error.message);
    }
}

function updateDownloadsTabBadge(activeJobs) {
    const tabBtn = element('tab-btn-downloads');
    if (!tabBtn) return;
    let badge = tabBtn.querySelector('.download-tab-badge');
    if (!activeJobs.length) {
        if (badge) badge.remove();
        return;
    }
    if (!badge) {
        badge = document.createElement('span');
        badge.className = 'download-tab-badge';
        tabBtn.appendChild(badge);
    }
    const processing = activeJobs.find(j => j.status === 'processing') || activeJobs[0];
    if (processing.status === 'processing') {
        const pct = Math.round(Math.max(0, Math.min(99, Number(processing.progress) || 0)));
        badge.textContent = activeJobs.length > 1
            ? `${activeJobs.length} · ${pct}%`
            : `${pct}% · ${durationText(processing.eta_seconds)}`;
    } else {
        badge.textContent = `${activeJobs.length} w kol.`;
    }
}

function updateTrackedNotice(jobs) {
    if (!trackedNoticeJobId || activeDownload) return;
    const notice = element('download-notice');
    if (!notice || notice.hidden) {
        trackedNoticeJobId = null;
        return;
    }
    const job = jobs.find(j => j.id === trackedNoticeJobId);
    if (!job) return;
    const progressEl = element('download-progress');
    if (job.status === 'queued' || job.status === 'processing') {
        const info = formatJobTelemetry(job);
        notice.dataset.state = 'working';
        const speedPart = info.speedText ? ` (${info.speedText})` : '';
        element('download-transfer-message').textContent =
            `${job.camera_name} — ${job.stage}: ${info.percentText}${speedPart} · ${info.primaryMeta}`;
        if (progressEl) {
            progressEl.hidden = false;
            progressEl.max = 100;
            progressEl.value = info.progressValue;
        }
        element('download-cancel').hidden = true;
        element('download-dismiss').hidden = false;
    } else if (job.status === 'ready') {
        trackedNoticeJobId = null;
        transferMessage(`Gotowe do zapisu (${job.camera_name}): przejdź do zakładki Pobrania i kliknij „Pobierz plik”.`, 'success');
    } else if (job.status === 'failed') {
        trackedNoticeJobId = null;
        transferMessage(`Błąd przygotowania nagrania: ${job.error || 'nieznany błąd'}`, 'error');
    } else if (job.status === 'cancelled') {
        trackedNoticeJobId = null;
        transferMessage('Pobieranie nagrania zostało zatrzymane.', 'cancelled');
    }
}

function buildActiveCardHtml(job) {
    const info = formatJobTelemetry(job);
    const isQueued = job.status === 'queued';
    return `<div class="download-job-card" data-job-card="${escapeHtml(job.id)}">
        <div class="download-job-body">
            <div class="download-job-header">
                <div class="download-job-title"><strong>${escapeHtml(job.dvr_name)} / ${escapeHtml(job.camera_name)}</strong> — <span class="download-job-stage" data-role="stage">${escapeHtml(job.stage)}</span></div>
                <span class="download-job-pct" data-role="pct">${escapeHtml(info.percentText)}</span>
            </div>
            <div class="download-bar-track"><div class="download-bar-fill${isQueued ? ' queued' : ''}" data-role="fill" style="width:${info.progressValue}%;"></div></div>
            <div class="download-job-meta">
                <span class="download-speed-pill" data-role="speed"${info.speedText ? '' : ' hidden'}>${escapeHtml(info.speedText)}</span>
                <span data-role="primary">${escapeHtml(info.primaryMeta)}</span>
            </div>
            <div class="download-job-submeta" data-role="breakdown"${info.breakdownMeta ? '' : ' hidden'}>${escapeHtml(info.breakdownMeta)}</div>
        </div>
        <button type="button" class="btn-cancel-job" data-cancel-job="${escapeHtml(job.id)}" style="background:#8b2b2b; color:#fff; border:1px solid #a33; border-radius:4px; padding:6px 12px; font-size:12px; cursor:pointer; flex-shrink:0;">Zatrzymaj</button>
    </div>`;
}

function updateActiveCardInPlace(card, job) {
    const info = formatJobTelemetry(job);
    const isQueued = job.status === 'queued';
    const stageEl = card.querySelector('[data-role="stage"]');
    const pctEl = card.querySelector('[data-role="pct"]');
    const fillEl = card.querySelector('[data-role="fill"]');
    const speedEl = card.querySelector('[data-role="speed"]');
    const primaryEl = card.querySelector('[data-role="primary"]');
    const breakdownEl = card.querySelector('[data-role="breakdown"]');
    if (stageEl) stageEl.textContent = job.stage || '';
    if (pctEl) pctEl.textContent = info.percentText;
    if (fillEl) {
        fillEl.classList.toggle('queued', isQueued);
        fillEl.style.width = `${info.progressValue}%`;
    }
    if (speedEl) {
        speedEl.hidden = !info.speedText;
        if (info.speedText) speedEl.textContent = info.speedText;
    }
    if (primaryEl) primaryEl.textContent = info.primaryMeta;
    if (breakdownEl) {
        breakdownEl.hidden = !info.breakdownMeta;
        breakdownEl.textContent = info.breakdownMeta || '';
    }
}

function historyStatusHtml(job) {
    if (job.status === 'ready') return '<span style="color:#81c784;">Gotowe</span>';
    if (job.status === 'failed') return `<span style="color:#e57373;">Błąd: ${escapeHtml(job.error || 'nieznany')}</span>`;
    if (job.status === 'cancelled') return '<span style="color:#e0a96d;">Anulowano</span>';
    if (job.status === 'queued') {
        return `W kolejce (#${job.queue_position || 1}) · ok. ${durationText(job.eta_seconds)}`;
    }
    const info = formatJobTelemetry(job);
    const speedSuffix = info.speedText ? ` · ${escapeHtml(info.speedText)}` : '';
    return `${escapeHtml(job.stage)} — <strong>${escapeHtml(info.percentText)}</strong>${speedSuffix} <span style="color:#9aa3ad; font-size:11.5px;">(ok. ${escapeHtml(durationText(job.eta_seconds))})</span>`;
}

function renderDownloadJobs(jobs) {
    lastJobs = jobs;
    const active = jobs.filter(job => ['queued', 'processing'].includes(job.status));
    updateDownloadsTabBadge(active);
    updateTrackedNotice(jobs);

    const current = element('download-jobs-current');
    const history = element('download-jobs-history');
    if (!current || !history) return;

    const transfer = localTransferJobId ? jobs.find(job => job.id === localTransferJobId) : null;
    const activeSig = `${transfer ? transfer.id : ''}|${active.map(j => `${j.id}:${j.status}`).join(',')}`;
    if (activeSig !== lastActiveSignature) {
        lastActiveSignature = activeSig;
        current.innerHTML = (transfer ? `<div style="margin:8px 0;"><strong>${escapeHtml(transfer.camera_name)}</strong> — zapisywanie gotowego pliku na dysku…</div>` : '')
            + (active.length ? active.map(buildActiveCardHtml).join('') : (transfer ? '' : 'Brak aktywnych pobrań.'));
    } else {
        for (const job of active) {
            const card = current.querySelector(`[data-job-card="${CSS.escape(job.id)}"]`);
            if (card) updateActiveCardInPlace(card, job);
        }
    }

    const histSig = jobs.map(j => `${j.id}:${j.status}:${j.result_name || ''}:${j.error || ''}`).join('|');
    if (histSig !== lastHistorySignature) {
        lastHistorySignature = histSig;
        window.checkCacheSize?.();
        history.innerHTML = jobs.length ? jobs.map(job => {
            let action = '';
            if (job.status === 'ready') {
                action = `<button type="button" data-download-job="${escapeHtml(job.id)}" data-download-name="${escapeHtml(job.result_name)}">Pobierz plik</button>`;
            } else if (['queued', 'processing'].includes(job.status)) {
                action = `<button type="button" data-cancel-job="${escapeHtml(job.id)}" style="background:#8b2b2b; color:#fff; border:1px solid #a33; border-radius:4px; padding:4px 8px; font-size:11px; cursor:pointer;">Zatrzymaj</button>`;
            }
            const opts = [];
            if (job.anonymized) opts.push('Anonimizacja');
            if (job.alarm_only) opts.push('Tylko alarm');
            return `<tr><td>${new Date(job.created_at * 1000).toLocaleString()}</td><td>${escapeHtml(job.dvr_name)} / ${escapeHtml(job.camera_name)}</td><td>${escapeHtml(job.recording_date)} ${escapeHtml(job.start_time)}–${escapeHtml(job.end_time)}</td><td>${opts.length ? opts.join(', ') : '—'}</td><td data-history-status="${escapeHtml(job.id)}">${historyStatusHtml(job)}</td><td>${action}</td></tr>`;
        }).join('') : '<tr><td colspan="6" class="devices-result-empty">Nie ma jeszcze pobrań.</td></tr>';
    } else {
        for (const job of active) {
            const cell = history.querySelector(`[data-history-status="${CSS.escape(job.id)}"]`);
            if (cell) cell.innerHTML = historyStatusHtml(job);
        }
    }
}

export async function refreshDownloadJobs() {
    if (typeof document === 'undefined' || refreshInFlight) return;
    refreshInFlight = true;
    try {
        const response = await fetch('/api/download-jobs', { cache: 'no-store', headers: downloadHeaders() });
        if (!response.ok) return;
        lastJobsFetchedAtMs = Date.now();
        renderDownloadJobs((await response.json()).jobs || []);
    } catch (_) {
    } finally {
        refreshInFlight = false;
    }
}

function downloadsTabIsVisible() {
    const view = element('view-downloads');
    return Boolean(view && view.style.display !== 'none');
}

function hasActiveDownloadJobs() {
    return lastJobs.some(job => job.status === 'queued' || job.status === 'processing');
}

let lastCacheCheckMs = 0;

function settingsTabIsVisible() {
    const view = element('view-settings');
    return Boolean(view && view.style.display !== 'none');
}

async function pollDownloadJobsTick() {
    const active = hasActiveDownloadJobs();
    const visible = downloadsTabIsVisible();
    if (active) {
        await refreshDownloadJobs();
        if ((visible || settingsTabIsVisible()) && (Date.now() - lastCacheCheckMs) >= 2000) {
            lastCacheCheckMs = Date.now();
            window.checkCacheSize?.();
        }
        return;
    }
    if (visible && (Date.now() - lastJobsFetchedAtMs) >= 3000) {
        await refreshDownloadJobs();
    }
}

async function initialize() {
    try { settings = normalizeSettings(JSON.parse(localStorage.getItem(STORAGE_KEY) || '{}')); } catch (_) {}
    try { directory = await directoryStorage(); } catch (_) {
        settingsMessage('Nie można zapamiętać folderu w tej przeglądarce. Sprawdź dostęp do pamięci witryny.', true);
    }
    drawSettings();
    ready = true;
    if (!supported()) {
        element('download-choose-folder').disabled = true;
        element('download-browser-warning').hidden = false;
        element('download-browser-warning').textContent = window.isSecureContext
            ? 'Ta przeglądarka nie obsługuje wyboru miejsca zapisu. Użyj aktualnego Chrome lub Edge. Nagrania nie będą zapisywane w przypadkowym folderze.'
            : 'Przy dostępie zdalnym wybór folderu wymaga HTTPS. Lokalnie użyj adresu localhost lub 127.0.0.1.';
    }
    ['download-ask', 'download-format', 'download-quality', 'download-fps', 'download-anonymize', 'download-alarm-only'].forEach(id => element(id)?.addEventListener('change', saveSettings));
    element('download-choose-folder').addEventListener('click', async () => {
        try { await chooseDirectory(); } catch (error) {
            if (error.name !== 'AbortError') settingsMessage(error.message || 'Nie udało się wybrać folderu.', true);
        }
    });
    element('download-cancel').addEventListener('click', () => activeDownload?.abort());
    element('download-dismiss').addEventListener('click', () => {
        trackedNoticeJobId = null;
        element('download-notice').hidden = true;
    });
    element('download-jobs-current')?.addEventListener('click', event => {
        const cancelBtn = event.target.closest('[data-cancel-job]');
        if (cancelBtn) cancelDownloadJob(cancelBtn.dataset.cancelJob);
    });
    element('download-jobs-history')?.addEventListener('click', event => {
        const downloadBtn = event.target.closest('[data-download-job]');
        if (downloadBtn) {
            saveQueuedJob(downloadBtn.dataset.downloadJob, downloadBtn.dataset.downloadName);
            return;
        }
        const cancelBtn = event.target.closest('[data-cancel-job]');
        if (cancelBtn) cancelDownloadJob(cancelBtn.dataset.cancelJob);
    });
    void refreshDownloadJobs();
    window.setInterval(pollDownloadJobsTick, 1000);
}

if (typeof document !== 'undefined') {
    window.requestRecordingDownload = requestDownload;
    window.refreshDownloadJobs = refreshDownloadJobs;
    window.cancelDownloadJob = cancelDownloadJob;
    initialize();
}
