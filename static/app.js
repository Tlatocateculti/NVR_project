    let dvrDatabase = [];
    let deviceDatabase = [];
    let deviceCategories = [];
    let timeSyncSelectedKeys = new Set();
    let fullScanTimer = null;
    let scanResultsData = [];
    let scanSort = { column: 'ip', direction: 'asc' };
    let activeScanRequest = 0;
    let editingCameraId = null;
    let configuringDevice = null;
    let currentGridCount = 4;
    let currentGridLayoutKey = '2x2';
    let cameraViews = [];
    let activeCameraViewId = null;
    let cameraViewStatusTimer = null;
    const cameraViewDrafts = new Map();
    const enabledDvrIds = new Set();     // ID włączonych kontrolerów z lewego panelu
    const enabledCameraIds = new Set();
    let deviceSelectionStorageKey = null;
    const collapsedCategoryIds = new Set(); // ID zwiniętych kategorii w lewym panelu
    let collapsedCategoriesStorageKey = null;
    let sidebarSearchQuery = '';
    const CATEGORY_HOLD_DURATION_MS = 5000;
    const CATEGORY_HOLD_VISUAL_DELAY_MS = 180;
    let categoryHoldSuppressClick = false;
    const activePeerConnections = {};    // cellIndex -> RTCPeerConnection
    const cellStreamQuality = {};        // cellIndex -> 2 (SD) lub 1 (HQ)
    const cellLiveRetryTimers = {};
    const cellLiveRetryCounts = {};
    const cellActiveSelection = {};      // cellIndex -> { key: "dvrId:channel", label: "..." }
    const cellHqFallback = {};           // cellIndex -> HQ failed; currently showing SD
    const cellStreamSourceInfo = {};     // cellIndex -> { mode: 'direct'|'nvr_relay', cameraIp: '...', reason: '...' }
    const channelConnectionState = new Map(); // "dvrId:channel" -> true/false, NVR status only

    // Stan modułu Nagrania
    let calCurrentYear = 2026;
    let calCurrentMonth = 10;           // 1-12
    let calSelectedDay = 27;            // Domyślnie dzisiejszy dzień
    let calDaysRequest = 0;
    let calHighlightedDays = new Set(); // Dni z nagraniami pobrane z NVR
    let currentRecordingsList = [];     // Lista plików nagrań dla wybranego dnia
    let currentSelectedFile = null;     // Aktualnie podglądany plik

    const monthNamesPl = [
        "Styczeń", "Luty", "Marzec", "Kwiecień", "Maj", "Czerwiec",
        "Lipiec", "Sierpień", "Wrzesień", "Październik", "Listopad", "Grudzień"
    ];

    window.onload = () => {
        // Domyślna data z zegara
        const today = new Date();
        calCurrentYear = today.getFullYear();
        calCurrentMonth = today.getMonth() + 1;
        calSelectedDay = today.getDate();

        const savedGrid = localStorage.getItem('nvr.live-grid-layout') || '2x2';
        setGrid(savedGrid);
        initTabDragging();
        // Rendering the shell must never wait for the network. These calls
        // only enrich already visible UI and can complete independently.
        void initializeApplicationData();
    };

    async function initializeApplicationData() {
        try {
            await initializeDeviceSelection();
            await refreshDvrList(false);
        } catch (error) {
            console.error('Nie udało się odświeżyć listy urządzeń:', error);
        }
        // Device status and settings are non-essential after a reload; never
        // make their latency part of the initial-page critical path.
        void loadTimeSyncSettings();
        void loadCameraViews();
        window.setTimeout(() => { void refreshChannelStatus(); void refreshStatusSummaryBadge(); }, 0);
        window.setInterval(refreshChannelStatus, 60000);
        window.setInterval(() => {
            if (document.getElementById('tab-btn-status')?.classList.contains('active')) {
                void refreshStatusView(false);
            } else {
                void refreshStatusSummaryBadge();
            }
        }, 30000);
    }

    // Przełączanie głównych zakładek bez resetowania strumieni WebRTC
    function switchMainTab(tabName) {
        if (!['live', 'recordings', 'downloads', 'devices', 'status', 'settings'].includes(tabName)) return;
        for (const name of ['live', 'recordings', 'downloads', 'devices', 'status', 'settings']) {
            document.getElementById(`tab-btn-${name}`).classList.toggle('active', name === tabName);
            document.getElementById(`view-${name}`).style.display = name === tabName
                ? (name === 'live' ? 'flex' : name === 'recordings' ? 'flex' : 'block') : 'none';
        }
        if (tabName === 'recordings') updateRecCameraSelect();
        if (tabName === 'downloads') { window.refreshDownloadJobs?.(); checkCacheSize(); }
        if (tabName === 'status') { void refreshStatusView(true); }
        if (tabName === 'settings') {
            checkCacheSize();
            renderCameraViewsSettings();
        }
    }

    function initTabDragging() {
        const nav = document.querySelector('.tabs-nav');
        let dragged = null;
        nav.querySelectorAll('.tab-btn').forEach(tab => {
            tab.addEventListener('dragstart', event => { dragged = tab; tab.classList.add('dragging'); event.dataTransfer.effectAllowed = 'move'; });
            tab.addEventListener('dragend', () => { tab.classList.remove('dragging'); dragged = null; });
            tab.addEventListener('dragover', event => {
                event.preventDefault();
                if (!dragged || dragged === tab) return;
                const box = tab.getBoundingClientRect();
                nav.insertBefore(dragged, event.clientX < box.left + box.width / 2 ? tab : tab.nextSibling);
            });
        });
    }

    function togglePasswordVisibility(inputId, button) {
        const input = document.getElementById(inputId);
        if (!input) return;
        const showing = input.type === 'text';
        input.type = showing ? 'password' : 'text';
        button.textContent = showing ? '◉' : '◉̸';
        button.title = showing ? 'Pokaż hasło' : 'Ukryj hasło';
        button.setAttribute('aria-label', button.title);
    }

    async function initializeDeviceSelection() {
        let identity = 'anonymous';
        try {
            const response = await fetch('/api/session', { cache: 'no-store' });
            const { user } = response.ok ? await response.json() : {};
            if (user?.provider && user?.subject) identity = `${user.provider}:${user.subject}`;
        } catch (_) {}
        deviceSelectionStorageKey = `nvr.device-selection.v1.${identity}`;
        collapsedCategoriesStorageKey = `nvr.collapsed-categories.v1.${identity}`;
        try {
            const savedCollapsed = JSON.parse(localStorage.getItem(collapsedCategoriesStorageKey) || 'null');
            if (Array.isArray(savedCollapsed)) {
                savedCollapsed.forEach(id => collapsedCategoryIds.add(Number(id)));
            }
        } catch (_) {}
        try {
            const saved = JSON.parse(localStorage.getItem(deviceSelectionStorageKey) || 'null');
            if (!saved) return;
            (saved.nvrs || []).forEach(id => enabledDvrIds.add(Number(id)));
            (saved.cameras || []).forEach(id => enabledCameraIds.add(Number(id)));
        } catch (_) {
            // Selection is optional; an invalid browser value means no selection.
        }
    }

    function persistCollapsedCategories() {
        if (!collapsedCategoriesStorageKey) return;
        try {
            localStorage.setItem(collapsedCategoriesStorageKey, JSON.stringify([...collapsedCategoryIds]));
        } catch (_) {}
    }

    function persistDeviceSelection() {
        if (!deviceSelectionStorageKey) return;
        try {
            localStorage.setItem(deviceSelectionStorageKey, JSON.stringify({
                nvrs: [...enabledDvrIds], cameras: [...enabledCameraIds]
            }));
        } catch (_) {}
    }

    function downloadFormatLabel() {
        return (window.nvrDownloadSettings?.format || 'avi').toUpperCase();
    }

    async function refreshDvrList() {
        const [response, devicesResponse] = await Promise.all([
            fetch('/api/dvrs', {cache: 'no-store'}),
            fetch('/api/devices', {cache: 'no-store'}),
        ]);
        if (!response.ok || !devicesResponse.ok) throw new Error('Nie udało się pobrać listy urządzeń.');
        const [dvrs, deviceData] = await Promise.all([response.json(), devicesResponse.json()]);
        dvrDatabase = dvrs;
        deviceDatabase = deviceData.devices;
        deviceCategories = deviceData.categories;

        const knownNvrs = new Set(dvrDatabase.map(dvr => dvr.id));
        const knownCameras = new Set(deviceDatabase.filter(device => device.type === 'camera').map(camera => camera.id));
        [...enabledDvrIds].forEach(id => { if (!knownNvrs.has(id)) enabledDvrIds.delete(id); });
        [...enabledCameraIds].forEach(id => { if (!knownCameras.has(id)) enabledCameraIds.delete(id); });

        renderNvrSidebar();
        updateChannelSelectors();
        updateRecCameraSelect();
        renderCategorySettings();
        renderCameraViewsSettings();
        renderCameraEditor();
        renderTimeSyncCategoryOptions();
        persistDeviceSelection();
    }

    function renderTimeSyncCategoryOptions() {
        const select = document.getElementById('time-sync-category');
        if (!select) return;
        const previous = select.value;
        select.innerHTML = deviceCategories.filter(category => !category.hidden).map(category => `<option value="${category.id}">${category.name}</option>`).join('');
        if ([...select.options].some(option => option.value === previous)) select.value = previous;
    }

    function escapeTimeUiHtml(value) {
        return String(value ?? '').replace(/[&<>"']/g, ch => ({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[ch]));
    }

    function padTime2(value) {
        return String(value).padStart(2, '0');
    }

    function currentLocalDateAndClock() {
        const now = new Date();
        return {
            date: `${now.getFullYear()}-${padTime2(now.getMonth() + 1)}-${padTime2(now.getDate())}`,
            clock: `${padTime2(now.getHours())}:${padTime2(now.getMinutes())}:${padTime2(now.getSeconds())}`,
        };
    }

    function formatDriftBadge(driftSeconds) {
        if (typeof driftSeconds !== 'number' || Number.isNaN(driftSeconds)) {
            return { text: 'Brak odchyłki', cls: 'time-badge-neutral' };
        }
        const abs = Math.abs(driftSeconds);
        const sign = driftSeconds > 0 ? '+' : (driftSeconds < 0 ? '−' : '');
        let label;
        if (abs < 60) {
            label = abs <= 2 ? `Zgodny (${driftSeconds === 0 ? '0' : sign + abs} s)` : `${sign}${abs} s`;
        } else if (abs < 3600) {
            label = `${sign}${Math.floor(abs / 60)} min ${abs % 60} s`;
        } else {
            const hrs = Math.floor(abs / 3600);
            const mins = Math.floor((abs % 3600) / 60);
            label = `${sign}${hrs} godz. ${mins} min`;
        }
        const cls = abs <= 5 ? 'time-badge-ok' : (abs <= 120 ? 'time-badge-warn' : 'time-badge-err');
        return { text: label, cls };
    }

    function formatDstLabel(timeInfo) {
        if (!timeInfo || timeInfo.dst_supported === false || typeof timeInfo.dst_enabled !== 'boolean') {
            return 'Brak obsługi';
        }
        return timeInfo.dst_enabled ? 'Włączony' : 'Wyłączony';
    }

    function normalizeGmtOptionValue(rawTz) {
        if (!rawTz) return 'auto';
        const lower = String(rawTz).trim().toLowerCase();
        if (/^gmt[+-]\d{2}:\d{2}$/.test(lower)) return lower;
        if (lower.startsWith('cet-1') || lower.startsWith('cst-1:')) return 'gmt+01:00';
        if (lower.startsWith('cest-2') || lower.startsWith('cst-2:')) return 'gmt+02:00';
        return 'auto';
    }

    function toggleTimeSyncSource() {
        const source = document.getElementById('time-sync-source').value;
        document.getElementById('time-sync-ntp-row').hidden = source !== 'ntp';
        document.getElementById('time-sync-manual-row').hidden = source !== 'manual';
        if (source === 'manual') {
            const dateInput = document.getElementById('time-sync-manual-date');
            const clockInput = document.getElementById('time-sync-manual-clock');
            if (dateInput && !dateInput.value && clockInput && !clockInput.value) {
                fillGlobalManualNow('both');
            }
        }
    }

    function fillGlobalManualNow(part = 'both') {
        const { date, clock } = currentLocalDateAndClock();
        if (part === 'both' || part === 'date') {
            document.getElementById('time-sync-manual-date').value = date;
        }
        if (part === 'both' || part === 'clock') {
            document.getElementById('time-sync-manual-clock').value = clock;
        }
    }

    async function previewTimeSource(explicitSource = null) {
        const previewEl = document.getElementById('time-sync-source-preview-values');
        if (!previewEl) return null;
        const selected = explicitSource || document.getElementById('time-sync-source').value;
        const source = selected === 'ntp' ? 'ntp' : 'container';
        const ntpServer = document.getElementById('time-sync-ntp').value.trim();
        previewEl.textContent = 'Pobieranie czasu ze źródła…';
        try {
            const params = new URLSearchParams({ source });
            if (source === 'ntp' && ntpServer) params.set('ntp_server', ntpServer);
            const response = await fetch(`/api/time-sync/source-preview?${params.toString()}`, { cache: 'no-store' });
            const body = await response.json().catch(() => ({}));
            if (!response.ok) {
                previewEl.textContent = body.detail || 'Nie udało się pobrać czasu ze źródła.';
                return null;
            }
            const srcLabel = source === 'ntp' ? `NTP (${escapeTimeUiHtml(body.ntp_server)})` : 'Serwer aplikacji';
            const seasonLabel = body.dst_active_now ? 'czas letni CEST' : 'czas zimowy CET';
            previewEl.innerHTML = `<span>Źródło: <strong>${srcLabel}</strong></span><span>Data: <strong>${escapeTimeUiHtml(body.date)}</strong></span><span>Godzina: <strong>${escapeTimeUiHtml(body.clock)}</strong></span><span>Strefa: <strong>${escapeTimeUiHtml(body.timezone)} (${seasonLabel})</strong></span>`;
            return body;
        } catch (_) {
            previewEl.textContent = 'Nie udało się połączyć z API podglądu czasu.';
            return null;
        }
    }

    async function pullSourceIntoManualFields(sourceType = 'container', part = 'both') {
        const data = await previewTimeSource(sourceType);
        if (!data) return;
        if (part === 'both' || part === 'date') {
            document.getElementById('time-sync-manual-date').value = data.date || '';
        }
        if (part === 'both' || part === 'clock') {
            document.getElementById('time-sync-manual-clock').value = data.clock || '';
        }
        document.getElementById('time-sync-source').value = 'manual';
        toggleTimeSyncSource();
    }

    function renderTimeSyncTargets() {
        const mode = document.getElementById('time-sync-target-mode').value;
        const categoryRow = document.getElementById('time-sync-category-row');
        const list = document.getElementById('time-sync-devices');
        categoryRow.hidden = mode !== 'category';
        list.hidden = mode !== 'devices';
        if (mode !== 'devices') return;
        if (!deviceDatabase.length) { list.textContent = 'Brak dołączonych urządzeń.'; return; }
        list.innerHTML = deviceDatabase.map(device => {
            const key = `${device.type}:${device.id}`;
            return `<label class="settings-checkbox"><input type="checkbox" value="${key}" ${timeSyncSelectedKeys.has(key) ? 'checked' : ''} onchange="toggleTimeSyncTarget(this)"> ${escapeTimeUiHtml(device.name)} (${escapeTimeUiHtml(device.ip)}) — ${device.type === 'camera' ? 'kamera' : 'rejestrator'}</label>`;
        }).join('');
    }

    function toggleTimeSyncTarget(input) {
        if (input.checked) timeSyncSelectedKeys.add(input.value);
        else timeSyncSelectedKeys.delete(input.value);
    }

    async function loadTimeSyncSettings() {
        try {
            const response = await fetch('/api/time-sync/settings');
            if (!response.ok) return;
            const settings = await response.json();
            document.getElementById('time-sync-source').value = settings.source;
            document.getElementById('time-sync-ntp').value = settings.ntp_server || '';
            if (settings.manual_time) {
                const raw = String(settings.manual_time).trim();
                const isoMatch = raw.match(/^(\d{4}-\d{2}-\d{2})[T ](\d{2}:\d{2}(?::\d{2})?)/);
                if (isoMatch && !raw.endsWith('Z') && !/[+-]\d{2}:\d{2}$/.test(raw)) {
                    document.getElementById('time-sync-manual-date').value = isoMatch[1];
                    document.getElementById('time-sync-manual-clock').value = isoMatch[2].length === 5 ? `${isoMatch[2]}:00` : isoMatch[2];
                } else {
                    const manual = new Date(raw);
                    if (!Number.isNaN(manual.getTime())) {
                        document.getElementById('time-sync-manual-date').value = `${manual.getFullYear()}-${padTime2(manual.getMonth() + 1)}-${padTime2(manual.getDate())}`;
                        document.getElementById('time-sync-manual-clock').value = `${padTime2(manual.getHours())}:${padTime2(manual.getMinutes())}:${padTime2(manual.getSeconds())}`;
                    }
                }
            } else {
                document.getElementById('time-sync-manual-date').value = '';
                document.getElementById('time-sync-manual-clock').value = '';
            }
            document.getElementById('time-sync-interval').value = settings.interval_minutes;
            document.getElementById('time-sync-enabled').checked = settings.enabled;
            const dstBox = document.getElementById('time-sync-dst-enabled');
            if (dstBox) dstBox.checked = settings.dst_enabled !== false;
            timeSyncSelectedKeys = new Set(settings.target_keys || []);
            document.getElementById('time-sync-target-mode').value = timeSyncSelectedKeys.size ? 'devices' : 'all';
            toggleTimeSyncSource();
            renderTimeSyncTargets();
            previewTimeSource();
        } catch (_) {}
    }

    function timeSyncTargetKeys() {
        const mode = document.getElementById('time-sync-target-mode').value;
        if (mode === 'all') return [];
        if (mode === 'devices') return [...timeSyncSelectedKeys];
        const categoryId = Number(document.getElementById('time-sync-category').value);
        const category = deviceCategories.find(item => item.id === categoryId);
        return category?.system ? [] : (category?.device_keys || []);
    }

    function composeGlobalManualTime() {
        const dateVal = document.getElementById('time-sync-manual-date').value.trim();
        let clockVal = document.getElementById('time-sync-manual-clock').value.trim();
        if (!dateVal && !clockVal) return '';
        const fallback = currentLocalDateAndClock();
        const finalDate = dateVal || fallback.date;
        if (!clockVal) clockVal = fallback.clock;
        else if (clockVal.split(':').length === 2) clockVal += ':00';
        return `${finalDate}T${clockVal}`;
    }

    async function saveTimeSyncSettings() {
        const status = document.getElementById('time-sync-status');
        const source = document.getElementById('time-sync-source').value;
        const payload = {
            source,
            ntp_server: document.getElementById('time-sync-ntp').value.trim(),
            manual_time: source === 'manual' ? composeGlobalManualTime() : '',
            interval_minutes: Number(document.getElementById('time-sync-interval').value),
            enabled: document.getElementById('time-sync-enabled').checked,
            dst_enabled: document.getElementById('time-sync-dst-enabled').checked,
            target_keys: timeSyncTargetKeys(),
        };
        status.textContent = 'Zapisywanie…';
        const response = await fetch('/api/time-sync/settings', {method:'PUT', headers:{'Content-Type':'application/json'}, body:JSON.stringify(payload)});
        const body = await response.json().catch(() => ({}));
        if (!response.ok) { status.textContent = body.detail || 'Nie udało się zapisać ustawień.'; return false; }
        timeSyncSelectedKeys = new Set(body.target_keys || []);
        status.textContent = 'Ustawienia i harmonogram zapisane.';
        return true;
    }

    async function runTimeSyncNow() {
        const status = document.getElementById('time-sync-status');
        const saved = await saveTimeSyncSettings();
        if (!saved) return;
        status.textContent = 'Synchronizacja i weryfikacja zegarów w toku…';
        const response = await fetch('/api/time-sync/run', {method:'POST'});
        const body = await response.json().catch(() => ({}));
        if (!response.ok) { status.textContent = body.detail || 'Synchronizacja nie powiodła się.'; return; }
        const tally = body.results.reduce((acc, result) => { acc[result.status] = (acc[result.status] || 0) + 1; return acc; }, {});
        const details = body.results.filter(result => result.status !== 'ok').map(result => `${result.name}: ${result.detail}`).join(' ');
        const unsupportedPart = tally.unsupported ? `, ${tally.unsupported} nieobsługiwanych` : '';
        const dstNote = body.dst_enabled ? 'DST: włączony' : 'DST: wyłączony';
        status.textContent = `Zakończono (${dstNote}): ${tally.ok || 0} zaktualizowano${unsupportedPart}, ${tally.error || 0} błędów.${details ? ' ' + details : ''}`;
        await loadAllDevicesTimeOverview(true);
    }

    async function loadAllDevicesTimeOverview(silentStatus = false) {
        const wrap = document.getElementById('time-sync-overview-wrap');
        const tbody = document.getElementById('time-sync-overview-body');
        const status = document.getElementById('time-sync-status');
        if (!wrap || !tbody) return;
        if (!silentStatus) status.textContent = 'Odczytywanie zegarów ze wszystkich urządzeń…';
        try {
            const response = await fetch('/api/time-sync/devices', { cache: 'no-store' });
            const body = await response.json().catch(() => ({}));
            if (!response.ok) {
                if (!silentStatus) status.textContent = body.detail || 'Nie udało się odczytać czasu urządzeń.';
                return;
            }
            wrap.hidden = false;
            if (!body.devices || !body.devices.length) {
                tbody.innerHTML = '<tr><td colspan="7" class="devices-result-empty">Brak zarejestrowanych urządzeń.</td></tr>';
            } else {
                tbody.innerHTML = body.devices.map(item => {
                    const typeBadge = item.type === 'camera' ? 'Kamera' : 'Rejestrator';
                    if (item.status !== 'ok' || !item.time) {
                        return `<tr>
                            <td><strong>${escapeTimeUiHtml(item.name)}</strong><div style="font-size:11px; color:#999;">${escapeTimeUiHtml(item.ip)} · ${typeBadge}</div></td>
                            <td colspan="4" style="color:#f2b8b5;">${escapeTimeUiHtml(item.detail || 'Brak odpowiedzi zegara')}</td>
                            <td><span class="time-badge time-badge-err">Błąd</span></td>
                            <td><button type="button" class="btn-compact" onclick="openDeviceConfig('${item.type}', ${item.id})">⋯ Otwórz</button></td>
                        </tr>`;
                    }
                    const t = item.time;
                    const drift = formatDriftBadge(t.drift_seconds);
                    const dstLabel = formatDstLabel(t);
                    const dstBadgeClass = t.dst_supported === false ? 'time-badge-neutral' : (t.dst_enabled ? 'time-badge-ok' : 'time-badge-neutral');
                    const tzText = (t.timezone || '—').toUpperCase();
                    const ntpHint = typeof t.ntp_enabled === 'boolean' ? (t.ntp_enabled ? `NTP: ${t.ntp_server || 'wł.'}` : 'NTP: wył.') : (item.protocol || '');
                    const safeDate = escapeTimeUiHtml(t.date || '');
                    const safeClock = escapeTimeUiHtml(t.clock || '');
                    return `<tr>
                        <td><strong>${escapeTimeUiHtml(item.name)}</strong><div style="font-size:11px; color:#999;">${escapeTimeUiHtml(item.ip)} · ${typeBadge} · ${escapeTimeUiHtml(ntpHint)}</div></td>
                        <td class="mono">${safeDate || '—'}</td>
                        <td class="mono">${safeClock || '—'}</td>
                        <td class="mono">${escapeTimeUiHtml(tzText)}</td>
                        <td><span class="time-badge ${dstBadgeClass}">${escapeTimeUiHtml(dstLabel)}</span></td>
                        <td><span class="time-badge ${drift.cls}">${escapeTimeUiHtml(drift.text)}</span></td>
                        <td style="white-space:nowrap;">
                            <button type="button" class="btn-compact" title="Skopiuj datę i czas tego urządzenia do pól ręcznych" onclick="copyOverviewTimeToManual('${safeDate}', '${safeClock}')">📥 Do pól</button>
                            <button type="button" class="btn-compact" title="Synchronizuj czas tego urządzenia" onclick="quickSyncSingleDevice('${item.type}', ${item.id}, '${escapeTimeUiHtml(item.name)}')">⚡ Sync</button>
                            <button type="button" class="btn-compact" title="Pełna konfiguracja daty, czasu i DST" onclick="openDeviceConfig('${item.type}', ${item.id})">⋯</button>
                        </td>
                    </tr>`;
                }).join('');
            }
            if (!silentStatus && body.reference) {
                status.textContent = `Odczytano stan ${body.devices.length} urządzeń (czas odniesienia: ${body.reference.date} ${body.reference.clock}, ${body.reference.timezone}).`;
            }
        } catch (_) {
            if (!silentStatus) status.textContent = 'Nie udało się pobrać stanu zegarów urządzeń.';
        }
    }

    function copyOverviewTimeToManual(dateVal, clockVal) {
        if (dateVal) document.getElementById('time-sync-manual-date').value = dateVal;
        if (clockVal) document.getElementById('time-sync-manual-clock').value = clockVal;
        document.getElementById('time-sync-source').value = 'manual';
        toggleTimeSyncSource();
        const status = document.getElementById('time-sync-status');
        if (status) status.textContent = `Pobrano do pól ręcznych: ${dateVal} ${clockVal}.`;
    }

    async function quickSyncSingleDevice(type, id, name) {
        const status = document.getElementById('time-sync-status');
        const dstEnabled = document.getElementById('time-sync-dst-enabled')?.checked ?? true;
        if (status) status.textContent = `Synchronizowanie ${name}…`;
        const response = await fetch(`/api/devices/${type}/${id}/time/sync`, {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({ mode: 'auto', dst_enabled: dstEnabled }),
        });
        const body = await response.json().catch(() => ({}));
        if (!response.ok) {
            if (status) status.textContent = `${name}: ${body.detail || 'Błąd synchronizacji.'}`;
            return;
        }
        if (status) status.textContent = `Zaktualizowano ${name}: ${body.time?.date || ''} ${body.time?.clock || ''} (${(body.time?.timezone || '').toUpperCase()}, DST: ${formatDstLabel(body.time)}).`;
        await loadAllDevicesTimeOverview(true);
    }

    async function refreshChannelStatus() {
        try {
            const response = await fetch('/api/dvrs/status', { cache: 'no-store' });
            if (!response.ok) return;
            const { channels } = await response.json();
            channelConnectionState.clear();
            for (const [dvrId, values] of Object.entries(channels || {})) {
                for (const [channel, online] of Object.entries(values || {})) {
                    channelConnectionState.set(`${dvrId}:${channel}`, online === true);
                }
            }
            updateChannelSelectors();
            updateRecCameraSelect();
        } catch (_) {
            // Keep the last known labels when an NVR is temporarily unavailable.
        }
    }

    function normalizeSidebarSearchText(value) {
        return String(value ?? '')
            .normalize('NFD')
            .replace(/[\u0300-\u036f]/g, '')
            .replace(/ł/g, 'l')
            .replace(/Ł/g, 'l')
            .toLowerCase();
    }

    function highlightSidebarText(text, rawQuery) {
        const raw = String(text ?? '');
        const tokens = normalizeSidebarSearchText(rawQuery).trim().split(/\s+/).filter(Boolean);
        if (!tokens.length || !raw) return escapeTimeUiHtml(raw);
        const norm = normalizeSidebarSearchText(raw);
        if (norm.length !== raw.length) return escapeTimeUiHtml(raw);

        const ranges = [];
        for (const token of tokens) {
            let start = 0;
            while (start < norm.length) {
                const idx = norm.indexOf(token, start);
                if (idx === -1) break;
                ranges.push([idx, idx + token.length]);
                start = idx + token.length;
            }
        }
        if (!ranges.length) return escapeTimeUiHtml(raw);
        ranges.sort((a, b) => a[0] - b[0] || b[1] - a[1]);
        const merged = [ranges[0]];
        for (let i = 1; i < ranges.length; i++) {
            const prev = merged[merged.length - 1];
            if (ranges[i][0] <= prev[1]) {
                prev[1] = Math.max(prev[1], ranges[i][1]);
            } else {
                merged.push(ranges[i]);
            }
        }
        let out = '';
        let cursor = 0;
        for (const [from, to] of merged) {
            if (from > cursor) out += escapeTimeUiHtml(raw.slice(cursor, from));
            out += `<span class="search-highlight">${escapeTimeUiHtml(raw.slice(from, to))}</span>`;
            cursor = to;
        }
        if (cursor < raw.length) out += escapeTimeUiHtml(raw.slice(cursor));
        return out;
    }

    function matchDeviceForSidebar(device, rawQuery) {
        const tokens = normalizeSidebarSearchText(rawQuery).trim().split(/\s+/).filter(Boolean);
        if (!tokens.length) return { matches: true, matchedChannels: [] };

        const deviceBlob = normalizeSidebarSearchText(
            `${device.name || ''} ${device.ip || ''}:${device.port || ''} ${device.vendor || ''} ${device.type === 'nvr' ? 'rejestrator nvr' : 'kamera'}`
        );
        const matchedChannels = [];
        let channelsBlob = '';
        if (device.type === 'nvr') {
            const dvrEntry = dvrDatabase.find(d => d.id === device.id);
            if (dvrEntry && Array.isArray(dvrEntry.channels)) {
                for (const ch of dvrEntry.channels) {
                    const chText = `kanał ${ch.channel_number} ${ch.name || ''} ${ch.camera_ip || ''}`;
                    const normCh = normalizeSidebarSearchText(chText);
                    channelsBlob += ' ' + normCh;
                    if (tokens.some(tok => normCh.includes(tok))) {
                        matchedChannels.push(ch);
                    }
                }
            }
        }
        const combined = `${deviceBlob} ${channelsBlob}`;
        const matches = tokens.every(tok => combined.includes(tok));
        const directDeviceMatch = tokens.every(tok => deviceBlob.includes(tok));
        return {
            matches,
            matchedChannels: matches && !directDeviceMatch ? matchedChannels : matchedChannels.filter(ch => {
                const normCh = normalizeSidebarSearchText(`${ch.name || ''} ${ch.camera_ip || ''}`);
                return tokens.every(tok => normCh.includes(tok));
            }),
        };
    }

    function onSidebarDeviceSearchInput(value) {
        sidebarSearchQuery = String(value ?? '');
        const clearBtn = document.getElementById('sidebar-device-search-clear');
        if (clearBtn) clearBtn.hidden = !sidebarSearchQuery.length;
        renderNvrSidebar();
    }

    function clearSidebarDeviceSearch() {
        sidebarSearchQuery = '';
        const input = document.getElementById('sidebar-device-search');
        if (input) {
            input.value = '';
            input.focus();
        }
        const clearBtn = document.getElementById('sidebar-device-search-clear');
        if (clearBtn) clearBtn.hidden = true;
        renderNvrSidebar();
    }

    function setDevicesSelection(devices, checked) {
        devices.forEach(device => {
            const set = device.type === 'nvr' ? enabledDvrIds : enabledCameraIds;
            if (checked) set.add(device.id);
            else set.delete(device.id);
        });
        persistDeviceSelection();
        renderNvrSidebar();
        updateChannelSelectors();
        updateRecCameraSelect();
    }

    function attachCategorySummaryInteractions(group, summary, category, visibleDevices, hasActiveSearch) {
        const progressEl = summary.querySelector('.category-hold-progress');
        const holdHintEl = summary.querySelector('.category-hold-hint');
        let rafId = null;
        let holdStart = 0;
        let isHolding = false;
        let suppressNextClick = false;

        function cancelHold() {
            isHolding = false;
            if (rafId !== null) {
                cancelAnimationFrame(rafId);
                rafId = null;
            }
            if (progressEl) progressEl.style.width = '0%';
            if (holdHintEl) {
                holdHintEl.hidden = true;
                holdHintEl.textContent = '';
            }
        }

        summary.addEventListener('pointerdown', (e) => {
            if (e.button !== 0 || e.target.closest('input, button')) return;
            if (!visibleDevices.length) return;
            cancelHold();
            isHolding = true;
            holdStart = performance.now();
            const currentlySelected = visibleDevices.filter(d =>
                d.type === 'nvr' ? enabledDvrIds.has(d.id) : enabledCameraIds.has(d.id)
            ).length;
            const willSelectAll = !(currentlySelected === visibleDevices.length);

            const tick = (now) => {
                if (!isHolding) return;
                const elapsed = now - holdStart;
                if (elapsed >= CATEGORY_HOLD_VISUAL_DELAY_MS) {
                    const pct = Math.min(100, (elapsed / CATEGORY_HOLD_DURATION_MS) * 100);
                    if (progressEl) progressEl.style.width = `${pct.toFixed(1)}%`;
                    if (holdHintEl) {
                        const remSec = Math.max(0, (CATEGORY_HOLD_DURATION_MS - elapsed) / 1000).toFixed(1);
                        holdHintEl.hidden = false;
                        holdHintEl.textContent = `${willSelectAll ? 'Zaznacz' : 'Odznacz'} za ${remSec} s`;
                    }
                }
                if (elapsed >= CATEGORY_HOLD_DURATION_MS) {
                    cancelHold();
                    suppressNextClick = true;
                    categoryHoldSuppressClick = true;
                    const clearGlobalHoldFlag = () => {
                        window.removeEventListener('pointerup', clearGlobalHoldFlag, true);
                        window.removeEventListener('pointercancel', clearGlobalHoldFlag, true);
                        window.setTimeout(() => { categoryHoldSuppressClick = false; }, 120);
                    };
                    window.addEventListener('pointerup', clearGlobalHoldFlag, true);
                    window.addEventListener('pointercancel', clearGlobalHoldFlag, true);
                    setDevicesSelection(visibleDevices, willSelectAll);
                    return;
                }
                rafId = requestAnimationFrame(tick);
            };
            rafId = requestAnimationFrame(tick);
        });

        summary.addEventListener('pointerup', cancelHold);
        summary.addEventListener('pointerleave', cancelHold);
        summary.addEventListener('pointercancel', cancelHold);
        summary.addEventListener('contextmenu', (e) => {
            if (isHolding || suppressNextClick || categoryHoldSuppressClick) e.preventDefault();
        });

        summary.addEventListener('click', (e) => {
            if (e.target.closest('input, button')) return;
            e.preventDefault();
            cancelHold();
            if (suppressNextClick || categoryHoldSuppressClick) {
                suppressNextClick = false;
                categoryHoldSuppressClick = false;
                return;
            }
            const nextOpen = !group.open;
            group.open = nextOpen;
            if (!hasActiveSearch) {
                if (nextOpen) collapsedCategoryIds.delete(category.id);
                else collapsedCategoryIds.add(category.id);
                persistCollapsedCategories();
            }
        });
    }

    function renderNvrSidebar() {
        const listEl = document.getElementById('nvr-list');
        const metaEl = document.getElementById('sidebar-search-meta');
        if (!listEl) return;
        if (!deviceDatabase.length) {
            if (metaEl) metaEl.hidden = true;
            listEl.innerHTML = '<div style="color: #888; font-size: 13px;">Brak zapisanych urządzeń. Dodaj je w zakładce „Urządzenia”.</div>';
            return;
        }

        const prevScrollTop = listEl.scrollTop;
        const trimmedQuery = sidebarSearchQuery.trim();
        const hasActiveSearch = trimmedQuery.length > 0;
        const uniqueMatchedKeys = new Set();
        let renderedCategories = 0;

        listEl.innerHTML = '';
        deviceCategories.filter(category => !category.hidden).forEach(category => {
            const allGroupDevices = category.system
                ? deviceDatabase
                : deviceDatabase.filter(device => category.device_keys.includes(`${device.type}:${device.id}`));

            const evaluated = allGroupDevices.map(device => ({
                device,
                ...matchDeviceForSidebar(device, trimmedQuery),
            }));
            const visibleEntries = hasActiveSearch ? evaluated.filter(entry => entry.matches) : evaluated;
            if (hasActiveSearch && !visibleEntries.length) return;

            const visibleDevices = visibleEntries.map(entry => entry.device);
            visibleDevices.forEach(d => uniqueMatchedKeys.add(`${d.type}:${d.id}`));

            const selectedCount = visibleDevices.filter(device =>
                device.type === 'nvr' ? enabledDvrIds.has(device.id) : enabledCameraIds.has(device.id)
            ).length;

            const group = document.createElement('details');
            group.className = 'device-category';
            group.open = hasActiveSearch ? true : !collapsedCategoryIds.has(category.id);

            const allChecked = visibleDevices.length > 0 && selectedCount === visibleDevices.length;
            const countLabel = hasActiveSearch && visibleDevices.length !== allGroupDevices.length
                ? `${selectedCount}/${visibleDevices.length}`
                : `${selectedCount}/${allGroupDevices.length}`;

            group.innerHTML = `
                <summary title="Kliknij, aby rozwinąć/zwinąć · Przytrzymaj 5 s na nazwie kategorii, aby zaznaczyć lub odznaczyć wszystkie w tej kategorii">
                    <span class="category-hold-progress" aria-hidden="true"></span>
                    <div class="device-category-row">
                        <div class="device-category-title-wrap">
                            <span class="category-chevron" aria-hidden="true">▸</span>
                            <span class="device-category-name">${escapeTimeUiHtml(category.name)}</span>
                            <span class="category-hold-hint" hidden></span>
                        </div>
                        <span class="device-category-actions">
                            <input type="checkbox" ${allChecked ? 'checked' : ''} ${!visibleDevices.length ? 'disabled' : ''}
                                   title="Zaznacz lub odznacz wszystkie urządzenia w kategorii „${escapeTimeUiHtml(category.name)}”"
                                   aria-label="Zaznacz wszystkie w kategorii ${escapeTimeUiHtml(category.name)}">
                            <span>${countLabel}</span>
                        </span>
                    </div>
                </summary>
                <div class="nvr-list"></div>
            `;

            const summaryEl = group.querySelector('summary');
            const catCheckbox = summaryEl.querySelector('input[type="checkbox"]');
            if (catCheckbox) {
                catCheckbox.indeterminate = selectedCount > 0 && selectedCount < visibleDevices.length;
                catCheckbox.addEventListener('click', (e) => e.stopPropagation());
                catCheckbox.addEventListener('change', (e) => {
                    e.stopPropagation();
                    setDevicesSelection(visibleDevices, catCheckbox.checked);
                });
            }
            attachCategorySummaryInteractions(group, summaryEl, category, visibleDevices, hasActiveSearch);

            const groupList = group.querySelector('.nvr-list');
            visibleEntries.forEach(({ device, matchedChannels }) => {
                const isChecked = device.type === 'nvr' ? enabledDvrIds.has(device.id) : enabledCameraIds.has(device.id);
                const chCount = device.channels_count || 1;
                const item = document.createElement('div');
                item.className = `nvr-item ${isChecked ? 'active' : ''}`;
                item.onclick = (e) => { if (!e.target.closest('input, button')) toggleDeviceSelection(device.type, device.id); };
                const deviceLabel = `${device.type === 'nvr' ? 'Rejestrator' : 'Kamera'}${device.vendor ? ` (${device.vendor})` : ''}`;
                const titleHtml = hasActiveSearch ? highlightSidebarText(device.name, trimmedQuery) : escapeTimeUiHtml(device.name);
                const ipPortText = `${device.ip}:${device.port}`;
                const ipPortHtml = hasActiveSearch ? highlightSidebarText(ipPortText, trimmedQuery) : escapeTimeUiHtml(ipPortText);

                let channelHintHtml = '';
                if (hasActiveSearch && matchedChannels.length) {
                    const preview = matchedChannels.slice(0, 3).map(ch => {
                        const rawCh = `Kan. ${ch.channel_number}: ${ch.name || ''}${ch.camera_ip ? ` (${ch.camera_ip})` : ''}`;
                        return highlightSidebarText(rawCh, trimmedQuery);
                    }).join('<br>↳ ');
                    const more = matchedChannels.length > 3 ? ` <span style="color:#888;">(+${matchedChannels.length - 3})</span>` : '';
                    channelHintHtml = `<div class="nvr-channel-matches">↳ ${preview}${more}</div>`;
                }

                item.innerHTML = `
                    <input type="checkbox" ${isChecked ? 'checked' : ''} onchange="toggleDeviceSelection('${device.type}', ${device.id})">
                    <div class="nvr-info">
                        <span class="nvr-title" title="${escapeTimeUiHtml(device.name)}">${titleHtml}</span>
                        <span class="nvr-meta">${ipPortHtml} · ${chCount} ${device.type === 'nvr' ? 'kan.' : 'kamera'}</span>
                        <span class="device-type">${escapeTimeUiHtml(deviceLabel)}</span>
                        ${channelHintHtml}
                    </div>
                    <button class="device-menu" title="Konfiguracja ${escapeTimeUiHtml(device.name)}" aria-label="Konfiguracja ${escapeTimeUiHtml(device.name)}" onclick="openDeviceConfig('${device.type}', ${device.id})">⋯</button>
                `;
                groupList.appendChild(item);
            });
            listEl.appendChild(group);
            renderedCategories += 1;
        });

        if (hasActiveSearch) {
            if (metaEl) {
                metaEl.hidden = false;
                metaEl.textContent = `Znaleziono: ${uniqueMatchedKeys.size} z ${deviceDatabase.length} urządzeń`;
            }
            if (!renderedCategories) {
                listEl.innerHTML = `<div style="color: #999; font-size: 12.5px; padding: 12px 6px; text-align: center;">Brak urządzeń pasujących do frazy „${escapeTimeUiHtml(trimmedQuery)}”.</div>`;
            }
        } else if (metaEl) {
            metaEl.hidden = true;
            metaEl.textContent = '';
        }

        listEl.scrollTop = prevScrollTop;
    }

    function toggleNvrSelection(dvrId) {
        toggleDeviceSelection('nvr', dvrId);
    }
    function resetDeviceTimeReadout() {
        document.getElementById('device-read-date').textContent = '—';
        document.getElementById('device-read-clock').textContent = '—';
        document.getElementById('device-read-tz').textContent = '—';
        document.getElementById('device-read-dst').textContent = '—';
        const badge = document.getElementById('device-time-drift-badge');
        badge.className = 'time-badge time-badge-neutral';
        badge.textContent = 'Odczytywanie…';
        document.getElementById('device-time-readout-meta').textContent = 'Pobieranie aktualnego czasu z urządzenia…';
        document.getElementById('device-time-date').value = '';
        document.getElementById('device-time-clock').value = '';
        document.getElementById('device-time-tz').value = 'auto';
        const dstInput = document.getElementById('device-time-dst');
        dstInput.disabled = false;
        dstInput.checked = document.getElementById('time-sync-dst-enabled')?.checked ?? true;
    }

    function renderDeviceTimeReadout(sourceName, timeInfo, fillPart = 'both') {
        if (!timeInfo) return;
        document.getElementById('device-read-date').textContent = timeInfo.date || '—';
        document.getElementById('device-read-clock').textContent = timeInfo.clock || '—';
        document.getElementById('device-read-tz').textContent = (timeInfo.timezone || '—').toUpperCase();
        document.getElementById('device-read-dst').textContent = formatDstLabel(timeInfo);

        const drift = formatDriftBadge(timeInfo.drift_seconds);
        const badge = document.getElementById('device-time-drift-badge');
        badge.className = `time-badge ${drift.cls}`;
        badge.textContent = drift.text;

        const metaParts = [];
        if (sourceName) metaParts.push(`Protokół: ${sourceName}`);
        if (typeof timeInfo.ntp_enabled === 'boolean') {
            metaParts.push(timeInfo.ntp_enabled
                ? `Wewnętrzny NTP: włączony${timeInfo.ntp_server ? ` (${timeInfo.ntp_server})` : ''}`
                : 'Wewnętrzny NTP: wyłączony');
        }
        document.getElementById('device-time-readout-meta').textContent = metaParts.join(' · ') || 'Odczytano bezpośrednio z urządzenia.';

        if ((fillPart === 'both' || fillPart === 'date') && timeInfo.date) {
            document.getElementById('device-time-date').value = timeInfo.date;
        }
        if ((fillPart === 'both' || fillPart === 'clock') && timeInfo.clock) {
            document.getElementById('device-time-clock').value = timeInfo.clock;
        }
        if (fillPart === 'both') {
            const tzSelect = document.getElementById('device-time-tz');
            const normalized = normalizeGmtOptionValue(timeInfo.timezone);
            if ([...tzSelect.options].some(opt => opt.value === normalized)) {
                tzSelect.value = normalized;
            }
            const dstInput = document.getElementById('device-time-dst');
            if (timeInfo.dst_supported === false) {
                dstInput.checked = false;
                dstInput.disabled = true;
            } else {
                dstInput.disabled = false;
                if (typeof timeInfo.dst_enabled === 'boolean') {
                    dstInput.checked = timeInfo.dst_enabled;
                }
            }
        }
    }

    function fillDeviceModalNow(part = 'both') {
        const { date, clock } = currentLocalDateAndClock();
        if (part === 'both' || part === 'date') {
            document.getElementById('device-time-date').value = date;
        }
        if (part === 'both' || part === 'clock') {
            document.getElementById('device-time-clock').value = clock;
        }
        const status = document.getElementById('device-time-status');
        if (status) status.textContent = 'Wstawiono bieżący czas lokalny do pól edycji.';
    }

    let managedNvrChannelsState = { dvrId: null, channels: [], supportedProtocols: ['QUVII', 'Kenik', 'onvif', 'rtsp'] };
    let activeChannelLoadToken = 0;

    function formatChannelDeltaText(deltaSeconds) {
        if (typeof deltaSeconds !== 'number' || Number.isNaN(deltaSeconds)) return '';
        const abs = Math.abs(deltaSeconds);
        const sign = deltaSeconds > 0 ? '+' : (deltaSeconds < 0 ? '−' : '');
        if (abs < 60) return `${sign}${abs} s`;
        if (abs < 3600) return `${sign}${Math.floor(abs / 60)} min ${abs % 60} s`;
        const hrs = Math.floor(abs / 3600);
        const mins = Math.floor((abs % 3600) / 60);
        const secs = abs % 60;
        return `${sign}${hrs} godz. ${mins} min${secs ? ` ${secs} s` : ''}`;
    }

    function channelDropdownLabel(ch) {
        const stateText = ch.connected ? 'połączona' : (ch.ip ? 'offline' : 'nieprzypisany');
        const ipPart = ch.ip ? `${ch.ip} · ` : '';
        return `Kanał ${ch.channel_number} — ${ch.name || `Kanał ${ch.channel_number}`} (${ipPart}${stateText})`;
    }

    function resetNvrChannelEditorUi() {
        activeChannelLoadToken += 1;
        managedNvrChannelsState = { dvrId: null, channels: [], supportedProtocols: ['QUVII', 'Kenik', 'onvif', 'rtsp'] };
        document.getElementById('nvr-channel-select').innerHTML = '<option value="">Ładowanie listy kanałów…</option>';
        const connBadge = document.getElementById('ch-edit-conn-badge');
        connBadge.className = 'time-badge time-badge-neutral';
        connBadge.textContent = '…';
        document.getElementById('ch-edit-thumb-img').hidden = true;
        document.getElementById('ch-edit-thumb-img').removeAttribute('src');
        document.getElementById('ch-edit-thumb-placeholder').hidden = false;
        document.getElementById('ch-edit-thumb-placeholder').textContent = 'Ładowanie informacji o kanale…';
        document.getElementById('ch-edit-name').value = '';
        document.getElementById('ch-edit-ip').value = '';
        document.getElementById('ch-edit-port').value = '34567';
        document.getElementById('ch-edit-user').value = 'admin';
        document.getElementById('ch-edit-pass').value = '';
        document.getElementById('ch-edit-timesync').checked = true;
        document.getElementById('ch-edit-osd-time').checked = false;
        document.getElementById('ch-edit-osd-name').checked = false;
        document.getElementById('ch-edit-osd-time').disabled = true;
        document.getElementById('ch-edit-osd-name').disabled = true;
        document.getElementById('ch-edit-cam-clock').textContent = '—';
        document.getElementById('ch-edit-nvr-clock').textContent = '—';
        document.getElementById('ch-edit-time-mismatch').hidden = true;
        document.getElementById('ch-edit-time-status').textContent = '';
        document.getElementById('ch-edit-meta').textContent = '';
        document.getElementById('ch-edit-status').textContent = '';
    }

    function populateChannelProtocolOptions(protocols, selectedProto) {
        const select = document.getElementById('ch-edit-protocol');
        const list = [...(protocols || ['QUVII', 'Kenik', 'onvif', 'rtsp'])];
        if (selectedProto && !list.some(p => p.toLowerCase() === selectedProto.toLowerCase())) {
            list.unshift(selectedProto);
        }
        select.innerHTML = list.map(proto => `<option value="${escapeTimeUiHtml(proto)}">${escapeTimeUiHtml(proto.toUpperCase())}</option>`).join('');
        const match = list.find(p => p.toLowerCase() === String(selectedProto || '').toLowerCase());
        if (match) select.value = match;
    }

    function applyChannelFormValues(ch) {
        document.getElementById('ch-edit-heading').textContent = `Parametry kanału ${ch.channel_number}`;
        document.getElementById('ch-edit-name').value = ch.name || '';
        document.getElementById('ch-edit-ip').value = ch.ip || '';
        document.getElementById('ch-edit-port').value = ch.port || 34567;
        document.getElementById('ch-edit-user').value = ch.user || 'admin';
        document.getElementById('ch-edit-pass').value = '';
        document.getElementById('ch-edit-pass').placeholder = ch.has_password
            ? 'Zapisane w NVR — pozostaw puste, aby nie zmieniać'
            : 'Wpisz hasło kamery';
        document.getElementById('ch-edit-timesync').checked = ch.timesync !== false;
        populateChannelProtocolOptions(managedNvrChannelsState.supportedProtocols, ch.protocol);

        const connBadge = document.getElementById('ch-edit-conn-badge');
        if (ch.connected) {
            connBadge.className = 'time-badge time-badge-ok';
            connBadge.textContent = 'Połączona';
        } else if (ch.ip) {
            connBadge.className = 'time-badge time-badge-err';
            connBadge.textContent = 'Offline';
        } else {
            connBadge.className = 'time-badge time-badge-neutral';
            connBadge.textContent = 'Nieprzypisany';
        }

        const metaParts = [];
        if (ch.model) metaParts.push(`Model: ${ch.model}`);
        if (ch.main_resolution) metaParts.push(`Główny: ${ch.main_resolution}`);
        if (ch.sub_resolution) metaParts.push(`Pomocniczy: ${ch.sub_resolution}`);
        document.getElementById('ch-edit-meta').textContent = metaParts.join(' · ');

        const osdBadge = document.getElementById('ch-edit-osd-badge');
        const osdTime = document.getElementById('ch-edit-osd-time');
        const osdName = document.getElementById('ch-edit-osd-name');
        if (ch.osd_supported) {
            osdTime.disabled = false;
            osdName.disabled = false;
            osdTime.checked = Boolean(ch.osd_show_time);
            osdName.checked = Boolean(ch.osd_show_name);
            osdBadge.className = 'time-badge time-badge-ok';
            osdBadge.textContent = 'Aktywne OSD';
        } else if (ch.osd_supported === false) {
            osdTime.disabled = true;
            osdName.disabled = true;
            osdTime.checked = false;
            osdName.checked = false;
            osdBadge.className = 'time-badge time-badge-neutral';
            osdBadge.textContent = 'Brak OSD';
        } else {
            osdBadge.className = 'time-badge time-badge-neutral';
            osdBadge.textContent = 'Odczyt OSD…';
        }
    }

    async function loadNvrManagedChannels(dvrId, keepChannelNumber = null) {
        const select = document.getElementById('nvr-channel-select');
        const status = document.getElementById('ch-edit-status');
        try {
            const response = await fetch(`/api/dvrs/${dvrId}/channels/manage`, { cache: 'no-store' });
            const body = await response.json().catch(() => ({}));
            if (!configuringDevice || configuringDevice.type !== 'nvr' || configuringDevice.id !== dvrId) return;
            if (!response.ok) {
                select.innerHTML = '<option value="">Błąd odczytu kanałów</option>';
                status.textContent = body.detail || 'Nie udało się pobrać listy kanałów z rejestratora.';
                return;
            }
            managedNvrChannelsState = {
                dvrId,
                recorderOnline: body.recorder_online !== false,
                channels: body.channels || [],
                supportedProtocols: body.supported_protocols || ['QUVII', 'Kenik', 'onvif', 'rtsp'],
            };
            if (body.recorder_online === false) {
                status.textContent = 'Rejestrator jest obecnie offline — pokazano zapisaną listę kanałów.';
            }
            if (!managedNvrChannelsState.channels.length) {
                select.innerHTML = '<option value="">Brak kanałów w rejestratorze</option>';
                return;
            }
            select.innerHTML = managedNvrChannelsState.channels
                .map(ch => `<option value="${ch.channel_number}">${escapeTimeUiHtml(channelDropdownLabel(ch))}</option>`)
                .join('');
            const preferred = (
                (keepChannelNumber && managedNvrChannelsState.channels.find(c => c.channel_number === Number(keepChannelNumber)))
                || managedNvrChannelsState.channels.find(c => c.connected)
                || managedNvrChannelsState.channels[0]
            );
            select.value = String(preferred.channel_number);
            await selectNvrManagedChannel(preferred.channel_number);
        } catch (_) {
            select.innerHTML = '<option value="">Błąd połączenia z rejestratorem</option>';
        }
    }

    async function reloadNvrManagedChannels() {
        if (!configuringDevice || configuringDevice.type !== 'nvr') return;
        const currentCh = Number(document.getElementById('nvr-channel-select').value) || null;
        await loadNvrManagedChannels(configuringDevice.id, currentCh);
    }

    async function selectNvrManagedChannel(channelNumber) {
        if (!configuringDevice || configuringDevice.type !== 'nvr') return;
        const chNum = Number(channelNumber);
        if (!chNum) return;
        const dvrId = configuringDevice.id;
        const token = ++activeChannelLoadToken;
        document.getElementById('ch-edit-status').textContent = '';
        document.getElementById('ch-edit-time-status').textContent = '';

        const cached = managedNvrChannelsState.channels.find(c => c.channel_number === chNum);
        if (cached) {
            applyChannelFormValues(cached);
        }

        // Load substream thumbnail if connected (or if IP configured)
        if (cached && cached.connected) {
            refreshSelectedChannelThumbnail(token);
        } else {
            const img = document.getElementById('ch-edit-thumb-img');
            const ph = document.getElementById('ch-edit-thumb-placeholder');
            img.hidden = true;
            img.removeAttribute('src');
            ph.hidden = false;
            ph.textContent = cached && cached.ip
                ? 'Kamera niepodłączona (offline) — miniatura z kanału pomocniczego niedostępna.'
                : 'Kanał nieprzypisany — wpisz adres IP, login i hasło kamery.';
        }

        if (managedNvrChannelsState.recorderOnline === false) {
            const badge = document.getElementById('ch-edit-time-badge');
            badge.className = 'time-badge time-badge-err';
            badge.textContent = 'Rejestrator offline';
            document.getElementById('ch-edit-osd-badge').textContent = 'Offline';
            return;
        }

        // Fetch full channel detail (live OSD checkboxes) + camera vs NVR clock check in parallel
        const detailPromise = fetch(`/api/dvrs/${dvrId}/channels/${chNum}/detail`, { cache: 'no-store' })
            .then(async res => ({ ok: res.ok, body: await res.json().catch(() => ({})) }))
            .catch(() => ({ ok: false, body: {} }));

        checkSelectedChannelCameraTime(token);

        const detailRes = await detailPromise;
        if (token !== activeChannelLoadToken || !configuringDevice || configuringDevice.id !== dvrId) return;
        if (detailRes.ok && detailRes.body.channel) {
            const updatedCh = detailRes.body.channel;
            const idx = managedNvrChannelsState.channels.findIndex(c => c.channel_number === chNum);
            if (idx !== -1) managedNvrChannelsState.channels[idx] = updatedCh;
            applyChannelFormValues(updatedCh);
            if (updatedCh.connected && document.getElementById('ch-edit-thumb-img').hidden) {
                refreshSelectedChannelThumbnail(token);
            }
        }
    }

    function refreshSelectedChannelThumbnail(expectedToken = null) {
        if (!configuringDevice || configuringDevice.type !== 'nvr') return;
        const chNum = Number(document.getElementById('nvr-channel-select').value);
        if (!chNum) return;
        const dvrId = configuringDevice.id;
        const token = expectedToken || activeChannelLoadToken;
        const img = document.getElementById('ch-edit-thumb-img');
        const ph = document.getElementById('ch-edit-thumb-placeholder');
        ph.hidden = false;
        ph.textContent = 'Pobieranie miniatury z kanału pomocniczego…';
        img.hidden = true;

        const probeUrl = `/api/dvrs/${dvrId}/channels/${chNum}/thumbnail?t=${Date.now()}`;
        img.onload = () => {
            if (token !== activeChannelLoadToken) return;
            ph.hidden = true;
            img.hidden = false;
        };
        img.onerror = () => {
            if (token !== activeChannelLoadToken) return;
            img.hidden = true;
            ph.hidden = false;
            ph.textContent = 'Brak obrazu ze strumienia pomocniczego (kamera offline lub brak podstrumienia).';
        };
        img.src = probeUrl;
    }

    function renderChannelCameraClockComparison(body) {
        const badge = document.getElementById('ch-edit-time-badge');
        const camEl = document.getElementById('ch-edit-cam-clock');
        const nvrEl = document.getElementById('ch-edit-nvr-clock');
        const alertEl = document.getElementById('ch-edit-time-mismatch');
        const syncBtn = document.getElementById('ch-edit-sync-time-btn');

        const nvrStr = body.nvr_time ? `${body.nvr_time.date || ''} ${body.nvr_time.clock || ''}`.trim() : '—';
        nvrEl.textContent = nvrStr || '—';

        if (!body.configured) {
            camEl.textContent = 'brak kamery';
            badge.className = 'time-badge time-badge-neutral';
            badge.textContent = 'Brak IP';
            alertEl.hidden = true;
            syncBtn.disabled = true;
            return;
        }
        syncBtn.disabled = false;

        if (!body.camera_time) {
            camEl.textContent = 'brak bezpośredniego odczytu';
            badge.className = 'time-badge time-badge-neutral';
            badge.textContent = body.timesync ? 'Sync przez NVR' : 'Brak odczytu';
            alertEl.hidden = true;
            document.getElementById('ch-edit-time-status').textContent = body.camera_error || '';
            return;
        }

        const camStr = `${body.camera_time.date || ''} ${body.camera_time.clock || ''}`.trim();
        camEl.textContent = `${camStr}${body.camera_protocol ? ` (${body.camera_protocol})` : ''}`;
        const deltaText = formatChannelDeltaText(body.delta_seconds);

        if (body.mismatch) {
            badge.className = 'time-badge time-badge-err';
            badge.textContent = `⚠ Różnica ${deltaText}`;
            alertEl.hidden = false;
            alertEl.textContent = `⚠ Uwaga: kamera ma inny czas niż rejestrator (odchyłka: ${deltaText}). Kliknij „Ustaw czas kamery z rejestratora”, aby wyrównać zegar.`;
        } else {
            badge.className = 'time-badge time-badge-ok';
            badge.textContent = `✓ Zgodny (${body.delta_seconds === 0 ? '0 s' : deltaText})`;
            alertEl.hidden = true;
        }
    }

    async function checkSelectedChannelCameraTime(expectedToken = null) {
        if (!configuringDevice || configuringDevice.type !== 'nvr') return;
        const chNum = Number(document.getElementById('nvr-channel-select').value);
        if (!chNum) return;
        const dvrId = configuringDevice.id;
        const token = expectedToken || activeChannelLoadToken;
        const badge = document.getElementById('ch-edit-time-badge');
        badge.className = 'time-badge time-badge-neutral';
        badge.textContent = 'Sprawdzanie…';
        document.getElementById('ch-edit-time-mismatch').hidden = true;
        try {
            const response = await fetch(`/api/dvrs/${dvrId}/channels/${chNum}/time`, { cache: 'no-store' });
            const body = await response.json().catch(() => ({}));
            if (token !== activeChannelLoadToken || !configuringDevice || configuringDevice.id !== dvrId) return;
            if (!response.ok) {
                badge.className = 'time-badge time-badge-err';
                badge.textContent = 'Błąd';
                document.getElementById('ch-edit-time-status').textContent = body.detail || 'Nie udało się porównać czasu.';
                return;
            }
            renderChannelCameraClockComparison(body);
        } catch (_) {
            if (token !== activeChannelLoadToken) return;
            badge.className = 'time-badge time-badge-err';
            badge.textContent = 'Błąd sieci';
        }
    }

    async function syncSelectedChannelCameraTime() {
        if (!configuringDevice || configuringDevice.type !== 'nvr') return;
        const chNum = Number(document.getElementById('nvr-channel-select').value);
        if (!chNum) return;
        const dvrId = configuringDevice.id;
        const status = document.getElementById('ch-edit-time-status');
        const typedPassword = document.getElementById('ch-edit-pass').value;
        status.textContent = 'Synchronizowanie zegara kamery z czasem rejestratora…';
        try {
            const response = await fetch(`/api/dvrs/${dvrId}/channels/${chNum}/time/sync`, {
                method: 'POST',
                headers: { 'Content-Type': 'application/json' },
                body: JSON.stringify({ password: typedPassword }),
            });
            const body = await response.json().catch(() => ({}));
            if (!response.ok) {
                status.textContent = body.detail || 'Nie udało się ustawić czasu kamery.';
                return;
            }
            renderChannelCameraClockComparison(body);
            status.textContent = '✓ Ustawiono i zweryfikowano czas kamery zgodnie z rejestratorem.';
        } catch (_) {
            status.textContent = 'Błąd połączenia podczas synchronizacji czasu kamery.';
        }
    }

    async function saveSelectedNvrChannel() {
        if (!configuringDevice || configuringDevice.type !== 'nvr') return;
        const chNum = Number(document.getElementById('nvr-channel-select').value);
        if (!chNum) return;
        const dvrId = configuringDevice.id;
        const status = document.getElementById('ch-edit-status');
        const osdTime = document.getElementById('ch-edit-osd-time');
        const osdName = document.getElementById('ch-edit-osd-name');
        const payload = {
            name: document.getElementById('ch-edit-name').value.trim(),
            ip: document.getElementById('ch-edit-ip').value.trim(),
            port: Number(document.getElementById('ch-edit-port').value) || 34567,
            user: document.getElementById('ch-edit-user').value.trim() || 'admin',
            password: document.getElementById('ch-edit-pass').value,
            protocol: document.getElementById('ch-edit-protocol').value,
            timesync: document.getElementById('ch-edit-timesync').checked,
            osd_show_time: osdTime.disabled ? null : osdTime.checked,
            osd_show_name: osdName.disabled ? null : osdName.checked,
        };
        status.textContent = `Zapisywanie konfiguracji kanału ${chNum} w rejestratorze…`;
        try {
            const response = await fetch(`/api/dvrs/${dvrId}/channels/${chNum}`, {
                method: 'PUT',
                headers: { 'Content-Type': 'application/json' },
                body: JSON.stringify(payload),
            });
            const body = await response.json().catch(() => ({}));
            if (!response.ok) {
                status.textContent = body.detail || 'Nie udało się zapisać zmian kanału.';
                return;
            }
            if (body.channel) {
                const idx = managedNvrChannelsState.channels.findIndex(c => c.channel_number === chNum);
                if (idx !== -1) managedNvrChannelsState.channels[idx] = body.channel;
                const select = document.getElementById('nvr-channel-select');
                const opt = select.querySelector(`option[value="${chNum}"]`);
                if (opt) opt.textContent = channelDropdownLabel(body.channel);
                applyChannelFormValues(body.channel);
                if (body.channel.connected || body.channel.ip) {
                    refreshSelectedChannelThumbnail();
                    checkSelectedChannelCameraTime();
                }
            }
            status.textContent = `✓ Zapisano ustawienia kanału ${chNum} (kamera, nazwa i nakładki OSD).`;
            await refreshDvrList();
            await refreshChannelStatus();
        } catch (_) {
            status.textContent = 'Błąd połączenia podczas zapisywania kanału.';
        }
    }

    async function openDeviceConfig(type, id) {
        const response = await fetch(`/api/devices/${type}/${id}/config`);
        if (!response.ok) { const error = await response.json(); return alert(error.detail || 'Nie udało się pobrać konfiguracji.'); }
        const data = await response.json();
        configuringDevice = data;
        const modal = document.getElementById('device-config-modal');
        modal.classList.toggle('is-nvr', data.type === 'nvr');
        document.getElementById('device-config-title').textContent = `Konfiguracja: ${data.name}`;
        document.getElementById('device-config-type').textContent = data.type === 'nvr' ? 'Rejestrator — edytuj kanały poniżej lub zapisz parametry połączenia NVR.' : 'Kamera — przy zapisie sprawdzimy połączenie RTSP.';
        document.getElementById('config-name').value = data.name;
        document.getElementById('config-ip').value = data.ip;
        document.getElementById('config-port').value = data.port;
        document.getElementById('config-user').value = data.user;
        const typeSelect = document.getElementById('config-device-type');
        typeSelect.innerHTML = data.type === 'nvr'
            ? '<option value="nvr">Rejestrator</option><option value="camera">Kamera</option>'
            : '<option value="camera">Kamera</option>';
        typeSelect.value = data.type;
        document.getElementById('config-pass').value = '';
        document.getElementById('config-rtsp-path').value = data.rtsp_path || '';
        document.getElementById('config-rtsp-row').hidden = data.type !== 'camera';
        const syncBtn = document.getElementById('config-sync-names-btn');
        if (syncBtn) syncBtn.hidden = data.type !== 'nvr';
        const channelGroup = document.getElementById('nvr-channel-editor-group');
        if (channelGroup) {
            channelGroup.hidden = data.type !== 'nvr';
            if (data.type === 'nvr') {
                channelGroup.open = true;
                resetNvrChannelEditorUi();
            }
        }
        document.getElementById('device-config-status').textContent = '';
        const timeStatus = document.getElementById('device-time-status');
        if (timeStatus) timeStatus.textContent = '';
        resetDeviceTimeReadout();
        modal.hidden = false;
        readDeviceTime('both', true);
        if (data.type === 'nvr') {
            loadNvrManagedChannels(data.id);
        }
    }
    function closeDeviceConfig() {
        activeChannelLoadToken += 1;
        const modal = document.getElementById('device-config-modal');
        modal.hidden = true;
        modal.classList.remove('is-nvr');
        configuringDevice = null;
    }
    async function readDeviceTime(fillPart = 'both', silentStatus = false) {
        if (!configuringDevice) return;
        const targetRef = `${configuringDevice.type}:${configuringDevice.id}`;
        const status = document.getElementById('device-time-status');
        if (!silentStatus) status.textContent = 'Pobieranie daty i godziny z urządzenia…';
        try {
            const response = await fetch(`/api/devices/${configuringDevice.type}/${configuringDevice.id}/time`, { cache: 'no-store' });
            const body = await response.json().catch(() => ({}));
            if (!configuringDevice || `${configuringDevice.type}:${configuringDevice.id}` !== targetRef) return;
            if (!response.ok) {
                const badge = document.getElementById('device-time-drift-badge');
                badge.className = 'time-badge time-badge-err';
                badge.textContent = 'Błąd odczytu';
                document.getElementById('device-time-readout-meta').textContent = body.detail || 'Urządzenie nie odpowiedziało na zapytanie o czas.';
                status.textContent = body.detail || 'Nie udało się odczytać czasu.';
                return;
            }
            renderDeviceTimeReadout(body.source, body.time, fillPart);
            if (!silentStatus) {
                const partNote = fillPart === 'date' ? 'pobrano datę do pola' : (fillPart === 'clock' ? 'pobrano godzinę do pola' : 'pobrano datę, czas, strefę i DST');
                status.textContent = `Odczytano z urządzenia (${partNote}).`;
            }
        } catch (_) {
            status.textContent = 'Błąd połączenia podczas odczytu czasu urządzenia.';
        }
    }
    async function syncDeviceTime(mode = 'auto') {
        if (!configuringDevice) return;
        const status = document.getElementById('device-time-status');
        const dstInput = document.getElementById('device-time-dst');
        const tzValue = document.getElementById('device-time-tz').value;
        const payload = {
            mode: mode === 'manual' ? 'manual' : 'auto',
            timezone_offset: mode === 'manual' ? tzValue : (tzValue === 'auto' ? '' : tzValue),
            dst_enabled: dstInput.disabled ? null : dstInput.checked,
        };
        if (mode === 'manual') {
            const dateVal = document.getElementById('device-time-date').value.trim();
            const clockVal = document.getElementById('device-time-clock').value.trim();
            if (!dateVal && !clockVal) {
                status.textContent = 'Podaj ręcznie datę i/lub godzinę albo użyj przycisku pobrania.';
                return;
            }
            payload.manual_date = dateVal;
            payload.manual_clock = clockVal;
            status.textContent = 'Zapisywanie ręcznej daty, godziny i ustawienia DST na urządzeniu…';
        } else {
            status.textContent = 'Automatyczna synchronizacja czasu i ustawienia DST…';
        }
        try {
            const response = await fetch(`/api/devices/${configuringDevice.type}/${configuringDevice.id}/time/sync`, {
                method: 'POST',
                headers: { 'Content-Type': 'application/json' },
                body: JSON.stringify(payload),
            });
            const body = await response.json().catch(() => ({}));
            if (!response.ok) {
                status.textContent = body.detail || 'Nie udało się ustawić czasu.';
                return;
            }
            renderDeviceTimeReadout(body.source, body.time, 'both');
            const dstText = formatDstLabel(body.time);
            status.textContent = `✓ Zapisano i zweryfikowano (${mode === 'manual' ? 'ręcznie' : 'automatycznie'}): ${body.time?.date || ''} ${body.time?.clock || ''} · ${(body.time?.timezone || '').toUpperCase()} · Czas letni (DST): ${dstText}.`;
            const overviewWrap = document.getElementById('time-sync-overview-wrap');
            if (overviewWrap && !overviewWrap.hidden) {
                loadAllDevicesTimeOverview(true);
            }
        } catch (_) {
            status.textContent = 'Błąd połączenia podczas zapisu czasu na urządzeniu.';
        }
    }
    async function saveDeviceConfig(event) {
        event.preventDefault();
        if (!configuringDevice) return;
        const status = document.getElementById('device-config-status');
        const payload = { name: document.getElementById('config-name').value.trim(), ip: document.getElementById('config-ip').value.trim(), port: Number(document.getElementById('config-port').value), user: document.getElementById('config-user').value.trim(), password: document.getElementById('config-pass').value };
        if (configuringDevice.type === 'camera') payload.rtsp_path = document.getElementById('config-rtsp-path').value.trim() || '/';
        if (configuringDevice.type === 'nvr' && document.getElementById('config-device-type').value === 'camera') {
            if (!confirm('Przenieść urządzenie do kamer? Lista kanałów tego błędnie zapisanego rejestratora zostanie usunięta.')) return;
            payload.rtsp_path = document.getElementById('config-rtsp-path').value.trim() || '/';
            const converted = await fetch(`/api/devices/nvr/${configuringDevice.id}/convert-to-camera`, {method:'POST', headers:{'Content-Type':'application/json'}, body:JSON.stringify(payload)});
            if (!converted.ok) { const error = await converted.json(); status.textContent = error.detail || 'Nie udało się zmienić typu urządzenia.'; return; }
            closeDeviceConfig(); await refreshDvrList(false); await refreshChannelStatus(); return;
        }
        status.textContent = 'Sprawdzanie połączenia i zapisywanie…';
        const url = configuringDevice.type === 'nvr' ? `/api/dvrs/${configuringDevice.id}` : `/api/cameras/${configuringDevice.id}`;
        const response = await fetch(url, {method:'PUT', headers:{'Content-Type':'application/json'}, body:JSON.stringify(payload)});
        if (!response.ok) { const error = await response.json(); status.textContent = error.detail || 'Nie udało się zapisać konfiguracji.'; return; }
        closeDeviceConfig();
        await refreshDvrList(false);
        await refreshChannelStatus();
    }
    async function deleteCurrentDevice() {
        if (!configuringDevice) return;
        const label = configuringDevice.type === 'nvr' ? 'rejestrator' : 'kamerę';
        if (!confirm(`Czy na pewno chcesz usunąć ${label} "${configuringDevice.name}"? Tej operacji nie można cofnąć.`)) return;
        const status = document.getElementById('device-config-status');
        status.textContent = 'Usuwanie urządzenia…';
        try {
            const url = `/api/devices/${configuringDevice.type}/${configuringDevice.id}`;
            const response = await fetch(url, { method: 'DELETE' });
            if (!response.ok) {
                let msg = 'Nie udało się usunąć urządzenia.';
                try { msg = (await response.json()).detail || msg; } catch (_) {}
                status.textContent = msg;
                return;
            }
            closeDeviceConfig();
            await refreshDvrList(false);
            await refreshChannelStatus();
            updateChannelSelectors();
            updateRecCameraSelect();
        } catch (e) {
            status.textContent = 'Błąd: ' + e.message;
        }
    }
    async function syncCurrentDeviceNames(event) {
        if (!configuringDevice || configuringDevice.type !== 'nvr') return;
        const btn = event?.currentTarget;
        const status = document.getElementById('device-config-status');
        if (btn) btn.disabled = true;
        status.textContent = 'Odświeżanie nazw kanałów bezpośrednio z urządzenia…';
        try {
            const res = await fetch(`/api/dvrs/${configuringDevice.id}/sync-names`, { method: 'POST' });
            const data = await res.json();
            if (res.ok) {
                status.textContent = `Odświeżono nazwy ${data.channels.length} kanałów!`;
                await refreshDvrList(false);
                updateChannelSelectors();
                updateRecCameraSelect();
            } else {
                status.textContent = data.detail || 'Błąd odświeżania nazw kanałów.';
            }
        } catch (e) {
            status.textContent = 'Błąd połączenia: ' + e.message;
        } finally {
            if (btn) btn.disabled = false;
        }
    }
    async function syncAllDvrNames(event) {
        const btn = event?.currentTarget;
        const origText = btn ? btn.textContent : '';
        if (btn) {
            btn.disabled = true;
            btn.textContent = '⟳ Odświeżanie…';
        }
        try {
            const res = await fetch('/api/dvrs/sync-names', { method: 'POST' });
            const data = await res.json();
            if (res.ok) {
                await refreshDvrList(false);
                updateChannelSelectors();
                updateRecCameraSelect();
                if (recordingsTabIsVisible()) void refreshRecOrientationThumb(true);
            } else {
                alert(data.detail || 'Nie udało się odświeżyć nazw kanałów z rejestratorów.');
            }
        } catch (e) {
            alert('Błąd odświeżania nazw: ' + e.message);
        } finally {
            if (btn) {
                btn.disabled = false;
                btn.textContent = origText || '⟳ Odśwież nazwy';
            }
        }
    }
    async function checkCacheSize() {
        try {
            const res = await fetch('/api/cache/info', { cache: 'no-store' });
            if (!res.ok) return;
            const data = await res.json();
            const sizeGb = Number(data.total_gb ?? data.cache_size_gb ?? 0);
            const sizeMb = Number(data.total_mb ?? data.cache_size_mb ?? 0);
            const filesCount = Number(data.file_count ?? data.items_count ?? 0);
            const sizeStr = sizeGb > 0.05 ? `${sizeGb.toFixed(2)} GB` : `${sizeMb.toFixed(1)} MB`;
            const el1 = document.getElementById('cache-size-display');
            if (el1) el1.textContent = `Rozmiar pamięci: ${sizeStr} (${filesCount} plików)`;
            const el2 = document.getElementById('downloads-cache-indicator');
            if (el2) el2.textContent = `Pamięć podręczna: ${sizeStr}`;
        } catch (_) {}
    }
    window.checkCacheSize = checkCacheSize;
    async function cleanCacheAction(event) {
        const btn = event?.currentTarget || document.getElementById('cache-clean-btn');
        const status = document.getElementById('cache-clean-status');
        if (btn) btn.disabled = true;
        if (status) status.textContent = 'Czyszczenie pamięci podręcznej…';
        try {
            const res = await fetch('/api/cache/clean', { method: 'POST' });
            const data = await res.json();
            if (res.ok) {
                const freedStr = data.freed_gb > 0.05 ? `${data.freed_gb} GB` : `${data.freed_mb} MB`;
                if (status) status.textContent = `Wyczyszczono pamięć: zwolniono ${freedStr}.`;
                alert(`Pamięć podręczna wyczyszczona. Zwolniono: ${freedStr}.`);
            } else {
                if (status) status.textContent = data.detail || 'Błąd podczas czyszczenia pamięci.';
                alert(data.detail || 'Błąd podczas czyszczenia pamięci.');
            }
        } catch (e) {
            if (status) status.textContent = 'Błąd: ' + e.message;
            alert('Błąd: ' + e.message);
        } finally {
            if (btn) btn.disabled = false;
            await checkCacheSize();
        }
    }
    function toggleDeviceSelection(type, id) {
        const set = type === 'nvr' ? enabledDvrIds : enabledCameraIds;
        if (set.has(id)) {
            set.delete(id);
        } else {
            set.add(id);
        }
        persistDeviceSelection();
        renderNvrSidebar();
        // Aktualizujemy wyłącznie listy wyboru w kafelkach – NIE resetujemy aktywnych strumieni!
        updateChannelSelectors();
        updateRecCameraSelect();
    }
    function toggleCategorySelection(categoryId, checked) {
        const category = deviceCategories.find(item => item.id === categoryId);
        const groupDevices = category?.system ? deviceDatabase : deviceDatabase.filter(device => category?.device_keys.includes(`${device.type}:${device.id}`));
        setDevicesSelection(groupDevices, checked);
    }

    async function addDVR() {
        const name = document.getElementById('nvr-name').value.trim();
        const ip = document.getElementById('nvr-ip').value.trim();
        const port = parseInt(document.getElementById('nvr-port').value);
        const user = document.getElementById('nvr-user').value.trim();
        const password = document.getElementById('nvr-pass').value;
        if (!name || !ip || !port || !user) return alert("Wypełnij wymagane pola!");

        const payload = { name, ip, port, user, password };
        const testRes = await fetch('/api/dvrs/test', {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify(payload)
        });
        
        if (!testRes.ok) {
            const err = await testRes.json();
            return alert(`Błąd połączenia: ${err.detail}`);
        }

        const saveRes = await fetch('/api/dvrs', {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify(payload)
        });
        if (saveRes.ok) {
            const data = await saveRes.json();
            document.getElementById('nvr-pass').value = '';
            await refreshDvrList(false);
            alert(`Połączenie udane. Zapisano rejestrator oraz pobrano ${data.channels_count} kanałów!`);
        } else {
            const err = await saveRes.json();
            alert(`Błąd zapisu: ${err.detail}`);
        }
    }

    function formatScanDuration(seconds) {
        const total = Math.max(0, Math.round(Number(seconds) || 0));
        if (total < 60) return `${total} s`;
        const m = Math.floor(total / 60);
        const s = total % 60;
        return `${m} min ${s.toString().padStart(2, '0')} s`;
    }

    async function scanDevices() {
        const requestId = ++activeScanRequest;
        const status = document.getElementById('scan-status');
        const targets = document.getElementById('scan-targets').value.trim();
        const user = document.getElementById('scan-user').value.trim();
        const password = document.getElementById('scan-pass').value;
        const scopeLabel = targets ? `zakresu „${targets}”` : 'ONVIF + UPnP/SSDP + podsieci zapisanych urządzeń';
        const startedAt = Date.now();
        const updateElapsed = () => {
            if (requestId !== activeScanRequest) return;
            const elapsed = Math.floor((Date.now() - startedAt) / 1000);
            status.textContent = `Skanowanie ${scopeLabel}… (upłynęło ${formatScanDuration(elapsed)})`;
        };
        updateElapsed();
        const elapsedTimer = window.setInterval(updateElapsed, 1000);
        try {
            const response = await fetch('/api/devices/scan', { method: 'POST', cache: 'no-store', headers: {'Content-Type': 'application/json'}, body: JSON.stringify({targets, user, password}) });
            const body = await response.json();
            // A slow earlier scan must not overwrite a newer response.
            if (requestId !== activeScanRequest) return;
            const elapsed = Math.floor((Date.now() - startedAt) / 1000);
            if (!response.ok) { status.textContent = body.detail || 'Nie udało się wykryć urządzeń.'; return; }
            status.textContent = `${body.method}: znaleziono ${body.devices.length} urządzeń (czas: ${formatScanDuration(elapsed)}).`;
            renderScanResults(body.devices);
        } catch (err) {
            if (requestId === activeScanRequest) {
                status.textContent = `Błąd skanowania ${scopeLabel}: ${err.message || err}`;
            }
        } finally {
            window.clearInterval(elapsedTimer);
        }
    }

    function renderScanResults(devices) {
        scanResultsData = devices;
        renderSortedScanResults();
    }

    function sortScanResults(column) {
        scanSort = scanSort.column === column
            ? {column, direction: scanSort.direction === 'asc' ? 'desc' : 'asc'}
            : {column, direction: 'asc'};
        renderSortedScanResults();
    }

    function renderSortedScanResults() {
        const results = document.getElementById('scan-results');
        for (const column of ['name', 'ip', 'type', 'method']) {
            document.getElementById(`scan-sort-${column}`).textContent = scanSort.column === column ? (scanSort.direction === 'asc' ? ' ↑' : ' ↓') : '';
        }
        const sorted = [...scanResultsData].sort((left, right) => {
            let a = left[scanSort.column] || '', b = right[scanSort.column] || '';
            if (scanSort.column === 'ip') {
                a = a.split('.').map(part => Number(part).toString().padStart(3, '0')).join('.');
                b = b.split('.').map(part => Number(part).toString().padStart(3, '0')).join('.');
            }
            const comparison = String(a).localeCompare(String(b), 'pl', {numeric: true, sensitivity: 'base'});
            return scanSort.direction === 'asc' ? comparison : -comparison;
        });
        results.innerHTML = sorted.length ? '' : '<tr><td colspan="5" class="devices-result-empty">Nie znaleziono urządzeń.</td></tr>';
        sorted.forEach(device => {
            const row = document.createElement('tr');
            const typeLabel = device.type === 'nvr' ? `Rejestrator${device.vendor ? ` (${device.vendor})` : ''}${device.channels_count ? ` · ${device.channels_count} kan.` : ''}` : `Kamera${device.vendor ? ` (${device.vendor})` : ''}`;
            row.innerHTML = `<td>${device.name}</td><td>${device.ip}:${device.port}</td><td>${typeLabel}</td><td>${device.method}</td><td><button onclick='fillDetectedDevice(${JSON.stringify(device)})'>Dodaj</button></td>`;
            results.appendChild(row);
        });
    }

    async function startFullLocalScan() {
        const modal = document.getElementById('full-scan-modal');
        const progress = document.getElementById('full-scan-progress');
        const networks = document.getElementById('full-scan-network-list');
        const selector = document.getElementById('full-scan-selector');
        modal.hidden = false; progress.textContent = 'Pobieranie możliwych sieci…'; networks.textContent = ''; const det = document.getElementById('full-scan-detail'); if (det) det.textContent = ''; selector.hidden = false; selector.innerHTML = ''; document.getElementById('full-scan-add-row').hidden = false;
        document.getElementById('full-scan-start').hidden = false;
        const controller = new AbortController();
        const timeout = window.setTimeout(() => controller.abort(), 8000);
        try {
            const response = await fetch('/api/devices/full-scan/candidates', {signal: controller.signal, cache: 'no-store'});
            const body = await response.json().catch(() => ({}));
            if (!response.ok || !body.networks?.length) { progress.textContent = body.detail || 'Brak podstawy do wyznaczenia lokalnych sieci.'; return; }
            progress.textContent = `Wybierz podsieci do skanowania (${body.networks.length} możliwych).`;
            renderFullScanCandidates(body.networks);
        } catch (_) {
            progress.textContent = 'Nie udało się szybko pobrać listy sieci. Zamknij okno i spróbuj ponownie.';
        } finally {
            window.clearTimeout(timeout);
        }
    }

    function renderFullScanCandidates(networks) {
        const rows = networks.map(network => `<tr><td><input type="checkbox" value="${network.cidr}" ${network.enabled ? 'checked' : ''} aria-label="Skanuj ${network.cidr}"></td><td><code>${network.cidr}</code></td><td>${network.known ? 'Wykryta / skonfigurowana' : 'Prywatny zakres możliwy do skanowania'}</td><td><button class="network-remove" type="button" onclick="removeFullScanNetwork('${network.cidr}')" title="Usuń z listy">Usuń</button></td></tr>`).join('');
        document.getElementById('full-scan-selector').innerHTML = `<table class="network-selection-table"><thead><tr><th>Skanuj</th><th>Sieć</th><th>Źródło</th><th></th></tr></thead><tbody>${rows || '<tr><td colspan="4" class="devices-result-empty">Brak sieci na liście.</td></tr>'}</tbody></table>`;
    }

    async function addFullScanNetwork() {
        const input = document.getElementById('full-scan-add-network');
        const value = input.value.trim(); if (!value) return;
        const response = await fetch('/api/devices/full-scan/candidates', {method:'POST', headers:{'Content-Type':'application/json'}, body:JSON.stringify({networks:[value]})});
        const body = await response.json().catch(() => ({}));
        if (!response.ok) { document.getElementById('full-scan-progress').textContent = body.detail || 'Nieprawidłowa sieć.'; return; }
        input.value = ''; renderFullScanCandidates(body.networks);
    }

    async function removeFullScanNetwork(cidr) {
        const response = await fetch('/api/devices/full-scan/candidates', {method:'DELETE', headers:{'Content-Type':'application/json'}, body:JSON.stringify({networks:[cidr]})});
        const body = await response.json().catch(() => ({}));
        if (response.ok) renderFullScanCandidates(body.networks);
    }

    async function beginFullLocalScan() {
        const progress = document.getElementById('full-scan-progress');
        const bar = document.getElementById('full-scan-progress-bar');
        const networks = [...document.querySelectorAll('#full-scan-selector input:checked')].map(input => input.value);
        if (!networks.length) { progress.textContent = 'Wybierz co najmniej jedną podsieć.'; return; }
        document.getElementById('full-scan-start').hidden = true;
        document.getElementById('full-scan-selector').hidden = true;
        document.getElementById('full-scan-add-row').hidden = true;
        bar.value = 0; bar.max = 1;
        progress.textContent = 'Przygotowywanie skanowania…';
        const response = await fetch('/api/devices/full-scan/start', {method:'POST', headers:{'Content-Type':'application/json'}, body:JSON.stringify({user: document.getElementById('scan-user').value.trim(), password: document.getElementById('scan-pass').value, networks})});
        const body = await response.json().catch(() => ({}));
        if (!response.ok) { progress.textContent = body.detail || 'Nie udało się uruchomić skanowania.'; document.getElementById('full-scan-start').hidden = false; return; }
        progress.textContent = `Przygotowano ${body.networks.length} sieci do skanowania.`;
        document.getElementById('full-scan-network-list').textContent = `Kolejka: ${body.networks.join(', ')}.`;
        if (fullScanTimer) clearInterval(fullScanTimer);
        fullScanTimer = setInterval(pollFullLocalScan, 700);
        pollFullLocalScan();
    }

    async function pollFullLocalScan() {
        const response = await fetch('/api/devices/full-scan/status', {cache:'no-store'});
        if (!response.ok) return;
        const state = await response.json();
        const progress = document.getElementById('full-scan-progress');
        const detail = document.getElementById('full-scan-detail');
        const bar = document.getElementById('full-scan-progress-bar');
        const networks = document.getElementById('full-scan-network-list');
        const found = document.getElementById('full-scan-found');
        const total = Math.max(state.total || 1, 1);
        const completed = Math.min(state.completed || 0, total);
        const pct = ((completed / total) * 100).toFixed(1);
        bar.max = total;
        bar.value = completed;
        const queue = state.networks || [];
        networks.textContent = queue.length ? `Sieci (${queue.length}): ${queue.map((network, index) => `${index + 1 === state.network_index ? '▶ ' : ''}${index + 1}. ${network}`).join(' · ')}` : '';
        const devicesFound = state.devices || [];
        found.textContent = `Wykryte urządzenia: ${devicesFound.length}.`;
        if (devicesFound.length > 0) renderScanResults(devicesFound);

        const detailParts = [];
        if (state.batch_start && state.batch_end) {
            detailParts.push(`Zakres: ${state.batch_start} – ${state.batch_end}`);
        }
        if (state.current_ip) {
            detailParts.push(`ostatni IP: ${state.current_ip}`);
        }
        if (state.elapsed_seconds > 0) {
            detailParts.push(`czas: ${formatScanDuration(state.elapsed_seconds)}`);
        }
        if (state.rate_per_second > 0) {
            detailParts.push(`tempo: ${state.rate_per_second} adr./s`);
        }
        if (state.running && state.eta_seconds !== null && state.eta_seconds !== undefined) {
            detailParts.push(`ETA: ~${formatScanDuration(state.eta_seconds)}`);
        }
        if (detail) detail.textContent = detailParts.join(' · ');

        const netProgress = state.network_total ? ` (${state.network_completed || 0}/${state.network_total} w tej sieci)` : '';
        progress.textContent = state.running
            ? `Skanowanie sieci ${state.network_index}/${queue.length}: ${state.network}${netProgress} — ${completed}/${total} (${pct}%)`
            : (state.cancelled ? 'Skanowanie anulowane.' : state.error || `Skanowanie zakończone: znaleziono ${devicesFound.length} urządzeń (czas: ${formatScanDuration(state.elapsed_seconds)}).`);
        if (state.running) return;
        clearInterval(fullScanTimer); fullScanTimer = null;
        if (!state.cancelled && !state.error) renderScanResults(devicesFound);
        document.getElementById('full-scan-selector').hidden = true;
        window.setTimeout(() => { document.getElementById('full-scan-modal').hidden = true; }, 900);
    }

    async function cancelFullLocalScan() {
        if (!fullScanTimer) { document.getElementById('full-scan-modal').hidden = true; return; }
        await fetch('/api/devices/full-scan/cancel', {method:'POST'});
        document.getElementById('full-scan-progress').textContent = 'Anulowanie…';
    }
    function fillDetectedDevice(device) {
        document.getElementById('device-name').value = device.name;
        document.getElementById('device-ip').value = device.ip;
        document.getElementById('device-port').value = device.port;
        document.getElementById('device-rtsp-path').value = device.rtsp_path || '/';
        // Re-detect on save. A stale list entry must not force a recorder
        // into the camera-save path.
        document.getElementById('device-type-choice').value = 'auto';
    }
    async function addManualDevice() {
        const name = document.getElementById('device-name').value.trim();
        const ip = document.getElementById('device-ip').value.trim();
        const port = Number(document.getElementById('device-port').value);
        const user = document.getElementById('device-user').value.trim();
        const password = document.getElementById('device-pass').value;
        const rtsp_path = document.getElementById('device-rtsp-path').value.trim() || '/';
        if (!name || !ip || !port) return alert('Podaj nazwę, adres IP oraz port.');
        const requestedType = document.getElementById('device-type-choice').value;
        let detectedType = requestedType === 'auto' ? 'camera' : requestedType;
        if (requestedType === 'auto') try {
            const scan = await fetch('/api/devices/scan', {method:'POST', headers:{'Content-Type':'application/json'}, body:JSON.stringify({targets:ip, user, password})});
            const data = await scan.json();
            if (scan.ok && data.devices[0]) detectedType = data.devices[0].type;
        } catch (_) {}
        // Port 34567 is shared by many XM cameras and NVRs. With supplied
        // credentials the recorder protocol is the authoritative test.
        if (!editingCameraId && requestedType === 'auto' && detectedType !== 'nvr') {
            try {
                const probe = await fetch('/api/dvrs/test', {method:'POST', headers:{'Content-Type':'application/json'}, body:JSON.stringify({name, ip, port, user, password})});
                if (probe.ok && (await probe.json()).channels_count > 1) detectedType = 'nvr';
            } catch (_) {}
        }
        if (detectedType === 'nvr') {
            const payload = {name, ip, port, user, password};
            const test = await fetch('/api/dvrs/test', {method:'POST', headers:{'Content-Type':'application/json'}, body:JSON.stringify(payload)});
            if (!test.ok) { const e = await test.json(); return alert(`Nie udało się potwierdzić rejestratora: ${e.detail}`); }
            const saved = await fetch('/api/dvrs', {method:'POST', headers:{'Content-Type':'application/json'}, body:JSON.stringify(payload)});
            if (!saved.ok) { const e = await saved.json(); return alert(e.detail); }
            await saved.json();
        } else {
            const payload = {name, ip, port, user, password, rtsp_path};
            const url = editingCameraId ? `/api/cameras/${editingCameraId}` : '/api/cameras';
            const saved = await fetch(url, {method: editingCameraId ? 'PUT' : 'POST', headers:{'Content-Type':'application/json'}, body:JSON.stringify(payload)});
            if (!saved.ok) { const e = await saved.json(); return alert(`Nie udało się ${editingCameraId ? 'zaktualizować' : 'dodać'} kamery: ${e.detail}`); }
            await saved.json();
        }
        document.getElementById('device-pass').value = '';
        await refreshDvrList(false);
        alert(`${editingCameraId ? 'Zaktualizowano' : 'Dodano'} ${detectedType === 'nvr' ? 'rejestrator' : 'kamerę'}.`);
    }
    function renderCameraEditor() {
        const select = document.getElementById('existing-camera-select'); if (!select) return;
        const selected = String(editingCameraId || '');
        const cameras = deviceDatabase.filter(device => device.type === 'camera');
        select.innerHTML = '<option value="">Nowa kamera / urządzenie</option>' + cameras.map(camera => `<option value="${camera.id}" ${selected === String(camera.id) ? 'selected' : ''}>Edytuj: ${camera.name} (${camera.ip})</option>`).join('');
    }
    async function loadCameraForEdit(value) {
        editingCameraId = value ? Number(value) : null;
        const button = document.getElementById('save-device-button');
        const delBtn = document.getElementById('delete-device-button');
        if (delBtn) delBtn.style.display = editingCameraId ? 'block' : 'none';
        if (!editingCameraId) { button.textContent = 'Rozpoznaj i zapisz urządzenie'; return; }
        const response = await fetch('/api/devices'); const data = await response.json();
        const camera = data.devices.find(device => device.type === 'camera' && device.id === editingCameraId);
        if (!camera) return;
        document.getElementById('device-name').value = camera.name;
        document.getElementById('device-ip').value = camera.ip;
        document.getElementById('device-port').value = camera.port;
        document.getElementById('device-user').value = 'admin';
        document.getElementById('device-pass').value = '';
        document.getElementById('device-rtsp-path').value = '/mode=real&idc=1&ids=2';
        button.textContent = 'Sprawdź i zapisz zmiany kamery';
    }
    async function deleteEditingCamera() {
        if (!editingCameraId) return;
        const name = document.getElementById('device-name').value || 'tę kamerę';
        if (!confirm(`Czy na pewno chcesz usunąć kamerę "${name}"? Tej operacji nie można cofnąć.`)) return;
        try {
            const res = await fetch(`/api/cameras/${editingCameraId}`, { method: 'DELETE' });
            if (!res.ok) {
                let err = 'Nie udało się usunąć kamery.';
                try { err = (await res.json()).detail || err; } catch (_) {}
                return alert(err);
            }
            editingCameraId = null;
            document.getElementById('device-name').value = '';
            document.getElementById('device-ip').value = '';
            document.getElementById('device-pass').value = '';
            const delBtn = document.getElementById('delete-device-button');
            if (delBtn) delBtn.style.display = 'none';
            document.getElementById('save-device-button').textContent = 'Rozpoznaj i zapisz urządzenie';
            await refreshDvrList(false);
            await refreshChannelStatus();
            updateChannelSelectors();
            updateRecCameraSelect();
            renderCameraEditor();
            alert('Kamera została pomyślnie usunięta.');
        } catch (e) {
            alert('Błąd podczas usuwania kamery: ' + e.message);
        }
    }
    async function createCategory() {
        const input = document.getElementById('new-category-name'); const name = input.value.trim();
        if (!name) return;
        const response = await fetch('/api/device-categories', {method:'POST', headers:{'Content-Type':'application/json'}, body:JSON.stringify({name})});
        if (!response.ok) { const e = await response.json(); return alert(e.detail); }
        input.value = ''; await refreshDvrList(false);
    }
    function renderCategorySettings() {
        const list = document.getElementById('category-settings-list'); if (!list) return;
        list.innerHTML = '';
        deviceCategories.forEach(category => {
            const row = document.createElement('div'); row.className = 'panel'; row.style.marginTop = '8px'; row.style.padding = '10px';
            const note = category.system ? '<span class="settings-help">Stała kategoria zawierająca każde urządzenie.</span>' : '<span class="settings-help">Kategoria jest folderem — urządzenie może należeć tylko do jednej kategorii.</span>';
            row.innerHTML = `<div class="form-group" style="flex-direction:row; align-items:center;"><input id="category-name-${category.id}" value="${category.name.replace(/"/g, '&quot;')}" style="flex:1;"><label class="settings-help"><input id="category-hidden-${category.id}" type="checkbox" ${category.hidden ? 'checked' : ''}> Ukryj</label><button onclick="saveCategory(${category.id})">Zapisz</button>${category.system ? '' : `<button onclick="deleteCategory(${category.id})">Usuń</button>`}</div><div>${note}</div>`;
            list.appendChild(row);
        });
        if (deviceDatabase.length) {
            const assignment = document.createElement('div'); assignment.className = 'panel'; assignment.style.marginTop = '14px'; assignment.style.padding = '10px';
            const customCategories = deviceCategories.filter(category => !category.system);
            const categoryForDevice = new Map();
            customCategories.forEach(category => category.device_keys.forEach(key => categoryForDevice.set(key, category.id)));
            assignment.innerHTML = '<strong style="font-size:14px;">Przypisanie urządzeń do kategorii</strong><p class="settings-help">Wybierz jeden folder dla urządzenia; nie jest to zestaw etykiet.</p>';
            deviceDatabase.forEach(device => {
                const key = `${device.type}:${device.id}`;
                const select = document.createElement('select'); select.dataset.deviceKey = key; select.style.marginLeft = '8px';
                select.innerHTML = '<option value="">Bez kategorii</option>' + customCategories.map(category => `<option value="${category.id}" ${categoryForDevice.get(key) === category.id ? 'selected' : ''}>${category.name}</option>`).join('');
                const row = document.createElement('label'); row.style.cssText = 'display:flex; align-items:center; justify-content:space-between; gap:8px; margin-top:7px; font-size:13px;';
                const label = document.createElement('span'); label.textContent = `${device.name} (${device.type === 'nvr' ? 'rejestrator' : 'kamera'})`;
                row.append(label, select); assignment.appendChild(row);
            });
            const save = document.createElement('button'); save.textContent = 'Zapisz przypisania'; save.style.marginTop = '12px'; save.onclick = saveDeviceAssignments; assignment.appendChild(save);
            list.appendChild(assignment);
        }
    }
    async function saveCategory(id) {
        const name = document.getElementById(`category-name-${id}`).value.trim(); const hidden = document.getElementById(`category-hidden-${id}`).checked;
        const response = await fetch(`/api/device-categories/${id}`, {method:'PUT', headers:{'Content-Type':'application/json'}, body:JSON.stringify({name, hidden})});
        if (!response.ok) { const e = await response.json(); return alert(e.detail); }
        await refreshDvrList(false);
    }
    async function saveDeviceAssignments() {
        const assignments = {};
        document.querySelectorAll('select[data-device-key]').forEach(select => assignments[select.dataset.deviceKey] = select.value ? Number(select.value) : null);
        const response = await fetch('/api/device-category-assignments', {method:'PUT', headers:{'Content-Type':'application/json'}, body:JSON.stringify({assignments})});
        if (!response.ok) { const e = await response.json(); return alert(e.detail || 'Nie udało się zapisać przypisań.'); }
        await refreshDvrList(false);
    }
    async function deleteCategory(id) {
        if (!confirm('Usunąć tę kategorię? Urządzenia pozostaną zapisane.')) return;
        const response = await fetch(`/api/device-categories/${id}`, {method:'DELETE'});
        if (!response.ok) { const e = await response.json(); return alert(e.detail); }
        if (collapsedCategoryIds.delete(Number(id))) persistCollapsedCategories();
        await refreshDvrList(false);
    }

    /* ===============================================================
       LOGIKA SIATKI I KAMER LIVE (ZAKŁADKA 1)
       =============================================================== */

    function buildChannelOptionsForCell(cellIndex) {
        const currentSel = cellActiveSelection[cellIndex];
        const activeDvrs = dvrDatabase.filter(d => enabledDvrIds.has(d.id));

        let html = '<option value="">-- Wybierz kamerę --</option>';
        let currentIncluded = false;

        activeDvrs.forEach(dvr => {
            if (!dvr.channels || !dvr.channels.length) return;
            html += `<optgroup label="Rejestrator: ${dvr.name} (${dvr.ip})">`;
            dvr.channels.forEach(ch => {
                const val = `nvr:${dvr.id}:${ch.channel_number}`;
                const state = channelConnectionState.get(`${dvr.id}:${ch.channel_number}`);
                const status = state === false ? ' [offline — stan NVR]' : '';
                const ipSuffix = ch.camera_ip ? ` · ${ch.camera_ip}` : '';
                const label = `[${dvr.name}] Kanał ${ch.channel_number}: ${ch.name}${ipSuffix}${status}`;
                const isSelected = currentSel && currentSel.key === val;
                if (isSelected) currentIncluded = true;
                html += `<option value="${val}" ${isSelected ? 'selected' : ''}>${label}</option>`;
            });
            html += `</optgroup>`;
        });
        const activeCameras = deviceDatabase.filter(device => device.type === 'camera' && enabledCameraIds.has(device.id));
        if (activeCameras.length) html += '<optgroup label="Samodzielne kamery">';
        activeCameras.forEach(camera => {
            const val = `camera:${camera.id}`;
            const label = `[Kamera] ${camera.name} (${camera.ip})`;
            const isSelected = currentSel && currentSel.key === val;
            if (isSelected) currentIncluded = true;
            html += `<option value="${val}" ${isSelected ? 'selected' : ''}>${label}</option>`;
        });
        if (activeCameras.length) html += '</optgroup>';

        // Jeśli w tym kafelku gra kamera z kontrolera, który został właśnie odznaczony na liście po lewej,
        // zachowujemy tę opcję jako wybraną, aby nie przerywać odtwarzania wideo!
        if (currentSel && currentSel.key && !currentIncluded) {
            html = `<option value="${currentSel.key}" selected>${currentSel.label}</option>` + html;
        }

        return html;
    }

    function updateChannelSelectors() {
        for (let i = 0; i < currentGridCount; i++) {
            const selectEl = document.getElementById(`channel-select-${i}`);
            if (selectEl) {
                selectEl.innerHTML = buildChannelOptionsForCell(i);
            }
        }
    }

    function closePeerConnection(cellIndex) {
        clearTimeout(cellLiveRetryTimers[cellIndex]);
        delete cellLiveRetryTimers[cellIndex];
        if (activePeerConnections[cellIndex]) {
            try { activePeerConnections[cellIndex].close(); } catch (e) {}
            delete activePeerConnections[cellIndex];
        }
    }

    function closeCellConnection(cellIndex) {
        closePeerConnection(cellIndex);
        delete cellFreezeState[cellIndex];
        const video = document.getElementById(`video-${cellIndex}`);
        if (video) {
            video.onplaying = null;
            video.onerror = null;
            video.onended = null;
            try { video.pause(); } catch (_) {}
            video.srcObject = null;
            if (video.hasAttribute('src')) {
                video.removeAttribute('src');
                try { video.load(); } catch (_) {}
            }
        }
    }

    function renderLivePlayingStatus(cellIndex, stream) {
        const statusEl = document.getElementById(`status-${cellIndex}`);
        if (!statusEl) return;
        const srcInfo = cellStreamSourceInfo[cellIndex];
        const baseQuality = cellHqFallback[cellIndex]
            ? 'Live SD (HQ niedostępne)'
            : (stream === 1 ? 'Live HQ' : 'Live');
        if (srcInfo && srcInfo.mode === 'direct') {
            const ipBadge = srcInfo.cameraIp ? ` · IP ${srcInfo.cameraIp}` : ' · bezpośrednio';
            statusEl.textContent = `${cellHqFallback[cellIndex] ? '🟡' : '🟢'} ${baseQuality}${ipBadge}`;
            statusEl.title = srcInfo.cameraIp
                ? `Połączenie bezpośrednie z kamerą (${srcInfo.cameraIp}) — strumień omija rejestrator`
                : 'Połączenie bezpośrednie z kamerą — strumień omija rejestrator';
        } else if (srcInfo && srcInfo.mode === 'nvr_relay') {
            statusEl.textContent = `🟠 ${baseQuality} · przez NVR`;
            statusEl.title = srcInfo.reason
                ? `Strumień przez rejestrator (${srcInfo.reason})`
                : 'Strumień przez rejestrator (brak bezpośredniego połączenia z kamerą)';
        } else {
            statusEl.textContent = cellHqFallback[cellIndex]
                ? '🟡 Live SD (HQ niedostępne)'
                : (stream === 1 ? '🟢 Live HQ' : '🟢 Live');
            statusEl.title = '';
        }
    }

    async function fetchLiveStreamSourceInfo(cellIndex, type, dvrId, channel, stream, expectedVideo) {
        try {
            const q = type === 'camera'
                ? `camera_id=${encodeURIComponent(dvrId)}&stream=${encodeURIComponent(stream)}`
                : `dvr_id=${encodeURIComponent(dvrId)}&channel=${encodeURIComponent(channel)}&stream=${encodeURIComponent(stream)}`;
            const res = await fetch(`/api/live/stream-info?${q}`, { cache: 'no-store' });
            if (!res.ok) return;
            const data = await res.json();
            if (document.getElementById(`video-${cellIndex}`) !== expectedVideo) return;
            cellStreamSourceInfo[cellIndex] = {
                mode: data.source_mode || '',
                cameraIp: data.camera_ip || '',
                reason: data.source_reason || '',
            };
            if (!expectedVideo.paused && expectedVideo.readyState >= 2) {
                renderLivePlayingStatus(cellIndex, stream);
            }
        } catch (_) {}
    }

    function setGrid(colsOrCount, rows) {
        let cols, count;
        if (typeof colsOrCount === 'string' && colsOrCount.includes('x')) {
            const parts = colsOrCount.split('x').map(Number);
            cols = parts[0] || 2;
            rows = parts[1] || 2;
        } else if (rows !== undefined) {
            cols = Number(colsOrCount);
            rows = Number(rows);
        } else {
            const c = Number(colsOrCount);
            if (c === 1) { cols = 1; rows = 1; }
            else if (c === 4) { cols = 2; rows = 2; }
            else if (c === 6) { cols = 3; rows = 2; }
            else if (c === 9) { cols = 3; rows = 3; }
            else if (c === 12) { cols = 4; rows = 3; }
            else if (c === 16) { cols = 4; rows = 4; }
            else { cols = Math.ceil(Math.sqrt(c)); rows = Math.ceil(c / cols); }
        }
        count = cols * rows;
        const layoutKey = `${cols}x${rows}`;
        currentGridLayoutKey = layoutKey;

        try {
            localStorage.setItem('nvr.live-grid-layout', layoutKey);
        } catch (_) {}

        document.querySelectorAll('.live-grid-btn').forEach(btn => {
            btn.classList.toggle('active', btn.dataset.grid === layoutKey);
        });

        const grid = document.getElementById('live-grid');
        if (!grid) return;
        grid.className = `video-grid grid-${layoutKey}`;
        grid.style.gridTemplateColumns = `repeat(${cols}, 1fr)`;
        grid.style.gridTemplateRows = `repeat(${rows}, 1fr)`;

        for (let i = count; i < currentGridCount; i++) {
            closeCellConnection(i);
        }

        for (let i = currentGridCount - 1; i >= count; i--) {
            const cell = document.getElementById(`cell-${i}`);
            if (cell) cell.remove();
        }

        const existingCells = grid.children.length;
        for (let i = existingCells; i < count; i++) {
            if (!cellStreamQuality[i]) cellStreamQuality[i] = 2;
            const isHq = cellStreamQuality[i] === 1;
            const cellDiv = document.createElement('div');
            cellDiv.className = 'video-cell';
            cellDiv.id = `cell-${i}`;
            cellDiv.innerHTML = `
                <div class="cell-header">
                    <select id="channel-select-${i}" onchange="onCellSelectChange(${i}, this)">
                        ${buildChannelOptionsForCell(i)}
                    </select>
                    <button class="btn-hq ${isHq ? 'active' : ''}" id="hq-btn-${i}" onclick="toggleHQ(${i})" title="Przełącz jakość: Strumień zapasowy (SD) / Główny (HQ)">HQ</button>
                    <span class="cell-status" id="status-${i}"></span>
                </div>
                <div class="video-container" id="video-container-${i}"></div>
            `;
            grid.appendChild(cellDiv);

            if (cellActiveSelection[i] && cellActiveSelection[i].key) {
                loadChannelToCell(i, cellActiveSelection[i].key);
            }
        }

        currentGridCount = count;
        updateChannelSelectors();
    }

    function onCellSelectChange(cellIndex, selectEl) {
        cellLiveRetryCounts[cellIndex] = 0;
        delete cellHqFallback[cellIndex];
        const val = selectEl.value;
        if (!val) {
            delete cellActiveSelection[cellIndex];
        } else {
            const selectedOption = selectEl.options[selectEl.selectedIndex];
            cellActiveSelection[cellIndex] = {
                key: val,
                label: selectedOption ? selectedOption.textContent : val
            };
        }
        loadChannelToCell(cellIndex, val);
    }

    function toggleHQ(cellIndex) {
        cellLiveRetryCounts[cellIndex] = 0;
        delete cellHqFallback[cellIndex];
        const current = cellStreamQuality[cellIndex] || 2;
        const next = current === 2 ? 1 : 2;
        cellStreamQuality[cellIndex] = next;

        const btn = document.getElementById(`hq-btn-${cellIndex}`);
        if (btn) {
            btn.classList.toggle('active', next === 1);
        }

        const sel = cellActiveSelection[cellIndex];
        if (sel && sel.key) {
            loadChannelToCell(cellIndex, sel.key);
        }
    }

    async function loadChannelToCell(cellIndex, compositeVal) {
        closeCellConnection(cellIndex);
        delete cellStreamSourceInfo[cellIndex];
        const container = document.getElementById(`video-container-${cellIndex}`);
        const statusEl = document.getElementById(`status-${cellIndex}`);

        if (!compositeVal || !compositeVal.includes(':')) {
            if (container) container.innerHTML = '';
            if (statusEl) { statusEl.textContent = ''; statusEl.title = ''; }
            return;
        }

        const parts = compositeVal.split(':');
        const type = parts[0] === 'camera' ? 'camera' : 'nvr';
        const dvrId = parseInt(type === 'camera' ? parts[1] : parts[1]);
        const channel = type === 'camera' ? 1 : parseInt(parts[2]);
        const stream = cellStreamQuality[cellIndex] || 2;

        if (!dvrId || !channel) {
            container.innerHTML = '';
            if (statusEl) { statusEl.textContent = ''; statusEl.title = ''; }
            return;
        }

        container.innerHTML = `<video id="video-${cellIndex}" autoplay muted playsinline controls></video>`;
        if (statusEl) {
            statusEl.textContent = stream === 1 ? 'Łączenie HQ...' : 'Łączenie...';
            statusEl.title = '';
        }
        await startWebRTC(cellIndex, type, dvrId, channel, stream);
    }

    function waitForIceGathering(pc, timeoutMs = 400) {
        return new Promise((resolve) => {
            if (pc.iceGatheringState === 'complete') {
                return resolve();
            }
            const timer = setTimeout(() => {
                pc.removeEventListener('icegatheringstatechange', checkState);
                resolve();
            }, timeoutMs);
            function checkState() {
                if (pc.iceGatheringState === 'complete') {
                    clearTimeout(timer);
                    pc.removeEventListener('icegatheringstatechange', checkState);
                    resolve();
                }
            }
            pc.addEventListener('icegatheringstatechange', checkState);
        });
    }

    function retryLiveCell(cellIndex, video, type, dvrId, channel, stream) {
        if (document.getElementById(`video-${cellIndex}`) !== video) return;
        if (cellLiveRetryTimers[cellIndex]) return;
        const statusEl = document.getElementById(`status-${cellIndex}`);
        const attempt = (cellLiveRetryCounts[cellIndex] || 0) + 1;
        cellLiveRetryCounts[cellIndex] = attempt;
        if (stream === 1 && attempt >= 2) {
            // Some legacy NVR channels advertise HQ but never deliver a
            // decodable main stream. Keep the camera usable instead of
            // showing an endless black retry screen.
            cellStreamQuality[cellIndex] = 2;
            cellHqFallback[cellIndex] = true;
            const hqButton = document.getElementById(`hq-btn-${cellIndex}`);
            if (hqButton) hqButton.classList.remove('active');
            if (statusEl) statusEl.textContent = '🟡 HQ niedostępne — przełączanie na Live SD…';
            cellLiveRetryTimers[cellIndex] = setTimeout(() => {
                delete cellLiveRetryTimers[cellIndex];
                const key = type === 'camera' ? `camera:${dvrId}` : `nvr:${dvrId}:${channel}`;
                if (cellActiveSelection[cellIndex]?.key === key) {
                    loadChannelToCell(cellIndex, key);
                }
            }, 500);
            return;
        }
        const waitSeconds = Math.min(15, 2 + Math.max(0, attempt - 1) * 2);
        if (statusEl) statusEl.textContent = `Ponawianie połączenia (${attempt}) za ${waitSeconds} s…`;
        cellLiveRetryTimers[cellIndex] = setTimeout(() => {
            delete cellLiveRetryTimers[cellIndex];
            if (document.getElementById(`video-${cellIndex}`) !== video) return;
            const key = type === 'camera' ? `camera:${dvrId}` : `nvr:${dvrId}:${channel}`;
            if (cellActiveSelection[cellIndex]?.key !== key) return;
            if ((cellStreamQuality[cellIndex] || 2) !== stream) return;
            loadChannelToCell(cellIndex, key);
        }, waitSeconds * 1000);
    }

    function fallbackToMp4Stream(cellIndex, type, dvrId, channel, stream, expectedVideo) {
        const video = document.getElementById(`video-${cellIndex}`);
        if (!video || video !== expectedVideo || video.dataset.fallback === 'true') return;
        video.dataset.fallback = 'true';
        closePeerConnection(cellIndex);
        const statusEl = document.getElementById(`status-${cellIndex}`);
        if (statusEl) statusEl.textContent = stream === 1 ? 'Łączenie HQ...' : 'Łączenie...';
        video.srcObject = null;
        video.src = type === 'camera' ? `/api/cameras/${dvrId}/stream.mp4?stream=${stream}` : `/api/stream.mp4?dvr_id=${dvrId}&channel=${channel}&stream=${stream}`;
        video.play().catch(() => {});
        if (!cellStreamSourceInfo[cellIndex]) {
            void fetchLiveStreamSourceInfo(cellIndex, type, dvrId, channel, stream, video);
        }
    }

    async function startWebRTC(cellIndex, type, dvrId, channel, stream = 2) {
        const video = document.getElementById(`video-${cellIndex}`);
        const pc = new RTCPeerConnection();
        activePeerConnections[cellIndex] = pc;
        let receivedFrames = false;
        let usingFallback = false;
        let disconnectTimer = null;
        const isCurrent = () => document.getElementById(`video-${cellIndex}`) === video;
        const useFallback = () => {
            if (!isCurrent() || usingFallback) return;
            usingFallback = true;
            clearTimeout(fallbackTimer);
            clearTimeout(disconnectTimer);
            fallbackToMp4Stream(cellIndex, type, dvrId, channel, stream, video);
        };
        const fallbackTimer = setTimeout(() => {
            if (!receivedFrames && activePeerConnections[cellIndex] === pc) useFallback();
        }, stream === 1 ? 20000 : 8000);
        video.onplaying = () => {
            if (!isCurrent()) return;
            receivedFrames = true;
            cellLiveRetryCounts[cellIndex] = 0;
            clearTimeout(fallbackTimer);
            clearTimeout(disconnectTimer);
            renderLivePlayingStatus(cellIndex, stream);
        };
        video.onerror = () => {
            if (!isCurrent()) return;
            if (!usingFallback) useFallback();
            else retryLiveCell(cellIndex, video, type, dvrId, channel, stream);
        };
        video.onended = () => retryLiveCell(cellIndex, video, type, dvrId, channel, stream);
        pc.ontrack = event => {
            if (isCurrent() && !usingFallback && video.srcObject !== event.streams[0]) {
                video.srcObject = event.streams[0];
            }
        };
        pc.onconnectionstatechange = () => {
            if (pc.connectionState === 'failed') {
                useFallback();
            } else if (pc.connectionState === 'disconnected') {
                // Brief disconnects are common with older NVRs and often heal
                // without replacing the video element (which causes a black flash).
                disconnectTimer = setTimeout(() => {
                    if (pc.connectionState === 'disconnected') useFallback();
                }, 6000);
            } else {
                clearTimeout(disconnectTimer);
            }
        };
        pc.addTransceiver('video', { direction: 'recvonly' });
        try {
            const offer = await pc.createOffer();
            await pc.setLocalDescription(offer);
            await waitForIceGathering(pc, 400);
            if (!isCurrent() || usingFallback) return;
            const res = await fetch(type === 'camera' ? `/api/cameras/${dvrId}/webrtc` : '/api/webrtc', {
                method: 'POST', headers: { 'Content-Type': 'application/json' },
                body: JSON.stringify({ dvr_id: dvrId, channel, sdp: pc.localDescription.sdp, stream })
            });
            if (!isCurrent() || usingFallback) return;
            if (!res.ok) { useFallback(); return; }
            const answer = await res.json();
            if (isCurrent()) {
                cellStreamSourceInfo[cellIndex] = {
                    mode: answer.source_mode || '',
                    cameraIp: answer.camera_ip || '',
                    reason: answer.source_reason || '',
                };
            }
            if (isCurrent() && !usingFallback) {
                await pc.setRemoteDescription(new RTCSessionDescription({ type: answer.type, sdp: answer.sdp }));
                if (receivedFrames) renderLivePlayingStatus(cellIndex, stream);
            }
        } catch (_) { useFallback(); }
    }

    // Watchdog zamrożonego obrazu: wykrywa ciche zatrzymanie klatek (WebRTC i MP4)
    // nawet gdy połączenie sieciowe formalnie pozostaje "connected".
    const cellFreezeState = {};

    async function readCellFrameSignature(cellIndex, video) {
        const pc = activePeerConnections[cellIndex];
        if (pc && pc.connectionState !== 'closed') {
            try {
                const stats = await pc.getStats();
                let frames = 0;
                let bytes = 0;
                let foundVideo = false;
                stats.forEach(report => {
                    if (report.type === 'inbound-rtp' && (report.kind === 'video' || report.mediaType === 'video')) {
                        foundVideo = true;
                        frames += Number(report.framesDecoded || 0);
                        bytes += Number(report.bytesReceived || 0);
                    }
                });
                if (foundVideo) return `rtc:${frames}:${bytes}`;
            } catch (_) {}
        }
        return `t:${Number(video.currentTime || 0).toFixed(3)}`;
    }

    function reportStreamFrozen(cellIndex, sel, stream, stallSeconds) {
        const isCamera = sel.key.startsWith('camera:');
        const parts = sel.key.split(':');
        const deviceId = Number(parts[1] || 0) || null;
        const channel = !isCamera ? (Number(parts[2] || 0) || null) : null;
        const source = cellStreamSourceInfo[cellIndex] || {};
        void fetch('/api/status/events', {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({
                severity: 'medium',
                category: 'video',
                code: 'STREAM_FROZEN',
                title: `Zamrożony obraz (kafelek ${cellIndex + 1})`,
                message: `Strumień ${stream === 1 ? 'HQ' : 'SD'} zatrzymał się na jednej klatce przez ${stallSeconds} s — automatycznie odświeżono połączenie.`,
                hint: 'Jeśli problem powtarza się dla tej samej kamery, przełącz ją na SD lub sprawdź obciążenie go2rtc / stabilność sieci.',
                device_type: isCamera ? 'camera' : 'nvr',
                device_id: deviceId,
                device_ip: source.cameraIp || '',
                channel,
            }),
        }).catch(() => {});
    }

    async function checkFrozenLiveCells() {
        if (document.hidden) {
            for (const key of Object.keys(cellFreezeState)) delete cellFreezeState[key];
            return;
        }
        if (!document.getElementById('tab-btn-live')?.classList.contains('active')) return;
        const now = Date.now();
        for (const [cellKey, sel] of Object.entries(cellActiveSelection)) {
            if (!sel?.key) continue;
            const cellIndex = Number(cellKey);
            const video = document.getElementById(`video-${cellIndex}`);
            if (!video || video.readyState < 2) {
                delete cellFreezeState[cellIndex];
                continue;
            }
            const state = cellFreezeState[cellIndex] || (cellFreezeState[cellIndex] = {
                lastSignature: null, lastChangeAt: now, checking: false,
            });
            if (state.checking) continue;
            state.checking = true;
            try {
                const sig = await readCellFrameSignature(cellIndex, video);
                if (state.lastSignature === null || sig !== state.lastSignature) {
                    state.lastSignature = sig;
                    state.lastChangeAt = now;
                } else {
                    const stream = cellStreamQuality[cellIndex] || 2;
                    const stallLimitMs = stream === 1 ? 14000 : 10000;
                    const stalledMs = now - state.lastChangeAt;
                    if (stalledMs >= stallLimitMs) {
                        delete cellFreezeState[cellIndex];
                        const statusEl = document.getElementById(`status-${cellIndex}`);
                        if (statusEl) statusEl.textContent = '🔄 Odświeżanie zamrożonego obrazu…';
                        reportStreamFrozen(cellIndex, sel, stream, Math.round(stalledMs / 1000));
                        loadChannelToCell(cellIndex, sel.key);
                    }
                }
            } finally {
                if (cellFreezeState[cellIndex]) cellFreezeState[cellIndex].checking = false;
            }
        }
    }

    window.setInterval(() => { void checkFrozenLiveCells(); }, 3000);

    /* ===============================================================
       LOGIKA MODUŁU NAGRANIA (ZAKŁADKA 2)
       =============================================================== */

    function recordingsTabIsVisible() {
        // ``#view-recordings`` has display:flex in the stylesheet, so its
        // inline style is initially empty even though the Live tab is active.
        // The active tab button is the single source of truth.
        return document.getElementById('tab-btn-recordings')?.classList.contains('active') === true;
    }

    function updateRecCameraSelect() {
        const sel = document.getElementById('rec-camera-select');
        if (!sel) return;

        const currentVal = sel.value;
        const activeDvrs = dvrDatabase.filter(d => enabledDvrIds.has(d.id));

        let html = '<option value="">-- Wybierz kamerę do nagrań --</option>';
        let hasSelected = false;

        activeDvrs.forEach(dvr => {
            if (!dvr.channels || !dvr.channels.length) return;
            html += `<optgroup label="Rejestrator: ${dvr.name}">`;
            dvr.channels.forEach(ch => {
                const val = `${dvr.id}:${ch.channel_number}`;
                const label = `[${dvr.name}] Kanał ${ch.channel_number}: ${ch.name}`;
                const isSel = (val === currentVal);
                if (isSel) hasSelected = true;
                html += `<option value="${val}" ${isSel ? 'selected' : ''}>${label}</option>`;
            });
            html += `</optgroup>`;
        });

        sel.innerHTML = html;
        if (!hasSelected && sel.options.length > 1) {
            sel.selectedIndex = 1;
        }

        // Refreshing devices or their status happens on every screen. Do not
        // contact a recorder for recording indexes until its tab is opened.
        if (recordingsTabIsVisible()) onRecCameraChange();
    }

    async function onRecCameraChange() {
        const sel = document.getElementById('rec-camera-select');
        const infoEl = document.getElementById('rec-camera-info');
        if (!sel || !sel.value) {
            calDaysRequest++;
            calHighlightedDays.clear();
            renderCalendar();
            renderRecordingsTable([]);
            resetRecOrientationThumb('Wybierz kamerę z listy powyżej, aby wyświetlić kadr orientacyjny lokalizacji.');
            if (infoEl) infoEl.textContent = 'Wybierz kamerę, aby załadować kalendarz nagrań.';
            return;
        }

        const [dvrIdStr, chStr] = sel.value.split(':');
        const dvrId = parseInt(dvrIdStr);
        const channel = parseInt(chStr);

        if (infoEl) infoEl.textContent = 'Sprawdzanie nagrań na dysku...';
        await loadCalendarDays(dvrId, channel, calCurrentYear, calCurrentMonth);
        void refreshRecOrientationThumb(false);
        await loadRecordingsForSelectedDate();
    }

    async function loadCalendarDays(dvrId, channel, year, month) {
        const request = ++calDaysRequest;
        const infoEl = document.getElementById('rec-camera-info');
        calHighlightedDays.clear();
        renderCalendar();
        if (infoEl) infoEl.textContent = 'Sprawdzanie dni z nagraniami…';
        try {
            const res = await fetch(`/api/recordings/days?dvr_id=${dvrId}&channel=${channel}&year=${year}&month=${month}`);
            if (!res.ok) throw new Error('Nie udało się odczytać dostępności nagrań.');
            const data = await res.json();
            if (request !== calDaysRequest) return;
            calHighlightedDays = new Set((data.days || []).map(Number));
            if (infoEl) infoEl.textContent = `Dostępne dni z nagraniami: ${calHighlightedDays.size}`;
        } catch (e) {
            if (request !== calDaysRequest) return;
            if (infoEl) infoEl.textContent = 'Nie udało się sprawdzić dni z nagraniami. Wybierz kamerę ponownie.';
            console.error('Błąd pobierania dni nagrań:', e);
        }
        renderCalendar();
    }

    function changeCalMonth(delta) {
        calCurrentMonth += delta;
        if (calCurrentMonth < 1) {
            calCurrentMonth = 12;
            calCurrentYear -= 1;
        } else if (calCurrentMonth > 12) {
            calCurrentMonth = 1;
            calCurrentYear += 1;
        }

        const sel = document.getElementById('rec-camera-select');
        if (sel && sel.value) {
            const [dvrIdStr, chStr] = sel.value.split(':');
            loadCalendarDays(parseInt(dvrIdStr), parseInt(chStr), calCurrentYear, calCurrentMonth);
        } else {
            renderCalendar();
        }
    }

    function renderCalendar() {
        const monthYearEl = document.getElementById('cal-month-year');
        const gridEl = document.getElementById('cal-days-grid');
        if (!monthYearEl || !gridEl) return;

        monthYearEl.textContent = `${monthNamesPl[calCurrentMonth - 1]} ${calCurrentYear}`;
        gridEl.innerHTML = '';

        // Dni w miesiącu
        const daysInMonth = new Date(calCurrentYear, calCurrentMonth, 0).getDate();
        // Dzień tygodnia pierwszego dnia miesiąca (1 = Pn, 7 = Nd)
        let firstDayIndex = new Date(calCurrentYear, calCurrentMonth - 1, 1).getDay();
        firstDayIndex = (firstDayIndex === 0) ? 6 : firstDayIndex - 1; // Konwersja na Pn=0 .. Nd=6

        // Poprzedni miesiąc - dni dopełniające
        const prevMonthDays = new Date(calCurrentYear, calCurrentMonth - 1, 0).getDate();
        for (let i = firstDayIndex - 1; i >= 0; i--) {
            const d = prevMonthDays - i;
            const cell = document.createElement('div');
            cell.className = 'cal-day-cell other-month';
            cell.textContent = d;
            gridEl.appendChild(cell);
        }

        // Aktualny miesiąc
        for (let day = 1; day <= daysInMonth; day++) {
            const cell = document.createElement('div');
            const hasRec = calHighlightedDays.has(day);
            const isSel = (day === calSelectedDay);

            cell.className = `cal-day-cell ${hasRec ? 'has-recordings' : ''} ${isSel ? 'selected' : ''}`;
            cell.textContent = day;
            cell.title = hasRec ? 'Dostępne nagrania' : 'Brak nagrań';
            cell.onclick = () => selectCalendarDay(day);

            gridEl.appendChild(cell);
        }

        // Następny miesiąc - dni dopełniające do pełnych rzędów
        const totalCells = firstDayIndex + daysInMonth;
        const remainder = totalCells % 7;
        if (remainder !== 0) {
            const nextDays = 7 - remainder;
            for (let day = 1; day <= nextDays; day++) {
                const cell = document.createElement('div');
                cell.className = 'cal-day-cell other-month';
                cell.textContent = day;
                gridEl.appendChild(cell);
            }
        }
    }

    async function selectCalendarDay(day) {
        calSelectedDay = day;
        renderCalendar();
        await loadRecordingsForSelectedDate();
    }

    function getFormattedSelectedDate() {
        const m = calCurrentMonth < 10 ? `0${calCurrentMonth}` : `${calCurrentMonth}`;
        const d = calSelectedDay < 10 ? `0${calSelectedDay}` : `${calSelectedDay}`;
        return `${calCurrentYear}-${m}-${d}`;
    }

    async function loadRecordingsForSelectedDate() {
        const sel = document.getElementById('rec-camera-select');
        const tableTitle = document.getElementById('rec-table-title');
        const tableCount = document.getElementById('rec-table-count');
        const bodyEl = document.getElementById('rec-table-body');

        if (!sel || !sel.value) return;
        const [dvrIdStr, chStr] = sel.value.split(':');
        const dvrId = parseInt(dvrIdStr);
        const channel = parseInt(chStr);
        const dateStr = getFormattedSelectedDate();

        if (tableTitle) tableTitle.textContent = `Nagrania dla dnia: ${dateStr}`;
        if (tableCount) tableCount.textContent = 'Wyszukiwanie plików...';
        if (bodyEl) bodyEl.innerHTML = '<tr><td colspan="6" style="padding: 20px; text-align: center; color: #aaa;">Pobieranie indeksu nagrań z dysku rejestratora...</td></tr>';

        try {
            const res = await fetch(`/api/recordings/files?dvr_id=${dvrId}&channel=${channel}&date=${dateStr}`);
            if (!res.ok) {
                if (tableCount) tableCount.textContent = 'Błąd pobierania';
                if (bodyEl) bodyEl.innerHTML = '<tr><td colspan="6" style="padding: 20px; text-align: center; color: #e57373;">Nie udało się pobrać listy nagrań z rejestratora.</td></tr>';
                return;
            }

            const data = await res.json();
            currentRecordingsList = data.files || [];
            if (tableCount) tableCount.textContent = `Znaleziono plików: ${currentRecordingsList.length}`;
            renderRecordingsTable(currentRecordingsList);
        } catch (e) {
            console.error('Błąd pobierania nagrań:', e);
            if (tableCount) tableCount.textContent = 'Błąd sieci';
            if (bodyEl) bodyEl.innerHTML = '<tr><td colspan="6" style="padding: 20px; text-align: center; color: #e57373;">Błąd połączenia z serwerem.</td></tr>';
        }
    }

    function renderRecordingsTable(files) {
        const bodyEl = document.getElementById('rec-table-body');
        if (!bodyEl) return;

        if (!files || !files.length) {
            bodyEl.innerHTML = '<tr><td colspan="6" style="padding: 25px; text-align: center; color: #888;">Brak nagrań w wybranym dniu dla tej kamery.</td></tr>';
            return;
        }

        bodyEl.innerHTML = '';
        files.forEach((f, idx) => {
            const tr = document.createElement('tr');
            tr.className = 'rec-table-row';
            tr.style.borderBottom = '1px solid #333';

            tr.innerHTML = `
                <td style="padding: 8px; color: #888;">${f.index || (idx + 1)}</td>
                <td style="padding: 8px; font-weight: 500; color: #fff;">${f.start_time}</td>
                <td style="padding: 8px; color: #ccc;">${f.end_time}</td>
                <td style="padding: 8px; color: #90CAF9; font-weight: 500;">${f.duration_formatted}</td>
                <td style="padding: 8px; color: #aaa;">${f.size_mb} MB</td>
                <td style="padding: 8px; text-align: center;">
                    <button class="btn-action btn-dl" data-download-label="file" onclick='downloadRecordingFile(${JSON.stringify(f)})'>⬇ Pobierz (${downloadFormatLabel()})</button>
                </td>
            `;
            bodyEl.appendChild(tr);
        });
    }

    const REC_THUMB_STORAGE_KEY = 'nvr.rec_thumb.v1';
    let recThumbAbort = null;
    let recThumbObjectUrl = null;
    let recThumbLastCaption = '';

    function loadRecThumbSettings() {
        try {
            const raw = JSON.parse(localStorage.getItem(REC_THUMB_STORAGE_KEY) || '{}');
            const mode = ['auto_noon', 'custom', 'live'].includes(raw?.mode) ? raw.mode : 'auto_noon';
            const time = /^\d{2}:\d{2}(:\d{2})?$/.test(raw?.time || '') ? raw.time.slice(0, 5) : '12:00';
            const date = /^\d{4}-\d{2}-\d{2}$/.test(raw?.date || '') ? raw.date : '';
            return { mode, time, date };
        } catch (_) {
            return { mode: 'auto_noon', time: '12:00', date: '' };
        }
    }

    function syncRecThumbSettingsControls() {
        const cfg = loadRecThumbSettings();
        const miniMode = document.getElementById('rec-mini-mode');
        const miniTime = document.getElementById('rec-mini-time');
        const miniDate = document.getElementById('rec-mini-date');
        const miniCustom = document.getElementById('rec-mini-custom-fields');
        if (miniMode) miniMode.value = cfg.mode;
        if (miniTime) miniTime.value = cfg.time;
        if (miniDate) miniDate.value = cfg.date;
        if (miniCustom) miniCustom.style.display = cfg.mode === 'custom' ? 'flex' : 'none';

        const setMode = document.getElementById('settings-rec-thumb-mode');
        const setTime = document.getElementById('settings-rec-thumb-time');
        const setDate = document.getElementById('settings-rec-thumb-date');
        const setTimeWrap = document.getElementById('settings-rec-thumb-time-wrap');
        const setDateWrap = document.getElementById('settings-rec-thumb-date-wrap');
        if (setMode) setMode.value = cfg.mode;
        if (setTime) {
            setTime.value = cfg.time;
            setTime.disabled = cfg.mode !== 'custom';
        }
        if (setDate) setDate.value = cfg.date;
        if (setTimeWrap) setTimeWrap.style.opacity = cfg.mode === 'custom' ? '1' : '0.5';
        if (setDateWrap) setDateWrap.style.display = cfg.mode === 'custom' ? 'block' : 'none';
    }

    function onRecThumbControlChange(origin) {
        const isSettings = origin === 'settings';
        const modeEl = document.getElementById(isSettings ? 'settings-rec-thumb-mode' : 'rec-mini-mode');
        const timeEl = document.getElementById(isSettings ? 'settings-rec-thumb-time' : 'rec-mini-time');
        const dateEl = document.getElementById(isSettings ? 'settings-rec-thumb-date' : 'rec-mini-date');
        const next = {
            mode: ['auto_noon', 'custom', 'live'].includes(modeEl?.value) ? modeEl.value : 'auto_noon',
            time: /^\d{2}:\d{2}/.test(timeEl?.value || '') ? timeEl.value.slice(0, 5) : '12:00',
            date: /^\d{4}-\d{2}-\d{2}$/.test(dateEl?.value || '') ? dateEl.value : '',
        };
        try {
            localStorage.setItem(REC_THUMB_STORAGE_KEY, JSON.stringify(next));
        } catch (_) {}
        syncRecThumbSettingsControls();
        if (recordingsTabIsVisible()) void refreshRecOrientationThumb(false);
    }

    function clearRecThumbCustomDate() {
        const cfg = loadRecThumbSettings();
        cfg.date = '';
        try {
            localStorage.setItem(REC_THUMB_STORAGE_KEY, JSON.stringify(cfg));
        } catch (_) {}
        syncRecThumbSettingsControls();
        if (recordingsTabIsVisible()) void refreshRecOrientationThumb(false);
    }

    function toggleRecThumbOptions() {
        const panel = document.getElementById('rec-mini-options');
        if (!panel) return;
        syncRecThumbSettingsControls();
        panel.hidden = !panel.hidden;
    }

    function resetRecOrientationThumb(message) {
        if (recThumbAbort) {
            recThumbAbort.abort();
            recThumbAbort = null;
        }
        const img = document.getElementById('rec-mini-thumb-img');
        const status = document.getElementById('rec-mini-thumb-status');
        const badge = document.getElementById('rec-mini-thumb-badge');
        if (img) {
            img.hidden = true;
            img.removeAttribute('src');
        }
        if (recThumbObjectUrl) {
            URL.revokeObjectURL(recThumbObjectUrl);
            recThumbObjectUrl = null;
        }
        if (badge) badge.hidden = true;
        if (status) {
            status.hidden = false;
            status.textContent = message || 'Ładowanie kadru…';
        }
    }

    function pickHintDateForThumb() {
        if (calHighlightedDays.has(calSelectedDay)) {
            return getFormattedSelectedDate();
        }
        if (calHighlightedDays.size > 0) {
            const latestDay = Math.max(...Array.from(calHighlightedDays));
            const m = calCurrentMonth < 10 ? `0${calCurrentMonth}` : `${calCurrentMonth}`;
            const d = latestDay < 10 ? `0${latestDay}` : `${latestDay}`;
            return `${calCurrentYear}-${m}-${d}`;
        }
        return getFormattedSelectedDate();
    }

    async function refreshRecOrientationThumb(force = false) {
        const sel = document.getElementById('rec-camera-select');
        if (!sel || !sel.value) {
            resetRecOrientationThumb('Wybierz kamerę z listy powyżej, aby wyświetlić kadr orientacyjny lokalizacji.');
            return;
        }
        const [dvrIdStr, chStr] = sel.value.split(':');
        const camLabel = sel.options[sel.selectedIndex]?.textContent || 'Kamera';
        const cfg = loadRecThumbSettings();

        resetRecOrientationThumb(
            cfg.mode === 'live'
                ? 'Pobieranie aktualnego kadru z kamery…'
                : `Pobieranie kadru orientacyjnego (${cfg.mode === 'custom' ? cfg.time : '12:00'})…`
        );

        const controller = new AbortController();
        recThumbAbort = controller;

        const params = new URLSearchParams({
            dvr_id: dvrIdStr,
            channel: chStr,
            mode: cfg.mode,
            time: cfg.mode === 'custom' ? cfg.time : '12:00',
            hint_date: pickHintDateForThumb(),
        });
        if (cfg.mode === 'custom' && cfg.date) params.set('date', cfg.date);
        if (force) params.set('force', 'true');
        params.set('_', String(Date.now()));

        try {
            const response = await fetch(`/api/recordings/orientation-thumbnail?${params.toString()}`, {
                cache: 'no-store',
                signal: controller.signal,
            });
            if (!response.ok) {
                let detail = 'Brak dostępnego kadru orientacyjnego dla tej kamery.';
                try {
                    const body = await response.json();
                    if (body?.detail) detail = body.detail;
                } catch (_) {}
                throw new Error(detail);
            }
            const blob = await response.blob();
            if (!blob.size) throw new Error('Kamera nie zwróciła obrazu JPEG.');
            if (controller.signal.aborted) return;

            const srcKind = response.headers.get('X-Thumb-Source') || 'archive';
            const capturedAt = response.headers.get('X-Thumb-Timestamp') || '';
            const isFallback = response.headers.get('X-Thumb-Fallback') === '1';

            let labelText = '';
            if (srcKind === 'live') {
                const shortTime = capturedAt.split(' ')[1]?.slice(0, 5) || '';
                labelText = isFallback
                    ? `● Na żywo (brak wskazanego dnia)${shortTime ? ' • ' + shortTime : ''}`
                    : `● Na żywo${shortTime ? ' • ' + shortTime : ''}`;
            } else {
                const shortStamp = capturedAt ? capturedAt.slice(0, 16) : '12:00';
                labelText = `☀ Kadr z archiwum • ${shortStamp}`;
            }

            recThumbObjectUrl = URL.createObjectURL(blob);
            recThumbLastCaption = `${camLabel} — ${labelText}`;
            const img = document.getElementById('rec-mini-thumb-img');
            const status = document.getElementById('rec-mini-thumb-status');
            const badge = document.getElementById('rec-mini-thumb-badge');
            const sourceEl = document.getElementById('rec-mini-thumb-source');
            if (img) {
                img.src = recThumbObjectUrl;
                img.hidden = false;
            }
            if (status) status.hidden = true;
            if (sourceEl) sourceEl.textContent = labelText;
            if (badge) badge.hidden = false;
        } catch (error) {
            if (controller.signal.aborted) return;
            const status = document.getElementById('rec-mini-thumb-status');
            if (status) {
                status.hidden = false;
                status.textContent = error.message || 'Nie udało się pobrać miniatury kamery.';
            }
        }
    }

    function openRecThumbLightbox() {
        if (!recThumbObjectUrl) return;
        const box = document.getElementById('rec-thumb-lightbox');
        const img = document.getElementById('rec-thumb-lightbox-img');
        const cap = document.getElementById('rec-thumb-lightbox-caption');
        if (!box || !img) return;
        img.src = recThumbObjectUrl;
        if (cap) cap.textContent = recThumbLastCaption;
        box.hidden = false;
    }

    function closeRecThumbLightbox() {
        const box = document.getElementById('rec-thumb-lightbox');
        if (box) box.hidden = true;
    }

    document.addEventListener('keydown', event => {
        if (event.key === 'Escape') closeRecThumbLightbox();
    });
    syncRecThumbSettingsControls();

    function downloadRecordingFile(fileItem) {
        const sel = document.getElementById('rec-camera-select');
        if (!sel || !sel.value) return alert('Wybierz kamerę!');
        const [dvrIdStr, chStr] = sel.value.split(':');
        window.requestRecordingDownload({
            dvr_id: dvrIdStr, channel: chStr, date: getFormattedSelectedDate(),
            filename: fileItem.filename,
            start_time: fileItem.time_only_start, end_time: fileItem.time_only_end,
        });
    }

    function downloadCustomRange() {
        const sel = document.getElementById('rec-camera-select');
        if (!sel || !sel.value) return alert('Wybierz kamerę do pobrania!');
        const [dvrIdStr, chStr] = sel.value.split(':');
        window.requestRecordingDownload({
            dvr_id: dvrIdStr, channel: chStr, date: getFormattedSelectedDate(),
            start_time: document.getElementById('range-start-time').value.trim() || '00:00:00',
            end_time: document.getElementById('range-end-time').value.trim() || '23:59:59',
        });
    }

    /* ===============================================================
       ZAPISANE WIDOKI Z KAMER (BELKA SIATKI + USTAWIENIA)
       =============================================================== */

    const CAMERA_VIEW_LAYOUTS = [
        { key: '1x1', cols: 1, rows: 1, label: '1×1 (1 kamera)' },
        { key: '2x1', cols: 2, rows: 1, label: '2×1 (2 kamery)' },
        { key: '2x2', cols: 2, rows: 2, label: '2×2 (4 kamery)' },
        { key: '3x1', cols: 3, rows: 1, label: '3×1 (3 kamery)' },
        { key: '3x2', cols: 3, rows: 2, label: '3×2 (6 kamer)' },
        { key: '3x3', cols: 3, rows: 3, label: '3×3 (9 kamer)' },
        { key: '4x1', cols: 4, rows: 1, label: '4×1 (4 kamery)' },
        { key: '4x2', cols: 4, rows: 2, label: '4×2 (8 kamer)' },
        { key: '4x3', cols: 4, rows: 3, label: '4×3 (12 kamer)' },
        { key: '4x4', cols: 4, rows: 4, label: '4×4 (16 kamer)' },
    ];

    function escapeCameraViewHtml(value) {
        return String(value ?? '')
            .replace(/&/g, '&amp;')
            .replace(/</g, '&lt;')
            .replace(/>/g, '&gt;')
            .replace(/"/g, '&quot;')
            .replace(/'/g, '&#39;');
    }

    function getCameraViewLayoutMeta(layoutKey) {
        return CAMERA_VIEW_LAYOUTS.find(item => item.key === layoutKey) || CAMERA_VIEW_LAYOUTS[2];
    }

    function collectCurrentGridSlots(layoutKey = currentGridLayoutKey) {
        const meta = getCameraViewLayoutMeta(layoutKey);
        const count = meta.cols * meta.rows;
        const slots = [];
        for (let i = 0; i < count; i++) {
            const sel = cellActiveSelection[i];
            if (sel && sel.key) {
                slots.push({
                    key: sel.key,
                    label: sel.label || sel.key,
                    hq: (cellStreamQuality[i] || 2) === 1,
                });
            } else {
                slots.push(null);
            }
        }
        return slots;
    }

    function setCameraViewToolbarStatus(message, isError = false) {
        const el = document.getElementById('live-view-status');
        if (!el) return;
        clearTimeout(cameraViewStatusTimer);
        el.textContent = message || '';
        el.classList.toggle('error', Boolean(isError));
        if (message) {
            cameraViewStatusTimer = setTimeout(() => {
                if (el.textContent === message) {
                    el.textContent = '';
                    el.classList.remove('error');
                }
            }, isError ? 4500 : 2800);
        }
    }

    function setCameraViewsSettingsStatus(message, isError = false) {
        const el = document.getElementById('camera-views-settings-status');
        if (!el) return;
        el.textContent = message || '';
        el.style.color = isError ? '#ff8f8f' : '#9ad89e';
    }

    function syncCameraViewDraft(view) {
        const meta = getCameraViewLayoutMeta(view.layout);
        const count = meta.cols * meta.rows;
        const slots = [];
        for (let i = 0; i < count; i++) {
            const slot = Array.isArray(view.slots) ? view.slots[i] : null;
            if (slot && slot.key) {
                slots.push({ key: slot.key, label: slot.label || slot.key, hq: Boolean(slot.hq) });
            } else {
                slots.push(null);
            }
        }
        cameraViewDrafts.set(view.id, {
            id: view.id,
            name: view.name,
            layout: meta.key,
            slots,
        });
    }

    async function loadCameraViews(preserveDrafts = false) {
        try {
            const response = await fetch('/api/camera-views');
            if (!response.ok) throw new Error(`HTTP ${response.status}`);
            const data = await response.json();
            cameraViews = Array.isArray(data) ? data : [];
            const validIds = new Set(cameraViews.map(v => v.id));
            for (const id of [...cameraViewDrafts.keys()]) {
                if (!validIds.has(id)) cameraViewDrafts.delete(id);
            }
            if (!preserveDrafts) {
                cameraViews.forEach(view => syncCameraViewDraft(view));
            } else {
                cameraViews.forEach(view => {
                    if (!cameraViewDrafts.has(view.id)) syncCameraViewDraft(view);
                });
            }
            if (activeCameraViewId && !validIds.has(activeCameraViewId)) {
                activeCameraViewId = null;
            }
            renderCameraViewDropdown('');
            renderCameraViewsSettings();
        } catch (err) {
            console.error('Nie udało się wczytać zapisanych widoków:', err);
            setCameraViewToolbarStatus('Błąd wczytywania widoków', true);
        }
    }

    function renderCameraViewDropdown(filterText = '') {
        const dropdown = document.getElementById('live-view-dropdown');
        if (!dropdown) return;
        const query = (filterText || '').trim().toLowerCase();
        const matches = query
            ? cameraViews.filter(v => v.name.toLowerCase().includes(query))
            : cameraViews;

        if (!cameraViews.length) {
            dropdown.innerHTML = '<div class="live-view-dropdown-empty">Brak zapisanych widoków. Wpisz nazwę i kliknij „Zapisz”.</div>';
            return;
        }
        if (!matches.length) {
            dropdown.innerHTML = '<div class="live-view-dropdown-empty">Brak dopasowań — kliknij „Zapisz”, aby utworzyć nowy widok.</div>';
            return;
        }

        dropdown.innerHTML = matches.map(view => {
            const isActive = view.id === activeCameraViewId;
            const layoutLabel = (view.layout || '2x2').replace('x', '×');
            return `
                <button type="button" role="option" aria-selected="${isActive ? 'true' : 'false'}"
                        class="live-view-dropdown-item ${isActive ? 'active' : ''}"
                        onclick="applyCameraView(${view.id}, false)">
                    <span class="live-view-dropdown-item-name">${escapeCameraViewHtml(view.name)}</span>
                    <span class="live-view-dropdown-item-meta">${escapeCameraViewHtml(layoutLabel)}</span>
                </button>
            `;
        }).join('');
    }

    function openCameraViewDropdown() {
        const dropdown = document.getElementById('live-view-dropdown');
        const input = document.getElementById('live-view-name-input');
        if (!dropdown || !input) return;
        const activeView = cameraViews.find(v => v.id === activeCameraViewId);
        const filterText = activeView && input.value.trim() === activeView.name ? '' : input.value;
        renderCameraViewDropdown(filterText);
        dropdown.hidden = false;
        input.setAttribute('aria-expanded', 'true');
    }

    function closeCameraViewDropdown() {
        const dropdown = document.getElementById('live-view-dropdown');
        const input = document.getElementById('live-view-name-input');
        if (dropdown) dropdown.hidden = true;
        if (input) input.setAttribute('aria-expanded', 'false');
    }

    function toggleCameraViewDropdown(event) {
        if (event) event.stopPropagation();
        const dropdown = document.getElementById('live-view-dropdown');
        if (!dropdown) return;
        if (dropdown.hidden) {
            openCameraViewDropdown();
            document.getElementById('live-view-name-input')?.focus();
        } else {
            closeCameraViewDropdown();
        }
    }

    function onCameraViewInput(value) {
        renderCameraViewDropdown(value);
        const dropdown = document.getElementById('live-view-dropdown');
        const input = document.getElementById('live-view-name-input');
        if (dropdown && dropdown.hidden) {
            dropdown.hidden = false;
            if (input) input.setAttribute('aria-expanded', 'true');
        }
    }

    function onCameraViewInputKeydown(event) {
        if (event.key === 'Enter') {
            event.preventDefault();
            closeCameraViewDropdown();
            void saveCurrentCameraView();
        } else if (event.key === 'Escape') {
            closeCameraViewDropdown();
        } else if (event.key === 'ArrowDown') {
            openCameraViewDropdown();
            const firstItem = document.querySelector('#live-view-dropdown .live-view-dropdown-item');
            if (firstItem) {
                event.preventDefault();
                firstItem.focus();
            }
        }
    }

    document.addEventListener('click', event => {
        const combobox = document.getElementById('live-view-combobox');
        if (combobox && !combobox.contains(event.target)) {
            closeCameraViewDropdown();
        }
    });

    function resolveLiveChannelLabel(key, fallbackLabel = '') {
        if (!key) return '';
        if (key.startsWith('nvr:')) {
            const parts = key.split(':');
            const dvrId = Number(parts[1]);
            const chNum = Number(parts[2]);
            const dvr = dvrDatabase.find(d => d.id === dvrId);
            const ch = dvr?.channels?.find(c => c.channel_number === chNum);
            if (dvr && ch) {
                const ipSuffix = ch.camera_ip ? ` · ${ch.camera_ip}` : '';
                return `[${dvr.name}] Kanał ${ch.channel_number}: ${ch.name}${ipSuffix}`;
            }
        } else if (key.startsWith('camera:')) {
            const camId = Number(key.split(':')[1]);
            const cam = deviceDatabase.find(d => d.type === 'camera' && d.id === camId);
            if (cam) return `[Kamera] ${cam.name} (${cam.ip})`;
        }
        return fallbackLabel || key;
    }

    function applyCameraView(viewId, switchToLive = false) {
        const view = cameraViews.find(v => v.id === Number(viewId));
        if (!view) return;
        const meta = getCameraViewLayoutMeta(view.layout);
        const count = meta.cols * meta.rows;
        const slots = Array.isArray(view.slots) ? view.slots : [];

        activeCameraViewId = view.id;
        const input = document.getElementById('live-view-name-input');
        if (input) input.value = view.name;
        closeCameraViewDropdown();

        if (switchToLive) {
            switchMainTab('live');
        }

        // First set target selections & qualities before setGrid recreates any new cells
        const nextSelection = {};
        const nextQuality = {};
        for (let i = 0; i < count; i++) {
            const slot = slots[i];
            if (slot && slot.key) {
                nextSelection[i] = {
                    key: slot.key,
                    label: resolveLiveChannelLabel(slot.key, slot.label),
                };
                nextQuality[i] = slot.hq ? 1 : 2;
            } else {
                nextQuality[i] = 2;
            }
        }

        // Close streams for slots beyond target count or whose assignment changed
        const prevCount = currentGridCount;
        const maxCells = Math.max(prevCount, count);
        for (let i = 0; i < maxCells; i++) {
            cellLiveRetryCounts[i] = 0;
            delete cellHqFallback[i];
        }

        // Apply selection & quality maps for target cells
        for (let i = 0; i < count; i++) {
            if (nextSelection[i]) {
                cellActiveSelection[i] = nextSelection[i];
            } else {
                delete cellActiveSelection[i];
            }
            cellStreamQuality[i] = nextQuality[i];
        }
        for (let i = count; i < prevCount; i++) {
            delete cellActiveSelection[i];
        }

        setGrid(meta.cols, meta.rows);

        // Reload existing cells (setGrid only auto-loads newly appended cells)
        for (let i = 0; i < count; i++) {
            const hqBtn = document.getElementById(`hq-btn-${i}`);
            if (hqBtn) hqBtn.classList.toggle('active', cellStreamQuality[i] === 1);
            if (i < prevCount) {
                const key = cellActiveSelection[i]?.key || '';
                void loadChannelToCell(i, key);
            }
        }
        updateChannelSelectors();
        setCameraViewToolbarStatus(`Wczytano „${view.name}”`);
    }

    async function saveCurrentCameraView() {
        const input = document.getElementById('live-view-name-input');
        const saveBtn = document.getElementById('live-view-save-btn');
        if (!input) return;
        const name = input.value.trim();
        if (!name) {
            setCameraViewToolbarStatus('Podaj nazwę widoku', true);
            input.focus();
            return;
        }

        const layout = currentGridLayoutKey || localStorage.getItem('nvr.live-grid-layout') || '2x2';
        const slots = collectCurrentGridSlots(layout);
        const existing = cameraViews.find(v => v.name.toLowerCase() === name.toLowerCase());

        if (saveBtn) saveBtn.disabled = true;
        try {
            const url = existing ? `/api/camera-views/${existing.id}` : '/api/camera-views';
            const method = existing ? 'PUT' : 'POST';
            const response = await fetch(url, {
                method,
                headers: { 'Content-Type': 'application/json' },
                body: JSON.stringify({ name, layout, slots }),
            });
            const body = await response.json().catch(() => ({}));
            if (!response.ok) {
                throw new Error(body.detail || `Błąd zapisu (HTTP ${response.status})`);
            }
            activeCameraViewId = body.id;
            input.value = body.name;
            syncCameraViewDraft(body);
            await loadCameraViews(true);
            setCameraViewToolbarStatus(existing ? `Zaktualizowano „${body.name}”` : `Zapisano „${body.name}”`);
        } catch (err) {
            setCameraViewToolbarStatus(err.message || 'Nie udało się zapisać widoku', true);
        } finally {
            if (saveBtn) saveBtn.disabled = false;
        }
    }

    function buildAllCameraOptionsHtml(selectedKey = '', fallbackLabel = '') {
        let html = '<option value="">— Puste okno —</option>';
        let included = false;

        dvrDatabase.forEach(dvr => {
            if (!dvr.channels || !dvr.channels.length) return;
            html += `<optgroup label="${escapeCameraViewHtml(`Rejestrator: ${dvr.name} (${dvr.ip})`)}">`;
            dvr.channels.forEach(ch => {
                const key = `nvr:${dvr.id}:${ch.channel_number}`;
                const ipSuffix = ch.camera_ip ? ` · ${ch.camera_ip}` : '';
                const label = `[${dvr.name}] K${ch.channel_number}: ${ch.name}${ipSuffix}`;
                const isSelected = key === selectedKey;
                if (isSelected) included = true;
                html += `<option value="${escapeCameraViewHtml(key)}" ${isSelected ? 'selected' : ''}>${escapeCameraViewHtml(label)}</option>`;
            });
            html += '</optgroup>';
        });

        const standaloneCameras = deviceDatabase.filter(device => device.type === 'camera');
        if (standaloneCameras.length) {
            html += '<optgroup label="Samodzielne kamery">';
            standaloneCameras.forEach(camera => {
                const key = `camera:${camera.id}`;
                const label = `[Kamera] ${camera.name} (${camera.ip})`;
                const isSelected = key === selectedKey;
                if (isSelected) included = true;
                html += `<option value="${escapeCameraViewHtml(key)}" ${isSelected ? 'selected' : ''}>${escapeCameraViewHtml(label)}</option>`;
            });
            html += '</optgroup>';
        }

        if (selectedKey && !included) {
            const label = fallbackLabel || selectedKey;
            html = `<option value="${escapeCameraViewHtml(selectedKey)}" selected>${escapeCameraViewHtml(label)} (niedostępna)</option>` + html;
        }
        return html;
    }

    function renderCameraViewsSettings() {
        const list = document.getElementById('camera-views-settings-list');
        if (!list) return;
        if (!cameraViews.length) {
            list.innerHTML = '<div class="settings-help">Brak zapisanych widoków. Możesz dodać nowy powyżej lub zapisać bieżący układ na dolnej belce w zakładce „Widok z kamer”.</div>';
            return;
        }

        list.innerHTML = cameraViews.map(view => {
            if (!cameraViewDrafts.has(view.id)) syncCameraViewDraft(view);
            const draft = cameraViewDrafts.get(view.id);
            const meta = getCameraViewLayoutMeta(draft.layout);
            const count = meta.cols * meta.rows;
            const layoutOptions = CAMERA_VIEW_LAYOUTS.map(opt =>
                `<option value="${opt.key}" ${opt.key === meta.key ? 'selected' : ''}>${escapeCameraViewHtml(opt.label)}</option>`
            ).join('');

            let slotsHtml = '';
            for (let i = 0; i < count; i++) {
                const slot = draft.slots[i];
                const key = slot?.key || '';
                const label = slot?.label || '';
                const hq = Boolean(slot?.hq);
                slotsHtml += `
                    <div class="camera-view-slot-item">
                        <div class="camera-view-slot-header">
                            <span>Okno ${i + 1}</span>
                            <label class="camera-view-slot-hq" title="Odtwarzaj w wyższej jakości (strumień główny HQ)">
                                <input type="checkbox" ${hq ? 'checked' : ''}
                                       onchange="onCameraViewDraftSlotHqChange(${view.id}, ${i}, this.checked)">
                                HQ
                            </label>
                        </div>
                        <select onchange="onCameraViewDraftSlotChange(${view.id}, ${i}, this)">
                            ${buildAllCameraOptionsHtml(key, label)}
                        </select>
                    </div>
                `;
            }

            return `
                <div class="camera-view-card" id="camera-view-card-${view.id}">
                    <div class="camera-view-card-header">
                        <input type="text" maxlength="80" value="${escapeCameraViewHtml(draft.name)}"
                               aria-label="Nazwa widoku"
                               oninput="onCameraViewDraftNameChange(${view.id}, this.value)">
                        <select aria-label="Podział siatki widoku"
                                onchange="onCameraViewDraftLayoutChange(${view.id}, this.value)">
                            ${layoutOptions}
                        </select>
                        <div class="camera-view-card-actions">
                            <button type="button" onclick="applyCameraView(${view.id}, true)" title="Wczytaj ten widok w zakładce Widok z kamer">Wczytaj</button>
                            <button type="button" class="btn-success" style="width:auto; margin:0;" onclick="saveCameraViewFromSettings(${view.id})">Zapisz zmiany</button>
                            <button type="button" style="background:#7a2626; border-color:#9e3232; color:#fff;" onclick="deleteCameraViewFromSettings(${view.id})">Usuń</button>
                        </div>
                    </div>
                    <div class="camera-view-slots-grid" style="grid-template-columns: repeat(${meta.cols}, minmax(0, 1fr));">
                        ${slotsHtml}
                    </div>
                    <div class="camera-view-card-status" id="camera-view-card-status-${view.id}"></div>
                </div>
            `;
        }).join('');
    }

    function onCameraViewDraftNameChange(viewId, value) {
        const draft = cameraViewDrafts.get(Number(viewId));
        if (draft) draft.name = value;
    }

    function onCameraViewDraftLayoutChange(viewId, newLayout) {
        const draft = cameraViewDrafts.get(Number(viewId));
        if (!draft) return;
        const meta = getCameraViewLayoutMeta(newLayout);
        const count = meta.cols * meta.rows;
        draft.layout = meta.key;
        const resized = [];
        for (let i = 0; i < count; i++) {
            resized.push(draft.slots[i] || null);
        }
        draft.slots = resized;
        renderCameraViewsSettings();
    }

    function onCameraViewDraftSlotChange(viewId, slotIndex, selectEl) {
        const draft = cameraViewDrafts.get(Number(viewId));
        if (!draft) return;
        const key = selectEl.value;
        if (!key) {
            draft.slots[slotIndex] = null;
        } else {
            const label = resolveLiveChannelLabel(key, selectEl.options[selectEl.selectedIndex]?.textContent || key);
            const prevHq = Boolean(draft.slots[slotIndex]?.hq);
            draft.slots[slotIndex] = { key, label, hq: prevHq };
        }
    }

    function onCameraViewDraftSlotHqChange(viewId, slotIndex, checked) {
        const draft = cameraViewDrafts.get(Number(viewId));
        if (!draft || !draft.slots[slotIndex]) return;
        draft.slots[slotIndex].hq = Boolean(checked);
    }

    async function saveCameraViewFromSettings(viewId) {
        const draft = cameraViewDrafts.get(Number(viewId));
        const statusEl = document.getElementById(`camera-view-card-status-${viewId}`);
        if (!draft) return;
        const name = (draft.name || '').trim();
        if (!name) {
            if (statusEl) {
                statusEl.textContent = 'Nazwa widoku nie może być pusta.';
                statusEl.classList.add('error');
            }
            return;
        }
        try {
            const response = await fetch(`/api/camera-views/${viewId}`, {
                method: 'PUT',
                headers: { 'Content-Type': 'application/json' },
                body: JSON.stringify({
                    name,
                    layout: draft.layout,
                    slots: draft.slots,
                }),
            });
            const body = await response.json().catch(() => ({}));
            if (!response.ok) {
                throw new Error(body.detail || `HTTP ${response.status}`);
            }
            syncCameraViewDraft(body);
            if (activeCameraViewId === body.id) {
                const input = document.getElementById('live-view-name-input');
                if (input) input.value = body.name;
            }
            await loadCameraViews(true);
            const updatedStatus = document.getElementById(`camera-view-card-status-${viewId}`);
            if (updatedStatus) {
                updatedStatus.textContent = `Zapisano zmiany w widoku „${body.name}”.`;
                updatedStatus.classList.remove('error');
            }
            setCameraViewsSettingsStatus(`Zapisano widok „${body.name}”.`);
        } catch (err) {
            if (statusEl) {
                statusEl.textContent = err.message || 'Nie udało się zapisać zmian.';
                statusEl.classList.add('error');
            }
        }
    }

    async function deleteCameraViewFromSettings(viewId) {
        const view = cameraViews.find(v => v.id === Number(viewId));
        if (!view) return;
        if (!confirm(`Usunąć zapisany widok „${view.name}”?`)) return;
        try {
            const response = await fetch(`/api/camera-views/${viewId}`, { method: 'DELETE' });
            const body = await response.json().catch(() => ({}));
            if (!response.ok) {
                throw new Error(body.detail || `HTTP ${response.status}`);
            }
            cameraViewDrafts.delete(Number(viewId));
            if (activeCameraViewId === Number(viewId)) {
                activeCameraViewId = null;
                const input = document.getElementById('live-view-name-input');
                if (input && input.value.trim() === view.name) input.value = '';
            }
            await loadCameraViews(true);
            setCameraViewsSettingsStatus(`Usunięto widok „${view.name}”.`);
        } catch (err) {
            setCameraViewsSettingsStatus(err.message || 'Nie udało się usunąć widoku.', true);
        }
    }

    async function createCameraViewFromSettingsPayload(name, layout, slots) {
        const trimmed = (name || '').trim();
        if (!trimmed) {
            setCameraViewsSettingsStatus('Podaj nazwę nowego widoku.', true);
            document.getElementById('new-camera-view-name')?.focus();
            return;
        }
        try {
            const response = await fetch('/api/camera-views', {
                method: 'POST',
                headers: { 'Content-Type': 'application/json' },
                body: JSON.stringify({ name: trimmed, layout, slots }),
            });
            const body = await response.json().catch(() => ({}));
            if (!response.ok) {
                throw new Error(body.detail || `HTTP ${response.status}`);
            }
            const nameInput = document.getElementById('new-camera-view-name');
            if (nameInput) nameInput.value = '';
            syncCameraViewDraft(body);
            await loadCameraViews(true);
            setCameraViewsSettingsStatus(`Utworzono widok „${body.name}”.`);
        } catch (err) {
            setCameraViewsSettingsStatus(err.message || 'Nie udało się utworzyć widoku.', true);
        }
    }

    async function createEmptyCameraViewFromSettings() {
        const name = document.getElementById('new-camera-view-name')?.value || '';
        const layout = document.getElementById('new-camera-view-layout')?.value || '2x2';
        await createCameraViewFromSettingsPayload(name, layout, []);
    }

    async function saveCurrentGridAsNewViewFromSettings() {
        const name = document.getElementById('new-camera-view-name')?.value || '';
        const layout = currentGridLayoutKey || localStorage.getItem('nvr.live-grid-layout') || '2x2';
        const slots = collectCurrentGridSlots(layout);
        await createCameraViewFromSettingsPayload(name, layout, slots);
    }

