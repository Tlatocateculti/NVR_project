    const STATUS_SEVERITIES = ['info', 'low', 'medium', 'high', 'critical'];
    let statusEventsOffset = 0;
    const statusEventsLimit = 100;
    let statusEventsCache = [];
    let statusCategoriesLoaded = false;
    let statusSearchTimer = null;
    let statusExpandedIds = new Set();

    function escapeStatusHtml(value) {
        return String(value ?? '')
            .replace(/&/g, '&amp;')
            .replace(/</g, '&lt;')
            .replace(/>/g, '&gt;')
            .replace(/"/g, '&quot;');
    }

    function formatStatusTime(epochSeconds) {
        if (!epochSeconds) return '—';
        try {
            return new Date(epochSeconds * 1000).toLocaleString('pl-PL', {
                year: 'numeric', month: '2-digit', day: '2-digit',
                hour: '2-digit', minute: '2-digit', second: '2-digit',
            });
        } catch (_) {
            return '—';
        }
    }

    const STATUS_USER_PREFS_KEY = 'nvr_status_user_prefs_v1';
    let statusAdminPolicy = {
        min_severity: 'info',
        enabled_categories: null,
    };
    let statusAllCategories = {};

    function loadStatusUserPrefs() {
        try {
            const raw = localStorage.getItem(STATUS_USER_PREFS_KEY);
            if (!raw) return null;
            return JSON.parse(raw);
        } catch (_) {
            return null;
        }
    }

    function saveStatusUserPrefs() {
        const severities = [...document.querySelectorAll('#status-sev-chips input[type="checkbox"]:not(:disabled)')]
            .filter(box => box.checked)
            .map(box => box.value);
        const category = document.getElementById('status-category-filter')?.value || '';
        try {
            localStorage.setItem(STATUS_USER_PREFS_KEY, JSON.stringify({ severities, category }));
        } catch (_) {}
    }

    function applyStatusAdminPolicy(settings, categoriesMap) {
        if (categoriesMap) statusAllCategories = categoriesMap;
        const minSev = settings?.min_severity || 'info';
        const minRank = STATUS_SEVERITIES.indexOf(minSev);
        const allowedCats = Array.isArray(settings?.enabled_categories)
            ? settings.enabled_categories
            : Object.keys(statusAllCategories);
        statusAdminPolicy = { min_severity: minSev, enabled_categories: allowedCats };

        const prefs = loadStatusUserPrefs();
        document.querySelectorAll('#status-sev-chips input[type="checkbox"]').forEach(box => {
            const rank = STATUS_SEVERITIES.indexOf(box.value);
            const allowed = rank >= (minRank < 0 ? 0 : minRank);
            const chip = box.closest('.status-sev-chip');
            box.disabled = !allowed;
            if (!allowed) {
                box.checked = false;
                if (chip) {
                    chip.style.opacity = '0.4';
                    chip.title = 'Wyłączone globalnie przez administratora';
                }
            } else {
                if (prefs && Array.isArray(prefs.severities)) {
                    box.checked = prefs.severities.includes(box.value);
                } else {
                    box.checked = true;
                }
                if (chip) {
                    chip.style.opacity = '';
                    chip.title = '';
                }
            }
        });

        document.querySelectorAll('#status-summary-grid .status-kpi-card').forEach(card => {
            const rank = STATUS_SEVERITIES.indexOf(card.dataset.sev);
            const allowed = rank >= (minRank < 0 ? 0 : minRank);
            card.style.opacity = allowed ? '' : '0.4';
            card.disabled = !allowed;
            card.title = allowed ? '' : 'Wyłączone globalnie przez administratora';
        });

        const sel = document.getElementById('status-category-filter');
        if (sel && Object.keys(statusAllCategories).length) {
            const prev = sel.value || (prefs?.category || '');
            sel.innerHTML = '<option value="">Wszystkie dozwolone kategorie</option>';
            for (const [key, label] of Object.entries(statusAllCategories)) {
                if (!allowedCats.includes(key)) continue;
                const opt = document.createElement('option');
                opt.value = key;
                opt.textContent = label;
                sel.appendChild(opt);
            }
            sel.value = allowedCats.includes(prev) ? prev : '';
        }
    }

    function getSelectedStatusSeverities() {
        const boxes = document.querySelectorAll('#status-sev-chips input[type="checkbox"]');
        const selected = [];
        boxes.forEach(box => {
            const chip = box.closest('.status-sev-chip');
            if (chip) chip.classList.toggle('active', box.checked && !box.disabled);
            if (box.checked && !box.disabled) selected.push(box.value);
        });
        document.querySelectorAll('#status-summary-grid .status-kpi-card').forEach(card => {
            const sev = card.dataset.sev;
            card.classList.toggle('active', selected.length === 1 && selected[0] === sev);
        });
        return selected;
    }

    function soloStatusSeverity(sev) {
        const boxes = [...document.querySelectorAll('#status-sev-chips input[type="checkbox"]:not(:disabled)')];
        if (!boxes.some(b => b.value === sev)) return;
        const current = getSelectedStatusSeverities();
        const selectAll = current.length === 1 && current[0] === sev;
        boxes.forEach(box => { box.checked = selectAll || box.value === sev; });
        onStatusFilterChange();
    }

    function resetStatusFilters() {
        document.querySelectorAll('#status-sev-chips input[type="checkbox"]:not(:disabled)').forEach(box => { box.checked = true; });
        const cat = document.getElementById('status-category-filter');
        if (cat) cat.value = '';
        const search = document.getElementById('status-search-input');
        if (search) search.value = '';
        try { localStorage.removeItem(STATUS_USER_PREFS_KEY); } catch (_) {}
        onStatusFilterChange();
    }

    function scheduleStatusSearch() {
        clearTimeout(statusSearchTimer);
        statusSearchTimer = setTimeout(() => onStatusFilterChange(), 220);
    }

    function onStatusFilterChange() {
        saveStatusUserPrefs();
        statusEventsOffset = 0;
        void loadStatusEvents(false);
    }

    async function loadAdminStatusSettings() {
        try {
            const [settingsResp, summaryResp] = await Promise.all([
                fetch('/api/status/settings'),
                fetch('/api/status/summary'),
            ]);
            if (!settingsResp.ok) return;
            const s = await settingsResp.json();
            const sum = summaryResp.ok ? await summaryResp.json() : {};
            const categories = sum.categories || statusAllCategories || {};
            if (Object.keys(categories).length) statusAllCategories = categories;

            const setVal = (id, v) => { const el = document.getElementById(id); if (el) el.value = String(v); };
            setVal('admin-status-retention-days', s.retention_days ?? 7);
            setVal('admin-status-max-entries', s.max_entries ?? 10000);
            setVal('admin-status-min-severity', s.min_severity ?? 'info');
            setVal('admin-status-diagnose-interval', s.diagnose_interval_seconds ?? 60);
            setVal('admin-status-dedup-window', s.dedup_window_seconds ?? 120);
            setVal('admin-status-poll-cache', s.status_poll_cache_seconds ?? 60);

            const container = document.getElementById('admin-status-categories-list');
            if (container) {
                const enabled = Array.isArray(s.enabled_categories) ? s.enabled_categories : Object.keys(categories);
                container.innerHTML = Object.entries(categories).map(([key, label]) => `
                    <label style="display:inline-flex; align-items:center; gap:6px; cursor:pointer;">
                        <input type="checkbox" value="${escapeStatusHtml(key)}" ${enabled.includes(key) ? 'checked' : ''}>
                        <span>${escapeStatusHtml(label)}</span>
                    </label>
                `).join('');
            }
        } catch (_) {}
    }

    async function saveAdminStatusSettings() {
        const fb = document.getElementById('admin-status-feedback');
        const enabledCategories = [...document.querySelectorAll('#admin-status-categories-list input[type="checkbox"]')]
            .filter(box => box.checked)
            .map(box => box.value);
        const payload = {
            retention_days: parseInt(document.getElementById('admin-status-retention-days')?.value || '7', 10),
            max_entries: parseInt(document.getElementById('admin-status-max-entries')?.value || '10000', 10),
            min_severity: document.getElementById('admin-status-min-severity')?.value || 'info',
            diagnose_interval_seconds: parseInt(document.getElementById('admin-status-diagnose-interval')?.value || '60', 10),
            dedup_window_seconds: parseInt(document.getElementById('admin-status-dedup-window')?.value || '120', 10),
            status_poll_cache_seconds: parseInt(document.getElementById('admin-status-poll-cache')?.value || '60', 10),
            enabled_categories: enabledCategories,
        };
        try {
            const resp = await fetch('/api/status/settings', {
                method: 'PUT',
                headers: { 'Content-Type': 'application/json' },
                body: JSON.stringify(payload),
            });
            if (!resp.ok) throw new Error('HTTP ' + resp.status);
            if (fb) fb.textContent = 'Zapisano globalne ustawienia dziennika zdarzeń.';
            statusCategoriesLoaded = false;
            await refreshStatusView(true);
        } catch (err) {
            if (fb) fb.textContent = 'Błąd zapisu: ' + err.message;
        }
    }

    function toggleStatusRetentionPanel() {
        const panel = document.getElementById('status-retention-panel');
        if (!panel) return;
        panel.hidden = !panel.hidden;
        if (!panel.hidden) void loadStatusRetentionSettings();
    }

    async function loadStatusRetentionSettings() {
        try {
            const resp = await fetch('/api/status/settings');
            if (!resp.ok) return;
            const data = await resp.json();
            const daysSel = document.getElementById('status-retention-days');
            const maxSel = document.getElementById('status-max-entries');
            if (daysSel) daysSel.value = String(data.retention_days ?? 7);
            if (maxSel) maxSel.value = String(data.max_entries ?? 10000);
        } catch (_) {}
    }

    async function saveStatusRetentionSettings() {
        const days = parseInt(document.getElementById('status-retention-days')?.value || '7', 10);
        const maxEntries = parseInt(document.getElementById('status-max-entries')?.value || '10000', 10);
        const fb = document.getElementById('status-retention-feedback');
        try {
            const resp = await fetch('/api/status/settings', {
                method: 'PUT',
                headers: { 'Content-Type': 'application/json' },
                body: JSON.stringify({ retention_days: days, max_entries: maxEntries }),
            });
            if (!resp.ok) throw new Error('HTTP ' + resp.status);
            if (fb) fb.textContent = 'Zapisano limit retencji.';
            void refreshStatusView(true);
        } catch (err) {
            if (fb) fb.textContent = 'Błąd zapisu: ' + err.message;
        }
    }

    async function refreshStatusSummaryBadge() {
        try {
            const resp = await fetch('/api/status/summary');
            if (!resp.ok) return;
            const data = await resp.json();
            const badge = document.getElementById('status-tab-badge');
            const attention = Number(data.attention_24h || 0);
            if (badge) {
                badge.hidden = attention <= 0;
                badge.textContent = attention > 99 ? '99+' : String(attention);
            }
            for (const sev of STATUS_SEVERITIES) {
                const el = document.getElementById(`kpi-${sev}`);
                const el24 = document.getElementById(`kpi-${sev}-24h`);
                if (el) el.textContent = String(data.counts?.[sev] ?? 0);
                if (el24) el24.textContent = `24h: ${data.counts_24h?.[sev] ?? 0}`;
            }
            if (!statusCategoriesLoaded && data.categories) {
                applyStatusAdminPolicy(data.settings, data.categories);
                statusCategoriesLoaded = true;
            }
        } catch (_) {}
    }

    async function refreshStatusView(resetOffset) {
        if (resetOffset) statusEventsOffset = 0;
        await refreshStatusSummaryBadge();
        await loadStatusEvents(false);
    }

    async function loadStatusEvents(append) {
        const tbody = document.getElementById('status-events-tbody');
        if (!tbody) return;
        const severities = getSelectedStatusSeverities();
        const category = document.getElementById('status-category-filter')?.value || '';
        const search = document.getElementById('status-search-input')?.value?.trim() || '';
        const params = new URLSearchParams({
            limit: String(statusEventsLimit),
            offset: String(append ? statusEventsOffset : 0),
        });
        if (severities.length === 0) {
            statusEventsCache = [];
            renderStatusEvents(0);
            return;
        }
        if (severities.length < STATUS_SEVERITIES.length) {
            params.set('severities', severities.join(','));
        }
        if (category) params.set('category', category);
        if (search) params.set('search', search);

        try {
            const resp = await fetch(`/api/status/events?${params.toString()}`);
            if (!resp.ok) throw new Error('HTTP ' + resp.status);
            const data = await resp.json();
            if (append) {
                statusEventsCache = statusEventsCache.concat(data.events || []);
            } else {
                statusEventsCache = data.events || [];
            }
            statusEventsOffset = statusEventsCache.length;
            renderStatusEvents(Number(data.total || 0));
        } catch (err) {
            tbody.innerHTML = `<tr><td colspan="5" class="status-empty">Nie udało się pobrać zdarzeń: ${escapeStatusHtml(err.message)}</td></tr>`;
        }
    }

    function loadMoreStatusEvents() {
        void loadStatusEvents(true);
    }

    function toggleStatusRowDetail(eventId) {
        if (statusExpandedIds.has(eventId)) statusExpandedIds.delete(eventId);
        else statusExpandedIds.add(eventId);
        renderStatusEvents(null);
    }

    let statusLastTotal = 0;
    function renderStatusEvents(totalOrNull) {
        if (totalOrNull !== null) statusLastTotal = totalOrNull;
        const tbody = document.getElementById('status-events-tbody');
        const footerCount = document.getElementById('status-footer-count');
        const loadMoreBtn = document.getElementById('status-load-more-btn');
        if (!tbody) return;

        if (!statusEventsCache.length) {
            tbody.innerHTML = '<tr><td colspan="5" class="status-empty">Brak zdarzeń spełniających wybrane kryteria.</td></tr>';
        } else {
            const rows = [];
            for (const ev of statusEventsCache) {
                const deviceParts = [];
                if (ev.device_name) deviceParts.push(ev.device_name);
                if (ev.device_ip) deviceParts.push(ev.device_ip);
                if (ev.channel) deviceParts.push(`kan. ${ev.channel}`);
                const deviceLabel = deviceParts.length ? deviceParts.join(' • ') : 'System';
                const occBadge = ev.occurrences > 1 ? `<span class="status-occ-badge" title="Liczba powtórzeń">×${ev.occurrences}</span>` : '';
                rows.push(`
                    <tr class="status-row" onclick="toggleStatusRowDetail(${ev.id})">
                        <td><span class="sev-pill sev-${escapeStatusHtml(ev.severity)}"><span class="status-dot"></span>${escapeStatusHtml(ev.severity_label || ev.severity)}</span></td>
                        <td style="white-space:nowrap; color:#bdbdbd;">${escapeStatusHtml(formatStatusTime(ev.last_seen_at))}${occBadge}</td>
                        <td style="color:#d0d0d0;">${escapeStatusHtml(ev.category_label || ev.category)}</td>
                        <td style="color:#d0d0d0;">${escapeStatusHtml(deviceLabel)}</td>
                        <td>
                            <div style="font-weight:600; color:#f2f2f2;">${escapeStatusHtml(ev.message)}</div>
                            <div style="font-size:11px; color:#8f96a3; margin-top:2px;">Kod: ${escapeStatusHtml(ev.code)}</div>
                        </td>
                    </tr>
                `);
                if (statusExpandedIds.has(ev.id)) {
                    rows.push(`
                        <tr class="status-detail-row">
                            <td colspan="5">
                                <div><strong>Pierwsze wystąpienie:</strong> ${escapeStatusHtml(formatStatusTime(ev.created_at))} &nbsp;|&nbsp; <strong>Ostatnie:</strong> ${escapeStatusHtml(formatStatusTime(ev.last_seen_at))} &nbsp;|&nbsp; <strong>Powtórzenia:</strong> ${ev.occurrences}</div>
                                ${ev.hint ? `<div class="status-hint"><strong>Sugestia naprawy:</strong> ${escapeStatusHtml(ev.hint)}</div>` : ''}
                                ${ev.detail ? `<div class="status-raw"><strong>Szczegóły techniczne:</strong> ${escapeStatusHtml(ev.detail)}</div>` : ''}
                            </td>
                        </tr>
                    `);
                }
            }
            tbody.innerHTML = rows.join('');
        }
        if (footerCount) {
            footerCount.textContent = `Wyświetlono ${statusEventsCache.length} z ${statusLastTotal} zdarzeń`;
        }
        if (loadMoreBtn) {
            loadMoreBtn.hidden = statusEventsCache.length >= statusLastTotal;
        }
    }

    async function runStatusDiagnostics() {
        try {
            const resp = await fetch('/api/status/diagnose', { method: 'POST' });
            if (!resp.ok) throw new Error('HTTP ' + resp.status);
            await refreshStatusView(true);
        } catch (err) {
            alert('Nie udało się uruchomić diagnostyki: ' + err.message);
        }
    }

    async function clearStatusLog() {
        if (!confirm('Czy na pewno wyczyścić cały dziennik zdarzeń w zakładce Status?')) return;
        try {
            const resp = await fetch('/api/status/events', { method: 'DELETE' });
            if (!resp.ok) throw new Error('HTTP ' + resp.status);
            statusExpandedIds.clear();
            await refreshStatusView(true);
        } catch (err) {
            alert('Nie udało się wyczyścić dziennika: ' + err.message);
        }
    }
