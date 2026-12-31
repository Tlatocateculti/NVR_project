/* Security, OAuth, SSL self-signed, RBAC, invitations, download approvals, SMTP & audit UI. */

let _secOrigins = [];
let _secStatus = null;

function _secEscape(val) {
    return String(val ?? '')
        .replace(/&/g, '&amp;')
        .replace(/</g, '&lt;')
        .replace(/>/g, '&gt;')
        .replace(/"/g, '&quot;');
}

function _secFmtDate(ts) {
    if (!ts) return '—';
    try {
        return new Date(Number(ts) * 1000).toLocaleString('pl-PL');
    } catch {
        return '—';
    }
}

async function _secFetch(url, options = {}) {
    const res = await fetch(url, {
        headers: { 'Content-Type': 'application/json', ...(options.headers || {}) },
        ...options,
    });
    let data = {};
    try {
        data = await res.json();
    } catch {
        data = {};
    }
    if (!res.ok) {
        throw new Error(data.detail || `Błąd HTTP ${res.status}`);
    }
    return data;
}

async function loadSecuritySettings() {
    const banner = document.getElementById('sec-status-banner');
    try {
        const status = await _secFetch('/api/security/status');
        _secStatus = status;
        _secOrigins = (status.allowed_origins || []).map(o => ({ ...o }));

        const userInfo = status.current_user
            ? `Zalogowano jako: <strong>${_secEscape(status.current_user.email)}</strong> (${_secEscape(status.current_user.role_label)}${status.current_user.is_owner ? ', Właściciel' : ''})`
            : 'Tryb wstępnej konfiguracji (przed włączeniem logowania).';

        const stateBadge = status.enabled
            ? '<span style="color:#7ee787;font-weight:600;">AKTYWNE</span>'
            : `<span style="color:#ffd67d;font-weight:600;">WYŁĄCZONE (blokada IP: ${_secEscape(status.setup_lock_ip || 'brak')})</span>`;

        banner.innerHTML = `Stan uwierzytelniania: ${stateBadge} · ${userInfo}`;

        document.getElementById('sec-google-id').value = status.google_client_id || '';
        document.getElementById('sec-google-secret').value = '';
        document.getElementById('sec-google-secret-hint').textContent = status.has_google_secret
            ? `(zapisany: ${status.google_client_secret_masked})`
            : '(brak)';

        document.getElementById('sec-ms-id').value = status.microsoft_client_id || '';
        document.getElementById('sec-ms-secret').value = '';
        document.getElementById('sec-ms-secret-hint').textContent = status.has_microsoft_secret
            ? `(zapisany: ${status.microsoft_client_secret_masked})`
            : '(brak)';

        const smtp = status.smtp || {};
        document.getElementById('sec-smtp-enabled').checked = !!smtp.enabled;
        document.getElementById('sec-smtp-host').value = smtp.host || '';
        document.getElementById('sec-smtp-port').value = smtp.port || 587;
        document.getElementById('sec-smtp-from').value = smtp.from || '';
        document.getElementById('sec-smtp-user').value = smtp.user || '';
        document.getElementById('sec-smtp-pass').value = '';
        document.getElementById('sec-smtp-pass-hint').textContent = smtp.has_password
            ? `(zapisane: ${smtp.password_masked})`
            : '';
        document.getElementById('sec-smtp-tls').checked = smtp.use_tls !== false;

        secRenderOrigins();
        secRenderTestActions(status);
        secRenderOwnerTransfers(status);
        await Promise.all([secLoadUsers(), secLoadInvitations(), secLoadDownloadRequests(), secLoadAudit()]);
    } catch (err) {
        if (banner) {
            banner.innerHTML = `<span style="color:#ffb4ab;">${_secEscape(err.message)}</span>`;
        }
    }
}

function secRenderOrigins() {
    const el = document.getElementById('sec-origins-list');
    if (!el) return;
    if (!_secOrigins.length) {
        el.innerHTML = '<div class="settings-help">Brak dodanych adresów.</div>';
        return;
    }
    el.innerHTML = _secOrigins.map((o, idx) => {
        const isLocal = o.kind === 'localhost' || /^https?:\/\/(localhost|127\.0\.0\.1|\[::1\])/i.test(o.url || '');
        const sslInfo = isLocal
            ? '<span style="color:#9a9a9a;">HTTP (localhost)</span>'
            : (o.has_cert
                ? `<span style="color:#7ee787;">SSL aktywny (do ${_secFmtDate(o.cert_expires_at)})</span>`
                : '<span style="color:#ffd67d;">Brak certyfikatu SSL</span>');
        const sslBtn = isLocal
            ? ''
            : `<button type="button" onclick="secGenerateSsl('${_secEscape(o.url)}')">Generuj SSL self-signed</button>`;
        const rmBtn = _secOrigins.length > 1
            ? `<button type="button" style="background:#5a2424;" onclick="secRemoveOrigin(${idx})">Usuń</button>`
            : '';
        return `<div style="display:flex;align-items:center;justify-content:space-between;gap:8px;flex-wrap:wrap;padding:6px 10px;background:#1b1b1b;border:1px solid #333;border-radius:6px;font-size:13px;">
            <div><code>${_secEscape(o.url)}</code> · ${sslInfo}</div>
            <div style="display:flex;gap:6px;flex-wrap:wrap;">${sslBtn}${rmBtn}</div>
        </div>`;
    }).join('');
}

function secAddOrigin() {
    const input = document.getElementById('sec-new-origin');
    const val = (input.value || '').trim();
    if (!val) return;
    _secOrigins.push({ url: val, kind: 'static', has_cert: false, cert_expires_at: 0 });
    input.value = '';
    secRenderOrigins();
}

function secRemoveOrigin(idx) {
    _secOrigins.splice(idx, 1);
    secRenderOrigins();
}

async function secSaveConfig() {
    const fb = document.getElementById('sec-config-feedback');
    fb.textContent = 'Zapisywanie...';
    try {
        await _secFetch('/api/security/config', {
            method: 'POST',
            body: JSON.stringify({
                google_client_id: document.getElementById('sec-google-id').value.trim(),
                google_client_secret: document.getElementById('sec-google-secret').value.trim() || null,
                microsoft_client_id: document.getElementById('sec-ms-id').value.trim(),
                microsoft_client_secret: document.getElementById('sec-ms-secret').value.trim() || null,
                allowed_origins: _secOrigins.map(o => o.url),
            }),
        });
        fb.textContent = 'Zapisano konfigurację.';
        await loadSecuritySettings();
    } catch (err) {
        fb.textContent = `Błąd: ${err.message}`;
    }
}

async function secGenerateSsl(url) {
    const fb = document.getElementById('sec-config-feedback');
    fb.textContent = `Generowanie certyfikatu SSL dla ${url}...`;
    try {
        await _secFetch('/api/security/ssl/generate', {
            method: 'POST',
            body: JSON.stringify({ url }),
        });
        fb.textContent = `Wygenerowano certyfikat SSL dla ${url}.`;
        await loadSecuritySettings();
    } catch (err) {
        fb.textContent = `Błąd SSL: ${err.message}`;
    }
}

function secRenderTestActions(status) {
    const box = document.getElementById('sec-test-actions');
    if (!box) return;
    if (!status.can_enable) {
        box.innerHTML = `<span class="settings-help" style="color:#ffd67d;">${_secEscape(status.can_enable_reason)}</span>`;
        return;
    }
    const btns = [];
    for (const p of (status.providers || [])) {
        const label = p === 'google' ? 'Google' : 'Microsoft';
        const suffix = status.enabled ? '' : '?test=1';
        btns.push(`<a href="/login/${p}${suffix}" style="display:inline-block;padding:8px 14px;border-radius:6px;background:${p === 'google' ? '#1769aa' : '#3a3a3a'};color:#fff;text-decoration:none;font-size:13px;">${status.enabled ? `Zaloguj testowo (${label})` : `Testuj i włącz przez ${label}`}</a>`);
    }
    if (status.enabled && status.current_user && status.current_user.role === 'super_admin') {
        btns.push(`<button type="button" style="background:#7a2626;border-color:#9e3232;color:#fff;" onclick="secDisableAuth()">Wyłącz uwierzytelnianie</button>`);
    }
    box.innerHTML = btns.join('');
}

async function secDisableAuth() {
    if (!confirm('Czy na pewno chcesz wyłączyć wymóg logowania?')) return;
    await _secFetch('/api/security/disable', { method: 'POST' });
    await loadSecuritySettings();
}

function secRenderOwnerTransfers(status) {
    const box = document.getElementById('sec-owner-transfer-banner');
    const pending = status.pending_owner_transfers || [];
    if (!box) return;
    if (!pending.length) {
        box.style.display = 'none';
        box.innerHTML = '';
        return;
    }
    const req = pending[0];
    const isOwner = status.current_user && status.current_user.is_owner;
    box.style.display = 'block';
    box.innerHTML = `<strong>Uwaga: aktywna procedura 14-dniowej zmiany właściciela</strong> (wykonanie: ${_secFmtDate(req.execute_after)}).` +
        (isOwner
            ? ` <div style="margin-top:8px;display:flex;gap:8px;flex-wrap:wrap;">
                <button type="button" onclick="secCancelOwnerTransfer(${req.id}, false)">Anuluj zmianę</button>
                <button type="button" style="background:#7a2626;color:#fff;" onclick="secCancelOwnerTransfer(${req.id}, true)">Anuluj i degraduj inicjatora do Administratora</button>
               </div>`
            : '');
}

async function secInitiateOwnerTransfer() {
    if (!confirm('Rozpocząć 14-dniową procedurę zmiany właściciela?')) return;
    try {
        await _secFetch('/api/security/owner-transfer', { method: 'POST' });
        await loadSecuritySettings();
    } catch (err) {
        alert(err.message);
    }
}

async function secCancelOwnerTransfer(reqId, demote) {
    try {
        await _secFetch(`/api/security/owner-transfer/${reqId}/cancel`, {
            method: 'POST',
            body: JSON.stringify({ demote_initiator: demote }),
        });
        await loadSecuritySettings();
    } catch (err) {
        alert(err.message);
    }
}

async function secLoadInvitations() {
    const box = document.getElementById('sec-invitations-list');
    if (!box) return;
    const data = await _secFetch('/api/security/invitations');
    const items = data.invitations || [];
    if (!items.length) {
        box.innerHTML = '<div class="settings-help">Brak aktywnych zaproszeń.</div>';
        return;
    }
    box.innerHTML = '<div style="font-weight:600;margin-bottom:4px;">Zaproszenia:</div>' +
        items.map(i => `<div style="display:flex;justify-content:space-between;align-items:center;padding:4px 8px;border-bottom:1px solid #2e2e2e;">
            <span>${_secEscape(i.email)} · rola: <code>${_secEscape(i.role)}</code> ${i.used_at ? '<span style="color:#7ee787;">(użyte)</span>' : ''}</span>
            <button type="button" onclick="secDeleteInvitation(${i.id})">Usuń</button>
        </div>`).join('');
}

async function secCreateInvitation() {
    const fb = document.getElementById('sec-invite-feedback');
    const email = document.getElementById('sec-invite-email').value.trim();
    const role = document.getElementById('sec-invite-role').value;
    if (!email) return;
    try {
        const res = await _secFetch('/api/security/invitations', {
            method: 'POST',
            body: JSON.stringify({ email, role }),
        });
        document.getElementById('sec-invite-email').value = '';
        fb.textContent = res.email_sent
            ? `Wysłano zaproszenie e-mail do ${email}.`
            : `Dodano zaproszenie (SMTP wyłączone/błąd). Link do logowania: ${res.invite_url}`;
        await secLoadInvitations();
    } catch (err) {
        fb.textContent = `Błąd: ${err.message}`;
    }
}

async function secDeleteInvitation(id) {
    await _secFetch(`/api/security/invitations/${id}`, { method: 'DELETE' });
    await secLoadInvitations();
}

async function secLoadUsers() {
    const box = document.getElementById('sec-users-list');
    if (!box) return;
    const data = await _secFetch('/api/security/users');
    const users = data.users || [];
    if (!users.length) {
        box.innerHTML = '<div class="settings-help">Brak zarejestrowanych kont (po pierwszym logowaniu testowym pojawi się tu właściciel).</div>';
        return;
    }
    const labels = (_secStatus && _secStatus.role_labels) || {};
    const roles = (_secStatus && _secStatus.roles) || ['pending', 'guest', 'user', 'advanced_user', 'admin', 'super_admin'];
    box.innerHTML = '<div style="font-weight:600;margin-bottom:4px;">Użytkownicy:</div>' +
        users.map(u => {
            const opts = roles.map(r => `<option value="${r}" ${r === u.role ? 'selected' : ''}>${_secEscape(labels[r] || r)}</option>`).join('');
            const lock = u.permissions_locked_by_superadmin ? ' 🔒' : '';
            const ownerTag = u.is_owner ? ' <span style="color:#ffd67d;">[Właściciel]</span>' : '';
            return `<div style="display:flex;justify-content:space-between;align-items:center;gap:8px;flex-wrap:wrap;padding:6px 8px;border-bottom:1px solid #2e2e2e;">
                <div><strong>${_secEscape(u.email)}</strong>${ownerTag}${lock}<br><span class="settings-help">ostatnie logowanie: ${_secFmtDate(u.last_login_at)}</span></div>
                <div style="display:flex;gap:6px;align-items:center;">
                    <select id="sec-role-${u.id}">${opts}</select>
                    <button type="button" onclick="secUpdateUserRole(${u.id})">Zapisz rolę</button>
                    ${u.is_owner ? '' : `<button type="button" style="background:#5a2424;" onclick="secDeleteUser(${u.id})">Usuń</button>`}
                </div>
            </div>`;
        }).join('');
}

async function secUpdateUserRole(userId) {
    const role = document.getElementById(`sec-role-${userId}`).value;
    try {
        await _secFetch(`/api/security/users/${userId}/role`, {
            method: 'POST',
            body: JSON.stringify({ role }),
        });
        await secLoadUsers();
    } catch (err) {
        alert(err.message);
    }
}

async function secDeleteUser(userId) {
    if (!confirm('Usunąć to konto?')) return;
    try {
        await _secFetch(`/api/security/users/${userId}`, { method: 'DELETE' });
        await secLoadUsers();
    } catch (err) {
        alert(err.message);
    }
}

async function secLoadDownloadRequests() {
    const box = document.getElementById('sec-download-requests-list');
    if (!box) return;
    const data = await _secFetch('/api/security/download-requests');
    const items = data.requests || [];
    if (!items.length) {
        box.innerHTML = '<div class="settings-help">Brak wniosków o pobranie nagrań.</div>';
        return;
    }
    box.innerHTML = items.map(r => {
        const actions = r.status === 'pending_approval'
            ? `<select id="sec-dl-mode-${r.id}">
                    <option value="once">Jednorazowo</option>
                    <option value="while_cached">Dopóki w cache</option>
                    <option value="until_expiry">Do wygaśnięcia</option>
               </select>
               <button type="button" onclick="secApproveDownload(${r.id})">Zatwierdź</button>
               <button type="button" style="background:#5a2424;" onclick="secRejectDownload(${r.id})">Odrzuć</button>`
            : `<span>status: <code>${_secEscape(r.status)}</code> (pobrań: ${r.download_count || 0})</span>`;
        return `<div style="display:flex;justify-content:space-between;align-items:center;gap:8px;flex-wrap:wrap;padding:6px 8px;border-bottom:1px solid #2e2e2e;">
            <span>${_secEscape(r.user_email || `ID ${r.user_id}`)} · kamera ${r.dvr_id}/${r.channel} (${_secEscape(r.recording_date)} ${_secEscape(r.start_time)}-${_secEscape(r.end_time)})</span>
            <div style="display:flex;gap:6px;align-items:center;">${actions}</div>
        </div>`;
    }).join('');
}

async function secApproveDownload(id) {
    const mode = document.getElementById(`sec-dl-mode-${id}`).value;
    await _secFetch(`/api/security/download-requests/${id}/approve`, {
        method: 'POST',
        body: JSON.stringify({ mode }),
    });
    await secLoadDownloadRequests();
}

async function secRejectDownload(id) {
    await _secFetch(`/api/security/download-requests/${id}/reject`, { method: 'POST' });
    await secLoadDownloadRequests();
}

async function secSaveSmtp() {
    const fb = document.getElementById('sec-smtp-feedback');
    try {
        await _secFetch('/api/security/smtp', {
            method: 'POST',
            body: JSON.stringify({
                enabled: document.getElementById('sec-smtp-enabled').checked,
                host: document.getElementById('sec-smtp-host').value.trim(),
                port: Number(document.getElementById('sec-smtp-port').value || 587),
                from: document.getElementById('sec-smtp-from').value.trim(),
                user: document.getElementById('sec-smtp-user').value.trim(),
                password: document.getElementById('sec-smtp-pass').value || null,
                use_tls: document.getElementById('sec-smtp-tls').checked,
            }),
        });
        fb.textContent = 'Zapisano ustawienia SMTP.';
    } catch (err) {
        fb.textContent = `Błąd: ${err.message}`;
    }
}

async function secTestSmtp() {
    const fb = document.getElementById('sec-smtp-feedback');
    fb.textContent = 'Wysyłanie testu...';
    try {
        const res = await _secFetch('/api/security/smtp/test', { method: 'POST', body: '{}' });
        fb.textContent = `Wysłano wiadomość testową na ${res.to}.`;
    } catch (err) {
        fb.textContent = `Błąd SMTP: ${err.message}`;
    }
}

async function secLoadAudit() {
    const box = document.getElementById('sec-audit-list');
    if (!box) return;
    const data = await _secFetch('/api/security/audit?limit=100');
    const events = data.events || [];
    if (!events.length) {
        box.innerHTML = '<div class="settings-help">Brak wpisów audytu.</div>';
        return;
    }
    box.innerHTML = events.map(e =>
        `<div style="padding:5px 8px;border-bottom:1px solid #2a2a2a;">
            <span style="color:#9a9a9a;">${_secFmtDate(e.last_seen_at)}</span> ·
            <strong>${_secEscape(e.title)}</strong> — ${_secEscape(e.message)}
        </div>`
    ).join('');
}
