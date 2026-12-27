// Values from scans, lookups and the network go through escHtml() before they reach innerHTML,
// and through jsArg() inside onclick="..." so they can only ever be a quoted string argument.
function escHtml(v) {
    return String(v).replace(/[&<>"']/g, c => ({'&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;'}[c]));
}

function jsArg(v) {
    return escHtml(JSON.stringify(String(v)));
}

// The server refuses API calls without this header, so other websites can't trigger them.
const browserFetch = window.fetch.bind(window);
window.fetch = (url, opts = {}) => {
    const headers = new Headers(opts.headers || {});
    headers.set('X-Command-Center', '1');
    return browserFetch(url, {...opts, headers});
};

// ============================================================================
// TAB SWITCHING
// ============================================================================
function switchTab(tabName) {
    if (tabName === 'ipintel') tabName = 'osint';
    document.querySelectorAll('.nav-tab').forEach(t => t.classList.remove('active'));
    document.querySelectorAll('.tab-content').forEach(c => c.classList.remove('active'));
    document.querySelector(`[data-tab="${tabName}"]`).classList.add('active');
    document.getElementById(`tab-${tabName}`).classList.add('active');

    if (tabName === 'activity') loadActivity();
    if (tabName === 'investigations') { loadCases(); loadAudits(); searchIncidents(); }
    if (tabName === 'status') { loadStatus(); startHud(); } else { stopHud(); }
}

document.querySelectorAll('.nav-tab').forEach(tab => {
    tab.addEventListener('click', () => switchTab(tab.dataset.tab));
});

// ============================================================================
// SYSTEM STATUS
// ============================================================================
// ============================================================================
// SYSTEM LOAD GRAPHICS (System Status tab)
// ============================================================================
const HUD = { hist: [], trail: [], last: null, timer: null, maxHist: 90, maxTrail: 28 };

function hudSize(canvas, h) {
    const dpr = window.devicePixelRatio || 1;
    const w = canvas.clientWidth || 300;
    canvas.width = Math.round(w * dpr);
    canvas.height = Math.round(h * dpr);
    canvas.style.height = h + 'px';
    const c = canvas.getContext('2d');
    c.setTransform(dpr, 0, 0, dpr, 0, 0);
    c.clearRect(0, 0, w, h);
    return { c: c, w: w, h: h };
}

function renderHudBars(m) {
    const row = (label, pct, sub) => {
        if (pct === null || pct === undefined) {
            return `<div class="hud-row"><div class="hud-label">${escHtml(label)}</div><div class="hud-track"></div><div class="hud-val text-muted">${escHtml(sub || 'not reported')}</div></div>`;
        }
        const note = sub ? ` <span class="text-muted">${escHtml(sub)}</span>` : '';
        return `<div class="hud-row"><div class="hud-label">${escHtml(label)}</div><div class="hud-track"><div class="hud-fill" style="width:${Math.min(100, pct)}%"></div></div><div class="hud-val">${pct.toFixed(1)}%${note}</div></div>`;
    };
    document.getElementById('hudBars').innerHTML =
        row('CPU', m.cpu.percent, `${m.cpu.cores} cores`) +
        row('RAM', m.ram.percent, `${m.ram.used_gb} / ${m.ram.total_gb} GB`) +
        row('DISK', m.disk.percent, '');
}

function drawCores(m) {
    const cv = document.getElementById('hudCores');
    if (!cv) return;
    const s = hudSize(cv, 170);
    const c = s.c, w = s.w, h = s.h;
    const cores = m.cpu.per_core || [];
    if (!cores.length) return;
    const gap = 6;
    const bw = Math.max(6, (w - 30 - gap * (cores.length - 1)) / cores.length);
    const base = h - 22, top = 10;
    c.font = '10px ui-monospace, Menlo, monospace';
    c.textAlign = 'center';
    cores.forEach((v, i) => {
        const x = 15 + i * (bw + gap);
        const bh = (base - top) * Math.min(100, v) / 100;
        c.fillStyle = 'rgba(109, 74, 255, .12)';
        c.fillRect(x, top, bw, base - top);
        const g = c.createLinearGradient(0, base - bh, 0, base);
        g.addColorStop(0, '#00ff41');
        g.addColorStop(1, 'rgba(109, 74, 255, .7)');
        c.fillStyle = g;
        c.fillRect(x, base - bh, bw, bh);
        c.fillStyle = '#9d8fd0';
        c.fillText('C' + i, x + bw / 2, h - 6);
    });
    c.textAlign = 'left';
}

function setBalanceReadout(m) {
    const el = document.getElementById('hudBalanceReadout');
    if (!el) return;
    const cpu = m.cpu.percent, ram = m.ram.percent;
    const sum = cpu + ram;
    const share = sum > 0 ? cpu / sum : 0.5;
    const diff = Math.abs(share - 0.5);
    const label = sum === 0 ? 'idle' : diff < 0.1 ? 'balanced' : (share > 0.5 ? 'CPU-heavy' : 'RAM-heavy');
    el.innerHTML = `Balance: <span style="color:#c9b6ff">${label}</span>`;
}

async function pollHud() {
    try {
        const r = await fetch('/api/system/metrics');
        if (!r.ok) return;
        const m = await r.json();
        HUD.last = m;
        HUD.hist.push({ cpu: m.cpu.percent, ram: m.ram.percent, gpu: m.gpu ? m.gpu.percent : null });
        if (HUD.hist.length > HUD.maxHist) HUD.hist.shift();
        renderHudBars(m);
        drawCores(m);
        setBalanceReadout(m);
    } catch (e) {
        // network hiccup: keep the last drawing
    }
}

function startHud() {
    if (HUD.timer) return;
    pollHud();
    HUD.timer = setInterval(pollHud, 2000);
}

function stopHud() {
    if (HUD.timer) clearInterval(HUD.timer);
    HUD.timer = null;
}

window.addEventListener('resize', () => {
    if (!HUD.last || !document.getElementById('tab-status').classList.contains('active')) return;
    drawCores(HUD.last);
});

async function loadStatus() {
    try {
        const res = await fetch('/api/status');
        const data = await res.json();
        const caps = data.capabilities;
        const tools = data.tools;

        document.getElementById('headerInfo').innerHTML = `
            IP: <span>${escHtml(data.local_ip)}</span> | Subnet: <span>${escHtml(data.subnet)}</span> | GW: <span>${escHtml(data.gateway || 'N/A')}</span>
        `;

        const html = `
            <div class="status-grid">
                <div class="status-item">
                    <div class="status-label">Local IP</div>
                    <div class="status-value">${escHtml(data.local_ip)}</div>
                </div>
                <div class="status-item">
                    <div class="status-label">Subnet</div>
                    <div class="status-value">${escHtml(data.subnet)}</div>
                </div>
                <div class="status-item">
                    <div class="status-label">Gateway</div>
                    <div class="status-value">${escHtml(data.gateway || 'N/A')}</div>
                </div>
                <div class="status-item">
                    <div class="status-label">Interface</div>
                    <div class="status-value">${escHtml(data.interface || 'N/A')}</div>
                </div>
            </div>
            <h3 class="mt-3" style="color:#6d4aff;font-size:0.85rem;text-transform:uppercase;">Capabilities</h3>
            <div class="status-grid mt-1">
                <div class="status-item">
                    <div class="status-label">Nmap</div>
                    <div class="status-value">${caps.nmap ? '✅ Available' : '❌ Not Installed'}</div>
                </div>
                <div class="status-item">
                    <div class="status-label">Bettercap</div>
                    <div class="status-value">${caps.bettercap ? '✅ Available' : '❌ Not Installed'}</div>
                </div>
                <div class="status-item">
                    <div class="status-label">OpenCV (Cameras)</div>
                    <div class="status-value">${caps.opencv ? '✅ Available' : '❌ Not Installed'}</div>
                </div>
                <div class="status-item">
                    <div class="status-label">${data.platform === 'Windows' ? 'Administrator' : 'Sudo Access'}</div>
                    <div class="status-value">${caps.sudo ? '✅ Available' : '❌ Not available'}</div>
                </div>
                <div class="status-item">
                    <div class="status-label">AbuseIPDB</div>
                    <div class="status-value">${tools.abuseipdb ? '✅ Configured' : '⚠️ No API Key'}</div>
                </div>
                <div class="status-item">
                    <div class="status-label">Shodan</div>
                    <div class="status-value">${tools.shodan ? '✅ Configured' : '⚠️ No API Key'}</div>
                </div>
            </div>
        `;
        document.getElementById('statusContent').innerHTML = html;
    } catch (e) {
        document.getElementById('statusContent').innerHTML = `<span class="text-danger">Error: ${escHtml(e)}</span>`;
    }
}

// ============================================================================
// DISCORD WEBHOOK SETTINGS (System Status tab)
// ============================================================================
function discordMessage(text, ok) {
    const el = document.getElementById('discordResult');
    el.textContent = text;
    el.className = 'text-sm mt-1 ' + (ok ? 'text-success' : 'text-danger');
}

async function loadDiscordSettings() {
    const data = await (await fetch('/api/settings/discord')).json();
    document.getElementById('discordState').textContent = data.configured
        ? `Webhook saved (ends in ${data.hint}). ` + (data.report_minutes ? `Status reports every ${data.report_minutes} minutes.` : 'Status reports are off.')
        : 'No webhook saved, so no alerts or reports are being sent.';
    document.getElementById('discordTestBtn').disabled = !data.configured;
    document.getElementById('discordRemoveBtn').disabled = !data.configured;
}

async function toggleDiscordSettings() {
    const hidden = document.getElementById('discordPanel').classList.toggle('hidden');
    document.getElementById('discordSettingsBtn').setAttribute('aria-expanded', String(!hidden));
    if (hidden) return;
    discordMessage('', true);
    try { await loadDiscordSettings(); } catch (e) { discordMessage('Error: ' + e, false); }
}

async function discordAction(working, path, options, done) {
    const buttons = document.querySelectorAll('#discordPanel button');
    buttons.forEach(b => { b.disabled = true; });
    discordMessage(working, true);
    let text, ok = false;
    try {
        const data = await (await fetch(path, options)).json();
        ok = Boolean(data.ok);
        text = ok ? done(data) : (data.error || 'Something went wrong');
    } catch (e) {
        text = 'Error: ' + e;
    }
    buttons.forEach(b => { b.disabled = false; });
    await loadDiscordSettings().catch(() => {});
    discordMessage(text, ok);
}

function saveDiscordWebhook() {
    const input = document.getElementById('discordUrl');
    const url = input.value.trim();
    if (!url) { discordMessage('Paste a webhook URL first.', false); return; }
    return discordAction('Checking with Discord...', '/api/settings/discord', {
        method: 'POST', headers: {'Content-Type': 'application/json'}, body: JSON.stringify({url})
    }, data => { input.value = ''; return `Saved. Discord calls this webhook "${data.name}".`; });
}

function testDiscordWebhook() {
    return discordAction('Building and sending a test report...', '/api/report/send?test=1', {method: 'POST'},
                         () => 'Sent. Check your Discord channel.');
}

function removeDiscordWebhook() {
    if (!confirm('Remove the webhook? Alerts and hourly reports will stop.')) return;
    return discordAction('Removing...', '/api/settings/discord', {method: 'DELETE'}, () => 'Removed. Alerts and reports are off.');
}

// ============================================================================
// LAN MONITOR
// ============================================================================
let lanKnownCache = [];

function lanStatusBadge(status) {
    return status === 'offline'
        ? '<span class="badge badge-gray">DEPARTED</span>'
        : '<span class="badge badge-green">ONLINE</span>';
}

function lanRtt(value) {
    return (value === null || value === undefined) ? '—' : `${Number(value).toFixed(1)} ms`;
}

// LAN audit: tick devices (or use a row's 📋 button) and build one report for them.
const lanSelected = new Set();   // device IPs ticked for an audit

function lanPickChanged(ip, checked) {
    if (checked) lanSelected.add(ip); else lanSelected.delete(ip);
    renderLanAuditBar();
}

function lanToggleAll(checked) {
    document.querySelectorAll('.lan-pick').forEach(cb => {
        cb.checked = checked;
        if (checked) lanSelected.add(cb.value); else lanSelected.delete(cb.value);
    });
    renderLanAuditBar();
}

function lanClearSelection() {
    lanSelected.clear();
    document.querySelectorAll('.lan-pick').forEach(cb => { cb.checked = false; });
    renderLanAuditBar();
}

function renderLanAuditBar() {
    const n = lanSelected.size;
    const btn = document.getElementById('lanAuditBtn');
    if (btn) {
        btn.disabled = n === 0;
        btn.textContent = `📋 Audit selected devices (${n})`;
    }
    const picks = document.querySelectorAll('.lan-pick');
    const all = document.getElementById('lanSelectAll');
    if (all) all.checked = picks.length > 0 && [...picks].every(cb => cb.checked);
    const info = document.getElementById('lanAuditInfo');
    if (info) info.textContent = n
        ? 'Builds one report with name, host, IP and MAC for each selected device. You review it before Create.'
        : 'Tick devices in the table to audit them together, or use a row\'s 📋 Report button for one device.';
}

async function auditLanDevices(ips) {
    if (!ips.length || !confirmReplaceDraft()) return;
    const info = document.getElementById('lanAuditInfo');
    info.textContent = 'Building audit report...';
    try {
        const res = await fetch('/api/lan/audit', {
            method: 'POST',
            headers: {'Content-Type': 'application/json'},
            body: JSON.stringify({ips})
        });
        const data = await res.json();
        renderLanAuditBar();
        if (!data.ok) return alert(data.error || 'Could not build the audit report');
        fillIncidentDraft(data.draft, `LAN audit (${ips.length} device${ips.length > 1 ? 's' : ''})`);
    } catch (e) {
        renderLanAuditBar();
        alert('Error: ' + e);
    }
}

function auditSelectedLan() {
    auditLanDevices([...lanSelected]);
}

function renderLanRows(devices) {
    const tbody = document.getElementById('lanBody');
    document.getElementById('lanTable').classList.remove('hidden');
    if (!devices.length) {
        tbody.innerHTML = '<tr><td colspan="10" class="text-muted">No devices found yet</td></tr>';
        return;
    }
    tbody.innerHTML = '';
    devices.forEach(d => {
        const ports = d.ports || [];
        const camPort = ports.find(p => [554, 80, 8080, 8000, 8060].includes(p));
        const ip = escHtml(d.ip);
        const tr = document.createElement('tr');
        tr.innerHTML = `
            <td><input type="checkbox" class="lan-pick" value="${ip}" ${lanSelected.has(d.ip) ? 'checked' : ''} onchange="lanPickChanged(this.value, this.checked)"></td>
            <td>${ip}</td>
            <td>${escHtml(d.mac || 'N/A')}</td>
            <td>${escHtml(d.vendor || '—')}</td>
            <td>${escHtml(d.name || '—')}</td>
            <td>${escHtml((d.services || []).join(', ') || '—')}</td>
            <td>${d.scanned ? escHtml(ports.join(', ') || 'None') : '<span class="text-muted">not probed</span>'}</td>
            <td>${lanRtt(d.rtt_ms)}</td>
            <td>${lanStatusBadge(d.status)}</td>
            <td>
                <button onclick="lanDetail(${jsArg(ip)})">Details</button>
                <button onclick="nmapScan(${jsArg(ip)})">Nmap</button>
                <button class="text-sm" onclick="auditLanDevices([${jsArg(ip)}])">📋 Report</button>
                ${camPort ? `<button onclick="connectCamera(${jsArg(ip)}, ${camPort})">📷 Camera</button>` : ''}
            </td>`;
        tbody.appendChild(tr);
    });
    renderLanAuditBar();
}

async function lanScan() {
    const btn = document.getElementById('lanScanBtn');
    btn.innerHTML = '<span class="loader"></span> Scanning...';
    document.getElementById('lanStatus').textContent = 'Probing subnet for ports and RTT...';
    try {
        const res = await fetch('/api/lan/scan?mode=active');
        const data = await res.json();
        renderLanRows(data.devices);
        document.getElementById('lanStatus').textContent =
            `Found ${data.count} responding host(s). A host counts as alive if it opens a port or refuses one.`;
    } catch (e) {
        document.getElementById('lanStatus').innerHTML = `<span class="text-danger">Error: ${escHtml(String(e))}</span>`;
    }
    btn.innerHTML = 'Scan LAN (Port Probe)';
}

async function lanArp() {
    const btn = document.getElementById('lanArpBtn');
    btn.innerHTML = '<span class="loader"></span> Scanning...';
    try {
        const res = await fetch('/api/lan/arp');
        const data = await res.json();
        renderLanRows(data.devices);
        document.getElementById('lanStatus').textContent = `ARP scan found ${data.count} device(s).`;
    } catch (e) {
        document.getElementById('lanStatus').innerHTML = `<span class="text-danger">Error: ${escHtml(String(e))}</span>`;
    }
    btn.innerHTML = 'ARP Scan';
}

async function lanDetail(ip) {
    document.getElementById('lanDeviceIP').textContent = ip;
    document.getElementById('lanDeviceCard').classList.remove('hidden');
    const out = document.getElementById('lanDeviceDetail');
    out.innerHTML = '<span class="loader"></span> Scanning ports...';
    try {
        const [portRes, knownRes] = await Promise.all([fetch(`/api/lan/ports/${ip}`), fetch('/api/lan/known')]);
        const data = await portRes.json();
        const known = await knownRes.json();
        lanKnownCache = known.devices;
        const dev = lanKnownCache.find(d => d.ip === ip) || {};
        const types = (dev.services && dev.services.types) ? dev.services.types.join(', ') : '';
        const names = (dev.services && dev.services.names) ? dev.services.names.join(', ') : '';
        const up = dev.upnp || {};
        const upnpText = [up.friendly_name, [up.manufacturer, up.model].filter(Boolean).join(' ')]
            .filter(Boolean).join(' — ');
        const history = (dev.rtt_history || []).slice(-10).map(v => Number(v).toFixed(1)).join(' · ');
        out.innerHTML = `
            <div class="status-grid">
                <div class="status-item"><div class="status-label">MAC</div><div class="status-value">${escHtml(dev.mac || 'N/A')}</div></div>
                <div class="status-item"><div class="status-label">Vendor</div><div class="status-value">${escHtml(dev.vendor || 'Unknown')}</div></div>
                <div class="status-item"><div class="status-label">Name</div><div class="status-value">${escHtml(dev.hostname || names || 'N/A')}</div></div>
                <div class="status-item"><div class="status-label">Status</div><div class="status-value">${escHtml(dev.status || 'unknown')}</div></div>
            </div>
            <p class="mt-2"><strong>Open Ports:</strong> ${data.open_ports.length ? data.open_ports.join(', ') : 'None found'}</p>
            <p><strong>RTT (last 10):</strong> ${history ? escHtml(history) + ' ms' : 'No samples yet'}</p>
            <p><strong>Bonjour:</strong> ${escHtml(types || 'none seen')}</p>
            <p><strong>UPnP:</strong> ${escHtml(upnpText || 'none seen')}</p>
            <p><strong>IPv6:</strong> ${escHtml((dev.ipv6 || []).join(', ') || 'none seen')}</p>
            <div class="flex-row mt-2">
                <button onclick="nmapScan(${jsArg(ip)})">Run Nmap</button>
                <button onclick="auditLanDevices([${jsArg(ip)}])">📋 Report</button>
                <button onclick="diagnose(${jsArg(ip)}, 'recon')">Bettercap Recon</button>
                <button class="danger" onclick="diagnose(${jsArg(ip)}, 'active')">Bettercap MITM</button>
            </div>`;
    } catch (e) {
        out.innerHTML = `<span class="text-danger">Error: ${escHtml(String(e))}</span>`;
    }
}

async function lanDiscover() {
    const btn = document.getElementById('lanDiscoverBtn');
    const out = document.getElementById('discoverOut');
    btn.innerHTML = '<span class="loader"></span> Discovering...';
    out.textContent = 'Browsing Bonjour for about 4 s and sending one UPnP search for about 3 s...';
    try {
        const res = await fetch('/api/lan/discover', {method: 'POST'});
        const data = await res.json();
        if (!res.ok) {
            out.innerHTML = `<span class="text-danger">${escHtml(data.error || 'Discovery failed')}</span>`;
        } else {
            const tbody = document.getElementById('discoverBody');
            tbody.innerHTML = '';
            if (!data.devices.length) {
                tbody.innerHTML = '<tr><td colspan="4" class="text-muted">Nothing answered Bonjour or UPnP.</td></tr>';
            }
            data.devices.forEach(d => {
                const upnp = d.upnp || {};
                const model = [upnp.manufacturer, upnp.model].filter(Boolean).join(' ');
                const services = [...(d.services || []), model].filter(Boolean).join(', ');
                const tr = document.createElement('tr');
                tr.innerHTML = `
                    <td>${escHtml(d.ip)}</td>
                    <td>${escHtml(d.name || upnp.friendly_name || '—')}</td>
                    <td>${escHtml(services || '—')}</td>
                    <td>${escHtml((d.ipv6 || []).join(', ') || '—')}</td>`;
                tbody.appendChild(tr);
            });
            const parts = [`${data.devices.length} device(s)`, `UPnP responders: ${data.ssdp_responders}`,
                           `IPv6 neighbours: ${data.ipv6.length}`];
            if (data.mdns_error) parts.push(`Bonjour: ${data.mdns_error}`);
            out.textContent = parts.join(' · ');
        }
        fetchLiveScan();
    } catch (e) {
        out.innerHTML = `<span class="text-danger">Error: ${escHtml(String(e))}</span>`;
    }
    btn.innerHTML = 'Discover (mDNS + UPnP)';
}

async function nmapScan(ip) {
    if (!confirm(`Run nmap service detection scan on ${ip}?`)) return;
    const card = document.getElementById('lanDeviceCard');
    card.classList.remove('hidden');
    document.getElementById('lanDeviceDetail').innerHTML = '<span class="loader"></span> Running nmap (may take 30-60s)...';
    try {
        const res = await fetch(`/api/diagnose/${ip}`);
        const data = await res.json();
        document.getElementById('lanDeviceDetail').innerHTML = `
            <div class="flex-row">
                <button onclick="lanDetail(${jsArg(ip)})">Back to Details</button>
            </div>
            <div class="output mt-2">${escHtml(data.nmap.output || 'No output')}</div>
            ${data.bettercap.ok ? `<div class="output mt-2">${escHtml(data.bettercap.output)}</div>` : ''}
        `;
    } catch (e) {
        document.getElementById('lanDeviceDetail').innerHTML = `<span class="text-danger">Error: ${escHtml(e)}</span>`;
    }
}

// ============================================================================
// LIVE LAN MONITOR
// ============================================================================
let autoScanEnabled = true;
let liveRefreshTimer = null;

function startLiveMonitor() {
    if (liveRefreshTimer) clearInterval(liveRefreshTimer);
    liveRefreshTimer = setInterval(() => {
        if (autoScanEnabled && getCurrentTab() === 'lan') {
            fetchLiveScan();
        }
    }, 5000); // Refresh display every 5 seconds
    fetchLiveScan();
}

function getCurrentTab() {
    const active = document.querySelector('.nav-tab.active');
    return active ? active.dataset.tab : 'status';
}

async function fetchLiveScan() {
    try {
        const res = await fetch('/api/lan/live');
        const data = await res.json();

        autoScanEnabled = data.enabled;
        const btn = document.getElementById('autoScanBtn');
        btn.disabled = false;
        btn.textContent = autoScanEnabled ? 'Stop Monitoring' : 'Start Monitoring';
        btn.className = autoScanEnabled ? '' : 'active-btn';

        document.getElementById('lanMode').value = data.mode || 'active';
        document.getElementById('lanStatMode').textContent = data.mode === 'passive' ? 'Passive' : 'Active';
        const zc = document.getElementById('lanStatZc');
        zc.textContent = data.zeroconf && data.zeroconf.available ? 'Ready' : 'Not installed';
        zc.title = data.zeroconf ? data.zeroconf.hint : '';
        document.getElementById('lanStatV6').textContent = (data.ipv6 || []).length;
        document.getElementById('lanStatOnline').textContent = data.devices.length;

        const statusEl = document.getElementById('liveStatus');
        if (!data.enabled) {
            statusEl.innerHTML = '<span class="text-muted">Monitor stopped — click Start Monitoring to begin.</span>';
        } else if (data.scanning) {
            statusEl.innerHTML = '<span class="loader"></span> Scanning network...';
        } else if (data.last_scan) {
            const ago = Math.round((Date.now() - new Date(data.last_scan).getTime()) / 1000);
            statusEl.innerHTML = `Last scan: ${ago}s ago`;
        } else {
            statusEl.innerHTML = '<span class="loader"></span> Waiting for first scan...';
        }
        document.getElementById('liveCount').textContent =
            data.devices.length ? `${data.devices.length} device(s) online` : '';

        fetchKnownDevices();
        loadLanEvents();
        renderLanRows(data.devices);
    } catch (e) {
        document.getElementById('liveStatus').innerHTML = `<span class="text-danger">Error: ${escHtml(String(e))}</span>`;
    }
}

async function fetchKnownDevices() {
    try {
        const res = await fetch('/api/lan/known');
        const data = await res.json();
        lanKnownCache = data.devices;
        document.getElementById('lanStatKnown').textContent = data.devices.length;
        document.getElementById('lanStatOffline').textContent =
            data.devices.filter(d => d.status === 'offline').length;
        const tbody = document.getElementById('knownBody');
        if (!data.devices.length) {
            tbody.innerHTML = '<tr><td colspan="8" class="text-muted">No known devices yet</td></tr>';
            return;
        }
        tbody.innerHTML = '';
        data.devices.forEach(d => {
            const tr = document.createElement('tr');
            tr.innerHTML = `
                <td>${escHtml(d.ip)}</td>
                <td>${escHtml(d.mac || 'N/A')}</td>
                <td>${escHtml(d.vendor || '—')}</td>
                <td>${escHtml(d.hostname || 'N/A')}</td>
                <td>${lanStatusBadge(d.status)}</td>
                <td>${renderThreatBadge(d.classification, d.threat_score)}</td>
                <td>${new Date(d.first_seen).toLocaleString()}</td>
                <td>${new Date(d.last_seen).toLocaleString()}</td>`;
            tbody.appendChild(tr);
        });
    } catch (e) {}
}

async function loadLanEvents() {
    try {
        const res = await fetch('/api/lan/events?limit=60');
        const data = await res.json();
        const tbody = document.getElementById('eventsBody');
        if (!data.events.length) {
            tbody.innerHTML = '<tr><td colspan="5" class="text-muted">No events yet. Events appear once a second scan has run.</td></tr>';
            return;
        }
        tbody.innerHTML = '';
        data.events.forEach(ev => {
            const badge = ev.severity === 'alert' ? 'badge-red' : 'badge-gray';
            const tr = document.createElement('tr');
            tr.innerHTML = `
                <td>${new Date(ev.timestamp).toLocaleString()}</td>
                <td><span class="badge ${badge}">${escHtml(ev.severity.toUpperCase())}</span></td>
                <td>${escHtml(ev.event.replace(/_/g, ' '))}</td>
                <td>${escHtml(ev.ip || '')}</td>
                <td>${escHtml(ev.detail || '')}</td>`;
            tbody.appendChild(tr);
        });
    } catch (e) {}
}

async function lanSaveBaseline() {
    const name = document.getElementById('baselineName').value.trim();
    const out = document.getElementById('baselineOut');
    try {
        const res = await fetch('/api/lan/baseline', {
            method: 'POST',
            headers: {'Content-Type': 'application/json'},
            body: JSON.stringify({name})
        });
        const data = await res.json();
        out.innerHTML = `Saved <strong>${escHtml(data.name)}</strong> with ${escHtml(data.devices)} known device(s). Changes are measured against this snapshot.`;
    } catch (e) {
        out.innerHTML = `<span class="text-danger">Error: ${escHtml(String(e))}</span>`;
    }
}

async function lanBaselineDiff() {
    const out = document.getElementById('baselineOut');
    out.innerHTML = '<span class="loader"></span> Comparing...';
    try {
        const res = await fetch('/api/lan/baseline');
        const data = await res.json();
        if (!data.baseline) {
            out.innerHTML = 'No baseline saved yet. Click "Baseline this network" first.';
            return;
        }
        const list = (items, fmt) => items.length ? items.map(fmt).join('<br>') : '<span class="text-muted">none</span>';
        out.innerHTML = `
            <div>Baseline <strong>${escHtml(data.baseline.name)}</strong> (${new Date(data.baseline.created).toLocaleString()}), unchanged: ${escHtml(data.unchanged)}</div>
            <div class="mt-1"><strong>New since baseline (${data.new.length}):</strong><br>${list(data.new, d => escHtml(`${d.ip}  ${d.mac}  ${d.name}`))}</div>
            <div class="mt-1"><strong>Gone (${data.gone.length}):</strong><br>${list(data.gone, d => escHtml(`${d.ip}  ${d.mac}`))}</div>
            <div class="mt-1"><strong>Port changes (${data.port_changes.length}):</strong><br>${list(data.port_changes, d => escHtml(`${d.ip}  was [${d.before.join(', ')}] now [${d.after.join(', ')}]`))}</div>`;
    } catch (e) {
        out.innerHTML = `<span class="text-danger">Error: ${escHtml(String(e))}</span>`;
    }
}

async function setLanMode(mode) {
    try {
        const res = await fetch('/api/lan/mode', {
            method: 'POST',
            headers: {'Content-Type': 'application/json'},
            body: JSON.stringify({mode})
        });
        if (!res.ok) {
            const err = await res.json();
            alert(err.error || 'Could not change mode');
        }
        fetchLiveScan();
    } catch (e) {
        alert('Error: ' + e);
    }
}

function renderThreatBadge(classification, threatScore) {
    if (!classification) return '<span class="text-muted">Not investigated</span>';
    const colorMap = {
        malicious: 'badge-red',
        suspicious: 'badge-yellow',
        clean: 'badge-green',
        identified: 'badge-gray',
        located: 'badge-gray',
        unknown: 'badge-gray',
    };
    const cls = colorMap[classification] || 'badge-gray';
    const scoreText = (threatScore !== null && threatScore !== undefined) ? ` (${threatScore})` : '';
    return `<span class="badge ${cls}">${escHtml(classification.toUpperCase())}${scoreText}</span>`;
}

async function toggleAutoScan() {
    try {
        const res = await fetch('/api/lan/toggle', {
            method: 'POST',
            headers: {'Content-Type': 'application/json'},
            body: JSON.stringify({enabled: !autoScanEnabled})
        });
        if (!res.ok) throw new Error((await res.json()).error);
        await fetchLiveScan();
    } catch (e) {
        alert('Error: ' + e);
    }
}

async function updateInterval() {
    const val = parseInt(document.getElementById('scanInterval').value);
    if (!val || val < 10) return alert('Minimum 10 seconds');
    try {
        await fetch('/api/lan/interval', {
            method: 'POST',
            headers: {'Content-Type': 'application/json'},
            body: JSON.stringify({interval: val})
        });
        document.getElementById('liveStatus').textContent = `Interval set to ${val}s`;
    } catch (e) {
        alert('Error: ' + e);
    }
}

function connectCamera(ip, port) {
    switchTab('camera');
    document.getElementById('camIP').value = ip;
    document.getElementById('camPort').value = port;
    startFeed();
}

async function diagnose(ip, mode) {
    if (mode === 'active') {
        if (!confirm('⚠️ Active MITM mode will ARP spoof this target. Only use on networks you own. Continue?')) return;
        if (!confirm('Last warning: This intercepts traffic. Unauthorized use is illegal. Proceed?')) return;
    }
    document.getElementById('lanDeviceDetail').innerHTML = `<span class="loader"></span> Running ${escHtml(mode)} diagnostics...`;
    try {
        const url = `/api/diagnose/${ip}?mode=${mode}${mode === 'active' ? '&confirm=yes' : ''}`;
        const res = await fetch(url);
        const data = await res.json();
        let html = `<button onclick="lanDetail(${jsArg(ip)})">Back</button>`;
        html += `<div class="output mt-2"><strong>Nmap:</strong>\n${escHtml(data.nmap.output || 'No output')}</div>`;
        if (data.bettercap) {
            html += `<div class="output mt-2"><strong>Bettercap (${escHtml(mode)}):</strong>\n${escHtml(data.bettercap.output || 'No output')}</div>`;
            if (data.bettercap.warning) {
                html += `<div class="text-danger text-sm mt-1">⚠️ ${escHtml(data.bettercap.warning)}</div>`;
            }
        }
        document.getElementById('lanDeviceDetail').innerHTML = html;
    } catch (e) {
        document.getElementById('lanDeviceDetail').innerHTML = `<span class="text-danger">Error: ${escHtml(e)}</span>`;
    }
}

// ============================================================================
// IP INTELLIGENCE
// ============================================================================
function renderKnownDeviceNote(known) {
    if (!known) return '';
    return `<div class="card mb-2" style="border-color:#6d4aff;">
        <div class="text-sm">📡 <strong>Seen on a LAN scan.</strong> The app saw this address on the local network. It does not verify ownership.
        MAC: ${escHtml(known.mac || 'N/A')} | Hostname: ${escHtml(known.hostname || 'N/A')}</div>
    </div>`;
}

async function ipLookup() {
    const target = document.getElementById('ipTarget').value.trim();
    if (!target) return;
    document.getElementById('ipResultCard').classList.remove('hidden');
    document.getElementById('ipResultContent').innerHTML = '<span class="loader"></span> Investigating...';
    try {
        const res = await fetch(`/api/ip/lookup/${encodeURIComponent(target)}`);
        const data = await res.json();

        if (data.private) {
            document.getElementById('ipResultContent').innerHTML =
                renderKnownDeviceNote(data.known_device) +
                `<div class="status-grid"><div class="status-item"><div class="status-label">IP</div><div class="status-value">${escHtml(data.ip)}</div></div></div>` +
                `<div class="text-muted mt-2">${escHtml(data.message)}</div>`;
            return;
        }

        if (data.error) {
            document.getElementById('ipResultContent').innerHTML =
                renderKnownDeviceNote(data.known_device) + `<span class="text-danger">${escHtml(data.error)}</span>`;
            return;
        }

        recordToolkitResult('lookup', data.domain || data.ip, data);

        if (data.domain) {
            // Domain investigation
            let html = renderKnownDeviceNote(data.known_device);
            html += `<div class="status-grid">
                <div class="status-item"><div class="status-label">Domain</div><div class="status-value">${escHtml(data.domain)}</div></div>
                <div class="status-item"><div class="status-label">Resolved IP</div><div class="status-value">${escHtml(data.resolved_ip)}</div></div>
            </div>`;

            if (data.ip_info) {
                html += `<div class="card mt-2"><div class="card-title">IP Geolocation</div>
                <table><tbody>
                    <tr><td>Country</td><td>${escHtml(data.ip_info.country)}</td></tr>
                    <tr><td>Region</td><td>${escHtml(data.ip_info.region)}</td></tr>
                    <tr><td>City</td><td>${escHtml(data.ip_info.city)}</td></tr>
                    <tr><td>ISP</td><td>${escHtml(data.ip_info.isp)}</td></tr>
                    <tr><td>ASN</td><td>${escHtml(data.ip_info.as)}</td></tr>
                    <tr><td>Coordinates</td><td>${escHtml(data.ip_info.lat)}, ${escHtml(data.ip_info.lon)}</td></tr>
                    <tr><td>Reverse DNS</td><td>${escHtml(data.ip_info.reverse_dns)}</td></tr>
                </tbody></table></div>`;
            }

            if (data.dns) {
                html += `<div class="card mt-2"><div class="card-title">DNS Records</div>`;
                for (const [rtype, records] of Object.entries(data.dns)) {
                    html += `<div class="mb-1"><strong>${escHtml(rtype)}:</strong> ${records.length ? escHtml(records.join(', ')) : '<span class="text-muted">none</span>'}</div>`;
                }
                html += `</div>`;
            }

            if (data.subdomains) {
                html += `<div class="card mt-2"><div class="card-title">Subdomains (${escHtml(data.subdomains.length)})</div>`;
                html += `<div class="output" style="max-height:200px">${escHtml(data.subdomains.join('\n'))}</div>`;
                html += `</div>`;
            }

            if (data.whois && data.whois.raw) {
                html += `<div class="card mt-2"><div class="card-title">WHOIS / RDAP</div>
                <div class="output" style="max-height:300px">${escHtml(data.whois.raw.substring(0, 3000))}</div></div>`;
            }

            document.getElementById('ipResultContent').innerHTML = html;
        } else {
            // Direct IP investigation
            let html = renderKnownDeviceNote(data.known_device);
            html += `
                <div class="status-grid">
                    <div class="status-item"><div class="status-label">IP</div><div class="status-value">${escHtml(data.ip)}</div></div>
                    <div class="status-item"><div class="status-label">Country</div><div class="status-value">${escHtml(data.country)}</div></div>
                    <div class="status-item"><div class="status-label">Region</div><div class="status-value">${escHtml(data.region)}</div></div>
                    <div class="status-item"><div class="status-label">City</div><div class="status-value">${escHtml(data.city)}</div></div>
                    <div class="status-item"><div class="status-label">ISP</div><div class="status-value">${escHtml(data.isp)}</div></div>
                    <div class="status-item"><div class="status-label">Organization</div><div class="status-value">${escHtml(data.org)}</div></div>
                    <div class="status-item"><div class="status-label">ASN</div><div class="status-value">${escHtml(data.as)}</div></div>
                    <div class="status-item"><div class="status-label">Reverse DNS</div><div class="status-value">${escHtml(data.reverse_dns)}</div></div>
                    <div class="status-item"><div class="status-label">Coordinates</div><div class="status-value">${escHtml(data.lat)}, ${escHtml(data.lon)}</div></div>
                    <div class="status-item"><div class="status-label">Timezone</div><div class="status-value">${escHtml(data.timezone)}</div></div>
                </div>
            `;
            if (data.shared_hosting) {
                html += `<div class="card mt-2" style="border-color:#c90;"><div class="text-sm">
                    ⚠ This address belongs to a hosting or CDN provider, which serves many sites at once.
                    The location shown is where that provider is registered, not where the website or its owner is.
                </div></div>`;
            }
            document.getElementById('ipResultContent').innerHTML = html;
        }
    } catch (e) {
        document.getElementById('ipResultContent').innerHTML = `<span class="text-danger">Error: ${escHtml(e)}</span>`;
    }
}

async function ipThreat() {
    const ip = document.getElementById('threatIP').value.trim();
    if (!ip) return;
    document.getElementById('threatResult').innerHTML = '<span class="loader"></span> Checking threat databases...';
    try {
        const res = await fetch(`/api/ip/threat/${ip}`);
        const data = await res.json();
        if (data.error) {
            document.getElementById('threatResult').innerHTML = `<span class="text-danger">${escHtml(data.error)}</span>`;
            return;
        }
        recordToolkitResult('threat', ip, data);
        const scoreColor = data.abuse_score > 50 ? 'text-danger' : data.abuse_score > 20 ? 'text-muted' : 'text-success';
        document.getElementById('threatResult').innerHTML = `
            <div class="status-grid mt-1">
                <div class="status-item"><div class="status-label">Abuse Score</div><div class="status-value ${scoreColor}">${escHtml(data.abuse_score)}/100</div></div>
                <div class="status-item"><div class="status-label">Total Reports</div><div class="status-value">${escHtml(data.total_reports)}</div></div>
                <div class="status-item"><div class="status-label">Usage Type</div><div class="status-value">${escHtml(data.usage_type || 'N/A')}</div></div>
                <div class="status-item"><div class="status-label">ISP</div><div class="status-value">${escHtml(data.isp || 'N/A')}</div></div>
            </div>
        `;
    } catch (e) {
        document.getElementById('threatResult').innerHTML = `<span class="text-danger">Error: ${escHtml(e)}</span>`;
    }
}

async function macLookup() {
    const raw = document.getElementById('macInput').value.trim();
    const out = document.getElementById('macResult');
    if (!raw) return;
    out.innerHTML = '<span class="loader"></span> Looking up...';
    try {
        const res = await fetch(`/api/mac/${encodeURIComponent(raw)}`);
        const d = await res.json();
        if (d.error) { out.innerHTML = `<span class="text-danger">${escapeHtml(d.error)}</span>`; return; }
        const kind = d.multicast ? 'Multicast' : d.locally_administered ? 'Randomized (locally administered)' : 'Universal (hardware)';
        out.innerHTML = `
            <div class="status-grid">
                <div class="status-item"><div class="status-label">MAC</div><div class="status-value">${escHtml(d.mac)}</div></div>
                <div class="status-item"><div class="status-label">Manufacturer</div><div class="status-value">${escapeHtml(d.vendor || 'Unknown')}</div></div>
                <div class="status-item"><div class="status-label">OUI prefix</div><div class="status-value">${escHtml(d.oui)}</div></div>
                <div class="status-item"><div class="status-label">Address type</div><div class="status-value">${escHtml(kind)}</div></div>
            </div>
            ${d.note ? `<div class="text-muted mt-2">${escapeHtml(d.note)}</div>` : ''}
            <div class="mt-1">${reportBtn('mac', d.mac)}</div>`;
    } catch (e) {
        out.innerHTML = `<span class="text-danger">Error: ${escHtml(e)}</span>`;
    }
}

async function ipPortCheck() {
    const ip = (document.getElementById('threatIP').value.trim()
             || document.getElementById('ipTarget').value.trim());
    const out = document.getElementById('portResult');
    if (!ip) { out.innerHTML = '<span class="text-danger">Enter an IP first.</span>'; return; }
    out.innerHTML = '<span class="loader"></span> Checking ports...';
    try {
        const res = await fetch(`/api/ip/ports/${encodeURIComponent(ip)}`);
        const data = await res.json();
        if (data.error) { out.innerHTML = `<span class="text-danger">${escHtml(data.error)}</span>`; return; }
        recordToolkitResult('ports', ip, data);
        const rows = data.ports.map(p => {
            const color = p.open ? 'text-success' : 'text-muted';
            const state = p.open ? 'OPEN' : 'closed';
            return `<tr><td class="text-sm">${escHtml(p.port)}</td><td class="text-sm">${escHtml(p.service)}</td><td class="text-sm ${color}">${state}</td></tr>`;
        }).join('');
        out.innerHTML = `
            <div class="text-sm text-muted mb-1">${escHtml(data.open_count)} of ${escHtml(data.ports.length)} checked ports open on ${escapeHtml(data.ip)}</div>
            <table><thead><tr><th>Port</th><th>Service</th><th>State</th></tr></thead><tbody>${rows}</tbody></table>`;
    } catch (e) {
        out.innerHTML = `<span class="text-danger">Error: ${escHtml(e)}</span>`;
    }
}

async function ipShodan() {
    const ip = document.getElementById('threatIP').value.trim();
    if (!ip) return;
    document.getElementById('threatResult').innerHTML = '<span class="loader"></span> Querying Shodan...';
    try {
        const res = await fetch(`/api/ip/shodan/${ip}`);
        const data = await res.json();
        if (data.error) {
            document.getElementById('threatResult').innerHTML = `<span class="text-danger">${escHtml(data.error)}</span>`;
            return;
        }
        recordToolkitResult('shodan', ip, data);
        let vulnHtml = '';
        if (data.vulns && data.vulns.length) {
            vulnHtml = `<div class="text-danger mt-1">⚠️ Vulnerabilities: ${escHtml(data.vulns.join(', '))}</div>`;
        }
        document.getElementById('threatResult').innerHTML = `
            <div class="status-grid mt-1">
                <div class="status-item"><div class="status-label">Open Ports</div><div class="status-value">${escHtml(data.ports.join(', '))}</div></div>
                <div class="status-item"><div class="status-label">Hostnames</div><div class="status-value">${escHtml(data.hostnames.join(', ') || 'N/A')}</div></div>
                <div class="status-item"><div class="status-label">Country</div><div class="status-value">${escHtml(data.country)}</div></div>
                <div class="status-item"><div class="status-label">Org</div><div class="status-value">${escHtml(data.org)}</div></div>
                <div class="status-item"><div class="status-label">OS</div><div class="status-value">${escHtml(data.os || 'N/A')}</div></div>
            </div>
            ${vulnHtml}
        `;
    } catch (e) {
        document.getElementById('threatResult').innerHTML = `<span class="text-danger">Error: ${escHtml(e)}</span>`;
    }
}

// ============================================================================
// OSINT TOOLKIT
// ============================================================================
async function osintImageGeo() {
    const fileInput = document.getElementById('geoImage');
    if (!fileInput.files.length) { document.getElementById('geoResult').innerHTML = '<span class="text-danger">Choose an image first.</span>'; return; }
    const fd = new FormData();
    fd.append('image', fileInput.files[0]);
    const rLat = document.getElementById('geoRefLat').value.trim();
    const rLon = document.getElementById('geoRefLon').value.trim();
    if (rLat && rLon) { fd.append('ref_lat', rLat); fd.append('ref_lon', rLon); }
    document.getElementById('geoResult').innerHTML = '<span class="loader"></span> Reading image metadata...';
    try {
        const res = await fetch('/api/osint/image', { method: 'POST', body: fd });
        const d = await res.json();
        if (d.error) { document.getElementById('geoResult').innerHTML = `<span class="text-danger">${escHtml(d.error)}</span>`; return; }
        let html = '';
        if (d.camera) html += `<div class="mb-1"><strong>Camera:</strong> ${escHtml(d.camera)}</div>`;
        if (d.captured) html += `<div class="mb-1"><strong>Captured:</strong> ${escHtml(d.captured)}</div>`;
        if (!d.has_gps) {
            html += `<div class="text-muted mt-1">${escHtml(d.message || 'No GPS in image.')}</div>`;
            document.getElementById('geoResult').innerHTML = html; return;
        }
        html += `<div class="mb-1"><strong>Coordinates:</strong> ${escHtml(d.lat)}, ${escHtml(d.lon)}${d.altitude_m != null ? ' (alt ' + d.altitude_m + ' m)' : ''}</div>`;
        if (d.location) html += `<div class="mb-1"><strong>Location:</strong> ${escHtml(d.location)}</div>`;
        if (d.weather) {
            html += `<div class="mb-1"><strong>Local time:</strong> ${escHtml(d.weather.local_time || 'N/A')} (${escHtml(d.weather.timezone || 'N/A')})</div>`;
            html += `<div class="mb-1"><strong>Weather:</strong> ${escHtml(d.weather.conditions)}, ${d.weather.temperature_c != null ? d.weather.temperature_c + '°C' : 'N/A'}, wind ${d.weather.windspeed != null ? d.weather.windspeed + ' km/h' : 'N/A'}</div>`;
        }
        if (d.distance) html += `<div class="mb-1"><strong>Distance:</strong> ${escHtml(d.distance.km)} km (${escHtml(d.distance.miles)} mi) from ${escHtml(d.distance.from_lat)}, ${escHtml(d.distance.from_lon)}</div>`;
        if (d.map_url) html += `<div class="mb-1"><a href="${escHtml(d.map_url)}" target="_blank" rel="noopener">View on map</a></div>`;
        document.getElementById('geoResult').innerHTML = html;
    } catch (e) {
        document.getElementById('geoResult').innerHTML = `<span class="text-danger">Error: ${escHtml(e)}</span>`;
    }
}

// Unified runner: one target drives every check across the merged tab.
function renderEnrichSource(s) {
    const cls = s.status === 'ok' ? 'text-success' : s.status === 'error' ? 'text-danger' : 'text-muted';
    const label = s.status === 'no_key' ? 'NO KEY' : s.status.toUpperCase();
    const fields = Object.entries(s)
        .filter(([k, v]) => !['source', 'status', 'message'].includes(k) && v !== null && v !== undefined && v !== '')
        .map(([k, v]) => {
            const shown = typeof v === 'object' ? JSON.stringify(v) : String(v);
            return `<div class="text-sm"><span class="text-muted">${escHtml(k.replace(/_/g, ' '))}:</span> ${escHtml(shown)}</div>`;
        }).join('');
    const msg = s.message ? `<div class="text-sm text-muted">${escHtml(s.message)}</div>` : '';
    return `<div class="enrich-card"><div class="enrich-head"><span>${escHtml(s.source)}</span><span class="${cls}">${label}</span></div>${msg}${fields}</div>`;
}

async function enrichCurrent(raw) {
    const target = (raw || document.getElementById('ipTarget').value || '').trim();
    if (!target) return;
    const isIp = /^\d{1,3}(\.\d{1,3}){3}$/.test(target) || target.includes(':');
    const host = target.replace(/^https?:\/\//i, '').split('/')[0].split(':')[0].toLowerCase();
    const el = document.getElementById('enrichResult');
    el.innerHTML = '<span class="loader"></span> Querying enrichment sources...';
    try {
        const url = isIp ? `/api/enrich/ip/${encodeURIComponent(target)}` : `/api/enrich/domain/${encodeURIComponent(host)}`;
        const res = await fetch(url);
        const data = await res.json();
        if (!res.ok || data.error) {
            el.innerHTML = `<span class="text-danger">${escHtml(data.error || 'Lookup failed')}</span>`;
            return;
        }
        if (data.private) {
            el.innerHTML = `<span class="text-muted">${escHtml(data.message)}</span>`;
            return;
        }
        recordToolkitResult('enrich', isIp ? target : host, data);
        el.innerHTML = `<div class="enrich-grid">${Object.values(data.sources).map(renderEnrichSource).join('')}</div>`;
    } catch (e) {
        el.innerHTML = `<span class="text-danger">Error: ${escHtml(e)}</span>`;
    }
}

async function investigateFull(raw) {
    const target = (raw || '').trim();
    if (!target) return;
    const isIp = /^\d{1,3}(\.\d{1,3}){3}$/.test(target) || target.includes(':');
    const setVal = (id, v) => { const el = document.getElementById(id); if (el) el.value = v; };
    const host = target.replace(/^https?:\/\//i, '').split('/')[0].split(':')[0].toLowerCase();

    setVal('ipTarget', target);
    setVal('manualOsintTarget', target);
    setVal('threatIP', isIp ? target : '');
    if (!isIp) {
        setVal('dnsDomain', host);
        setVal('whoisDomain', host);
        setVal('subDomain', host);
    }
    switchTab('osint');

    fetch('/api/osint/auto/enqueue', {
        method: 'POST',
        headers: {'Content-Type': 'application/json'},
        body: JSON.stringify({target: isIp ? target : host})
    }).catch(() => {});

    const jobs = [ipLookup(), enrichCurrent(target)];
    if (isIp) {
        jobs.push(ipPortCheck());
        jobs.push(ipThreat());
    } else {
        jobs.push(osintDNS());
        jobs.push(osintWhois());
        jobs.push(osintSubs());
    }
    await Promise.allSettled(jobs);
    fetchOsintLive();
    fetchOsintResults();
}

async function osintSubs() {
    const domain = document.getElementById('subDomain').value.trim();
    if (!domain) return;
    document.getElementById('subResult').innerHTML = '<span class="loader"></span> Enumerating subdomains via crt.sh...';
    try {
        const res = await fetch(`/api/osint/subdomains/${encodeURIComponent(domain)}`);
        const data = await res.json();
        recordToolkitResult('subdomains', domain, data);
        document.getElementById('subResult').innerHTML = `
            <div class="text-sm text-muted">Found ${escHtml(data.count)} subdomain(s)</div>
            <div class="output mt-1" style="max-height:250px">${escHtml(data.subdomains.join('\n') || 'None found')}</div>
        `;
    } catch (e) {
        document.getElementById('subResult').innerHTML = `<span class="text-danger">Error: ${escHtml(e)}</span>`;
    }
}

async function osintDNS() {
    const domain = document.getElementById('dnsDomain').value.trim();
    if (!domain) return;
    document.getElementById('dnsResult').innerHTML = '<span class="loader"></span> Querying DNS records...';
    try {
        const res = await fetch(`/api/osint/dns/${encodeURIComponent(domain)}`);
        const data = await res.json();
        recordToolkitResult('dns', domain, data);
        let html = '';
        for (const [rtype, records] of Object.entries(data.records)) {
            html += `<div class="mb-1"><strong>${escHtml(rtype)}:</strong> ${records.length ? escHtml(records.join(', ')) : '<span class="text-muted">none</span>'}</div>`;
        }
        document.getElementById('dnsResult').innerHTML = html || '<span class="text-muted">No records found</span>';
    } catch (e) {
        document.getElementById('dnsResult').innerHTML = `<span class="text-danger">Error: ${escHtml(e)}</span>`;
    }
}

async function osintWhois() {
    const domain = document.getElementById('whoisDomain').value.trim();
    if (!domain) return;
    document.getElementById('whoisResult').innerHTML = '<span class="loader"></span> Running WHOIS lookup...';
    try {
        const res = await fetch(`/api/osint/whois/${encodeURIComponent(domain)}`);
        const data = await res.json();
        if (data.error) {
            document.getElementById('whoisResult').innerHTML = `<span class="text-danger">${escHtml(data.error)}</span>`;
            return;
        }
        recordToolkitResult('whois', domain, data);
        document.getElementById('whoisResult').innerHTML = `
            <div class="output" style="max-height:350px">${escHtml(data.raw.substring(0, 4000))}</div>
        `;
    } catch (e) {
        document.getElementById('whoisResult').innerHTML = `<span class="text-danger">Error: ${escHtml(e)}</span>`;
    }
}

// ============================================================================
// CAMERA FEEDS
// ============================================================================
async function startFeed() {
    const ip = document.getElementById('camIP').value.trim();
    const port = document.getElementById('camPort').value.trim();
    if (!ip || !port) return;

    document.getElementById('cameraStatus').innerHTML = `<span class="loader"></span> Connecting to ${escHtml(ip)}:${escHtml(port)}...`;
    try {
        const res = await fetch(`/api/stream/start/${ip}/${port}`);
        const data = await res.json();
        if (data.error) {
            document.getElementById('cameraStatus').innerHTML = `<span class="text-danger">${escHtml(data.error)}</span>`;
            return;
        }
        const grid = document.getElementById('cameraGrid');
        const tile = document.createElement('div');
        tile.className = 'camera-tile';
        tile.id = `feed-${data.feed_id}`;
        tile.innerHTML = `
            <div class="camera-tile-header">
                <span>📹 ${escHtml(ip)}:${escHtml(port)}</span>
                <button class="danger" onclick="stopFeed(${jsArg(data.feed_id)})">Stop</button>
            </div>
            <img src="/stream/${escHtml(data.feed_id)}" alt="Camera feed ${escHtml(ip)}:${escHtml(port)}">
        `;
        grid.appendChild(tile);
        document.getElementById('cameraStatus').innerHTML = `<span class="text-success">Connected: ${escHtml(data.url)}</span>`;
    } catch (e) {
        document.getElementById('cameraStatus').innerHTML = `<span class="text-danger">Error: ${escHtml(e)}</span>`;
    }
}

async function stopFeed(feedId) {
    await fetch(`/api/stream/stop/${feedId}`);
    document.getElementById(`feed-${feedId}`).remove();
    document.getElementById('cameraStatus').innerHTML = '<span class="text-muted">Feed stopped.</span>';
}

// ============================================================================
// INCIDENT REPORTS
// ============================================================================
let incAudits = [];
const INC_SEVERITY_BADGE = {critical: 'badge-red', high: 'badge-red', medium: 'badge-yellow', low: 'badge-gray', info: 'badge-gray'};

function incOptions(list) {
    return list.map(a => `<option value="${escHtml(a.id)}">${escHtml(a.name)}</option>`).join('');
}

async function loadAudits() {
    const tbody = document.getElementById('auditBody');
    try {
        const res = await fetch('/api/audits');
        const data = await res.json();
        incAudits = data.audits || [];
        const sel = document.getElementById('incAudit');
        const filt = document.getElementById('incAuditFilter');
        const prevSel = sel.value;
        const prevFilt = filt.value;
        sel.innerHTML = '<option value="">General (auto)</option>' + incOptions(incAudits);
        filt.innerHTML = '<option value="">All audits</option>' + incOptions(incAudits);
        if (prevSel) sel.value = prevSel;
        if (prevFilt) filt.value = prevFilt;
        if (!incAudits.length) {
            tbody.innerHTML = '<tr><td colspan="5" class="text-muted">No audits yet. Reports without an audit go to General.</td></tr>';
            return;
        }
        tbody.innerHTML = '';
        incAudits.forEach(a => {
            const tr = document.createElement('tr');
            tr.innerHTML = `
                <td><strong>${escHtml(a.name)}</strong></td>
                <td>${escHtml(a.scope_ref) || '-'}</td>
                <td>${escHtml(a.incident_count)}</td>
                <td>${escHtml(new Date(a.created).toLocaleString())}</td>
                <td><button onclick="useAudit(${escHtml(a.id)})">Use</button></td>`;
            tbody.appendChild(tr);
        });
    } catch (e) {
        tbody.innerHTML = '<tr><td colspan="5" class="text-danger">Error loading audits</td></tr>';
    }
}

function useAudit(id) {
    document.getElementById('incAudit').value = String(id);
    document.getElementById('incAuditFilter').value = String(id);
    searchIncidents();
}

async function createAudit() {
    const name = document.getElementById('auditName').value.trim();
    const scope = document.getElementById('auditScope').value.trim();
    if (!name) return alert('Audit name required');
    try {
        const res = await fetch('/api/audits/create', {
            method: 'POST',
            headers: {'Content-Type': 'application/json'},
            body: JSON.stringify({name, scope_ref: scope})
        });
        const data = await res.json();
        if (!data.ok) return alert(data.error || 'Could not create audit');
        document.getElementById('auditName').value = '';
        document.getElementById('auditScope').value = '';
        loadAudits();
    } catch (e) {
        alert('Error: ' + e);
    }
}

async function createIncident() {
    const body = {
        audit_id: document.getElementById('incAudit').value,
        title: document.getElementById('incTitle').value.trim(),
        severity: document.getElementById('incSeverity').value,
        target_ip: document.getElementById('incIp').value.trim(),
        description: document.getElementById('incDesc').value.trim(),
    };
    try {
        const res = await fetch('/api/incidents/create', {
            method: 'POST',
            headers: {'Content-Type': 'application/json'},
            body: JSON.stringify(body)
        });
        const data = await res.json();
        if (!data.ok) return alert(data.error || 'Could not create report');
        document.getElementById('incResult').textContent = 'Created ' + data.incident_no;
        document.getElementById('incTitle').value = '';
        document.getElementById('incIp').value = '';
        document.getElementById('incDesc').value = '';
        searchIncidents();
        loadAudits();
    } catch (e) {
        alert('Error: ' + e);
    }
}

async function searchIncidents() {
    const tbody = document.getElementById('incBody');
    const params = new URLSearchParams();
    const q = document.getElementById('incSearch').value.trim();
    const aud = document.getElementById('incAuditFilter').value;
    if (q) params.set('q', q);
    if (aud) params.set('audit_id', aud);
    try {
        const res = await fetch('/api/incidents?' + params.toString());
        const data = await res.json();
        if (!data.incidents.length) {
            tbody.innerHTML = '<tr><td colspan="8" class="text-muted">No incident reports match</td></tr>';
            return;
        }
        tbody.innerHTML = '';
        data.incidents.forEach(i => {
            const tr = document.createElement('tr');
            tr.innerHTML = `
                <td class="al-target">${escHtml(i.incident_no)}</td>
                <td>${escHtml(i.audit_name)}</td>
                <td>${escHtml(i.title)}</td>
                <td><span class="badge ${INC_SEVERITY_BADGE[i.severity] || 'badge-gray'}">${escHtml(i.severity)}</span></td>
                <td class="al-target">${escHtml(i.target_ip) || '-'}</td>
                <td>${i.has_osint ? '<span class="badge badge-green">snapshot</span>' : '-'}</td>
                <td>${escHtml(new Date(i.created).toLocaleString())}</td>
                <td><button onclick="viewIncident(${escHtml(i.id)})">View</button></td>`;
            tbody.appendChild(tr);
        });
    } catch (e) {
        tbody.innerHTML = '<tr><td colspan="8" class="text-danger">Error searching reports</td></tr>';
    }
}

function incSnapshotText(raw) {
    try { return JSON.stringify(JSON.parse(raw), null, 2); } catch (e) { return raw; }
}

async function viewIncident(id) {
    const box = document.getElementById('incDetail');
    try {
        const res = await fetch('/api/incidents/' + id);
        const data = await res.json();
        const i = data.incident;
        if (!i) return;
        const osint = i.osint_snapshot
            ? `<div class="text-muted">Taken ${escHtml(new Date(i.osint_taken).toLocaleString())}</div><pre>${escHtml(incSnapshotText(i.osint_snapshot))}</pre>`
            : '<div class="text-muted">No IP OSINT snapshot attached.</div>';
        box.style.display = '';
        box.innerHTML = `
            <div class="card-title">${escHtml(i.incident_no)} · ${escHtml(i.title)}</div>
            <div class="text-muted">Audit: ${escHtml(i.audit_name)} · Scope: ${escHtml(i.scope_ref || '-')} · Severity: ${escHtml(i.severity)} · Status: ${escHtml(i.status)}</div>
            <p class="mt-1" style="white-space:pre-wrap;">${escHtml(i.description) || 'No notes.'}</p>
            <div class="flex-row mt-1">
                <span>Target IP: <code>${escHtml(i.target_ip) || 'none'}</code></span>
                <button onclick="runIncidentOsint(${escHtml(i.id)})" ${i.target_ip ? '' : 'disabled'}>Attach IP OSINT snapshot</button>
            </div>
            <div class="mt-1" id="incOsint">${osint}</div>`;
        box.scrollIntoView({behavior: 'smooth', block: 'nearest'});
    } catch (e) {
        alert('Error: ' + e);
    }
}

async function runIncidentOsint(id) {
    const out = document.getElementById('incOsint');
    out.innerHTML = '<div class="text-muted">Collecting public-source data...</div>';
    try {
        const res = await fetch(`/api/incidents/${id}/osint`, {method: 'POST'});
        const data = await res.json();
        if (!data.ok) {
            out.innerHTML = `<div class="text-danger">${escHtml(data.error)}</div>`;
            return;
        }
        viewIncident(id);
        searchIncidents();
    } catch (e) {
        out.innerHTML = `<div class="text-danger">Error: ${escHtml(String(e))}</div>`;
    }
}

// Report drafts: any tab sends its scanned item here. The server builds the text,
// and the user reviews it in the New Incident Report form before pressing Create.
const REPORT_SOURCE_LABELS = {
    lan: 'LAN Monitor', osint: 'Intelligence', activity: 'Activity Log',
    case: 'Case Manager', traffic: 'WiFi Traffic', mac: 'MAC Lookup'
};

function reportBtn(source, ref) {
    return `<button class="text-sm" data-report-src="${escHtml(source)}" data-report-ref="${escHtml(ref)}" onclick="event.stopPropagation();draftFromButton(this)" title="Draft an incident report from this">📋 Report</button>`;
}

function draftFromButton(btn) {
    draftIncident(btn.dataset.reportSrc, btn.dataset.reportRef);
}

function ipv4Of(addr) {
    const host = String(addr || '').split(':')[0];
    return /^\d{1,3}(\.\d{1,3}){3}$/.test(host) ? host : '';
}

function confirmReplaceDraft() {
    const hasText = document.getElementById('incTitle').value.trim() || document.getElementById('incDesc').value.trim();
    return !hasText || confirm('Replace the report you are writing with a draft?');
}

function fillIncidentDraft(d, label) {
    document.getElementById('incTitle').value = d.title;
    document.getElementById('incDesc').value = d.description;
    document.getElementById('incIp').value = d.target_ip || '';
    document.getElementById('incSeverity').value = d.severity;
    switchTab('investigations');
    document.getElementById('incResult').textContent = `Draft from ${label}: review, then Create`;
    document.getElementById('incTitle').scrollIntoView({behavior: 'smooth', block: 'center'});
}

async function draftIncident(source, ref) {
    if (!confirmReplaceDraft()) return;
    const status = document.getElementById('incResult');
    status.textContent = 'Building draft...';
    try {
        const res = await fetch('/api/incidents/draft', {
            method: 'POST',
            headers: {'Content-Type': 'application/json'},
            body: JSON.stringify({source, ref})
        });
        const data = await res.json();
        if (!data.ok) {
            status.textContent = '';
            return alert(data.error || 'Could not build a draft');
        }
        fillIncidentDraft(data.draft, REPORT_SOURCE_LABELS[data.draft.source] || data.draft.source);
    } catch (e) {
        status.textContent = '';
        alert('Error: ' + e);
    }
}

// OSINT Toolkit results, collected per target so one report can include every check run for it.
const TOOLKIT_CHECK_NAMES = {
    lookup: 'IP/domain lookup', threat: 'threat score', ports: 'port check', shodan: 'Shodan',
    enrich: 'enrichment', dns: 'DNS', whois: 'WHOIS', subdomains: 'subdomains'
};
const toolkitResults = {};   // target -> {check name: response}
let toolkitActiveTarget = '';

function recordToolkitResult(check, target, data) {
    const key = String(target || '').trim().toLowerCase();
    if (!key || !data || data.error) return;
    (toolkitResults[key] = toolkitResults[key] || {})[check] = data;
    toolkitActiveTarget = key;
    renderToolkitStatus();
}

function renderToolkitStatus() {
    const names = Object.keys(toolkitResults[toolkitActiveTarget] || {}).map(k => TOOLKIT_CHECK_NAMES[k] || k);
    document.getElementById('toolkitReportBtn').disabled = !names.length;
    document.getElementById('toolkitReportInfo').textContent = names.length
        ? `Target ${toolkitActiveTarget}. Includes: ${names.join(', ')}.`
        : 'Run a lookup first. Each check you run is added to the report.';
}

async function createToolkitReport() {
    const checks = toolkitResults[toolkitActiveTarget];
    if (!checks || !confirmReplaceDraft()) return;
    const status = document.getElementById('incResult');
    status.textContent = 'Building report...';
    try {
        const res = await fetch('/api/incidents/draft/toolkit', {
            method: 'POST',
            headers: {'Content-Type': 'application/json'},
            body: JSON.stringify({target: toolkitActiveTarget, checks})
        });
        const data = await res.json();
        if (!data.ok) {
            status.textContent = '';
            return alert(data.error || 'Could not build a report');
        }
        fillIncidentDraft(data.draft, 'OSINT Toolkit');
    } catch (e) {
        status.textContent = '';
        alert('Error: ' + e);
    }
}

async function loadCases() {
    const tbody = document.getElementById('caseBody');
    try {
        const res = await fetch('/api/cases');
        const data = await res.json();
        tbody.innerHTML = '';
        if (!data.cases.length) {
            tbody.innerHTML = '<tr><td colspan="5" class="text-muted">No cases yet</td></tr>';
            return;
        }
        data.cases.forEach(c => {
            const tr = document.createElement('tr');
            const badgeClass = c.status === 'open' ? 'badge-green' : 'badge-gray';
            tr.innerHTML = `
                        <td>${escHtml(c.id)}</td>
            <td>${escHtml(c.title)}</td>
            <td><span class="badge ${badgeClass}">${escHtml(c.status)}</span></td>
            <td>${new Date(c.updated).toLocaleString()}</td>
            <td>
                <button onclick="viewCase(${escHtml(c.id)})">View</button>
                ${reportBtn('case', c.id)}
                <button onclick="deleteCase(${escHtml(c.id)})">Delete</button>
            </td>
        `;
            tbody.appendChild(tr);
        });
    } catch (e) {
        tbody.innerHTML = '<tr><td colspan="5" class="text-danger">Error loading cases</td></tr>';
    }
}

async function createCase() {
    const title = document.getElementById('caseTitle').value.trim();
    const summary = document.getElementById('caseSummary').value.trim();
    if (!title) return alert('Case title required');
    try {
        const res = await fetch('/api/cases/create', {
            method: 'POST',
            headers: {'Content-Type': 'application/json'},
            body: JSON.stringify({title, summary})
        });
        const data = await res.json();
        if (data.ok) {
            document.getElementById('caseTitle').value = '';
            document.getElementById('caseSummary').value = '';
            loadCases();
            viewCase(data.case_id);
        } else {
            alert('Failed: ' + JSON.stringify(data));
        }
    } catch (e) {
        alert('Error: ' + e);
    }
}

let currentCaseId = null;

async function viewCase(caseId) {
    currentCaseId = caseId;
    document.getElementById('caseReportSlot').innerHTML = reportBtn('case', caseId);
    document.getElementById('caseDetailCard').classList.remove('hidden');
    document.getElementById('caseEntries').innerHTML = '<span class="loader"></span> Loading...';
    try {
        const res = await fetch(`/api/cases/${caseId}/entries`);
        const data = await res.json();
        let html = '';
        if (!data.entries.length) {
            html = '<div class="text-muted text-sm mt-1">No entries yet</div>';
        } else {
            data.entries.forEach(e => {
                const typeColor = e.entry_type === 'note' ? '#6d4aff' : 
                    e.entry_type === 'evidence' ? '#0a3' : 
                    e.entry_type === 'finding' ? '#f44' : '#888';
                html += `
                    <div class="case-entry">
                        <div class="case-entry-meta">
                            <span class="case-entry-type" style="background:${typeColor};color:#fff">${escHtml(e.entry_type.toUpperCase())}</span>
                            ${new Date(e.timestamp).toLocaleString()}
                        </div>
                        <div class="text-sm">${escapeHtml(e.content)}</div>
                    </div>
                `;
            });
        }
        document.getElementById('caseEntries').innerHTML = html;
    } catch (e) {
        document.getElementById('caseEntries').innerHTML = '<span class="text-danger">Error loading entries</span>';
    }
}

async function addEntry() {
    if (!currentCaseId) return;
    const entryType = document.getElementById('entryType').value;
    const content = document.getElementById('entryContent').value.trim();
    if (!content) return alert('Entry content required');
    try {
        const res = await fetch(`/api/cases/${currentCaseId}/entries/add`, {
            method: 'POST',
            headers: {'Content-Type': 'application/json'},
            body: JSON.stringify({type: entryType, content})
        });
        const data = await res.json();
        if (data.ok) {
            document.getElementById('entryContent').value = '';
            viewCase(currentCaseId);
        } else {
            alert('Failed: ' + JSON.stringify(data));
        }
    } catch (e) {
        alert('Error: ' + e);
    }
}

async function deleteCase(caseId) {
    if (!confirm('Permanently delete this case?')) return;
    try {
        const res = await fetch(`/api/cases/${caseId}/delete`, {method: 'POST'});
        const data = await res.json();
        if (data.ok) {
            if (currentCaseId === caseId) {
                currentCaseId = null;
                document.getElementById('caseDetailCard').classList.add('hidden');
            }
            loadCases();
        } else {
            alert('Failed: ' + JSON.stringify(data));
        }
    } catch (e) {
        alert('Error: ' + e);
    }
}

// ============================================================================
// ACTIVITY LOG
// ============================================================================
const AL_CHIPS = [
    ['all', 'All'], ['alert', 'Alerts'], ['error', 'Errors'], ['scan', 'Scans'],
    ['osint', 'OSINT'], ['lan', 'LAN'], ['traffic', 'Traffic'], ['camera', 'Camera'],
    ['case', 'Cases'], ['config', 'Config'], ['other', 'Other'],
];
const AL_RANK = {alert: 0, error: 1, warn: 2, info: 3};
let alData = [];
let alCategory = 'all';
let alOpen = new Set();

function alWhen(ts) {
    const d = new Date(ts);
    if (isNaN(d)) return escHtml(ts || '');
    const s = Math.max(0, Math.round((Date.now() - d.getTime()) / 1000));
    const rel = s < 60 ? s + 's ago' : s < 3600 ? Math.round(s / 60) + 'm ago'
        : s < 86400 ? Math.round(s / 3600) + 'h ago' : '';
    return `${escHtml(d.toLocaleString())}<div class="al-action">${rel}</div>`;
}

function alMatches(a) {
    const hideTraffic = document.getElementById('alHideTraffic');
    if (hideTraffic && hideTraffic.checked && a.category === 'traffic' && alCategory !== 'traffic') return false;
    if (alCategory === 'all') return true;
    if (alCategory === 'alert') return a.severity === 'alert' || a.severity === 'warn';
    if (alCategory === 'error') return a.severity === 'error';
    return a.category === alCategory;
}

function alSetCat(key) {
    alCategory = key;
    alRenderChips();
    renderActivity();
}

function alRenderChips() {
    const counts = {all: alData.length};
    alData.forEach(a => {
        counts[a.category] = (counts[a.category] || 0) + 1;
        if (a.severity === 'alert' || a.severity === 'warn') counts.alert = (counts.alert || 0) + 1;
        if (a.severity === 'error') counts.error = (counts.error || 0) + 1;
    });
    document.getElementById('alChips').innerHTML = AL_CHIPS
        .filter(([k]) => k === 'all' || counts[k])
        .map(([k, label]) => `<button class="al-chip${alCategory === k ? ' active' : ''}" onclick="alSetCat(${jsArg(k)})">${label}<span class="al-count">${counts[k] || 0}</span></button>`)
        .join('');
}

function alRenderStats(s) {
    const bc = s.by_category_24h || {};
    const tiles = [
        ['Scans (24h)', bc.scan || 0],
        ['OSINT (24h)', bc.osint || 0],
        ['Alerts (24h)', s.alerts_24h || 0],
        ['Errors (24h)', s.errors_24h || 0],
    ];
    document.getElementById('alStats').innerHTML = tiles
        .map(([label, value]) => `<div class="status-item"><div class="status-label">${label}</div><div class="status-value">${value}</div></div>`)
        .join('');
    const ls = s.last_scan;
    document.getElementById('alNote').textContent = ls
        ? `Last scan: ${ls.label} on ${ls.target} · ${ls.summary} · ${new Date(ls.timestamp).toLocaleString()}`
        : 'No scans recorded yet.';
}

async function loadActivity() {
    const tbody = document.getElementById('activityBody');
    try {
        const res = await fetch('/api/activity?limit=300');
        if (!res.ok) throw new Error('HTTP ' + res.status);
        const data = await res.json();
        alData = data.activity || [];
        alRenderStats(data.summary || {});
        alRenderChips();
        renderActivity();
    } catch (e) {
        tbody.innerHTML = '<tr><td colspan="5" class="text-danger">Error loading log</td></tr>';
    }
}

function renderActivity() {
    const tbody = document.getElementById('activityBody');
    const q = (document.getElementById('alSearch').value || '').trim().toLowerCase();
    const sort = document.getElementById('alSort').value;
    let rows = alData.filter(a => alMatches(a) &&
        (!q || [a.label, a.action, a.target, a.result, a.summary].join(' ').toLowerCase().includes(q)));
    if (sort === 'alerts') {
        rows = rows.slice().sort((x, y) => (AL_RANK[x.severity] ?? 3) - (AL_RANK[y.severity] ?? 3));
    }
    tbody.innerHTML = '';
    if (!rows.length) {
        tbody.innerHTML = '<tr><td colspan="5" class="text-muted">Nothing matches these filters.</td></tr>';
        return;
    }
    rows.forEach(a => {
        const key = String(a.id);
        const tr = document.createElement('tr');
        tr.className = 'al-row al-' + a.severity;
        const badge = a.severity === 'alert' ? '<span class="badge badge-red">ALERT</span>'
            : a.severity === 'error' ? '<span class="badge badge-red">ERROR</span>'
            : a.severity === 'warn' ? '<span class="badge badge-yellow">WARN</span>' : '';
        tr.innerHTML = `
            <td class="al-when">${alWhen(a.timestamp)}</td>
            <td><span class="badge badge-${escHtml(a.color || 'gray')}">${escHtml(a.category_label)}</span> ${badge}</td>
            <td><strong>${escHtml(a.label)}</strong><div class="al-action">${escHtml(a.action)}</div><div>${reportBtn('activity', a.id)}</div></td>
            <td class="al-target">${escHtml(a.target) || '-'}</td>
            <td class="al-summary">${escHtml(a.summary) || '-'}</td>`;
        tr.addEventListener('click', () => {
            if (alOpen.has(key)) alOpen.delete(key); else alOpen.add(key);
            renderActivity();
        });
        tbody.appendChild(tr);
        if (alOpen.has(key)) {
            const detail = document.createElement('tr');
            detail.className = 'al-detail';
            detail.innerHTML = `<td colspan="5"><pre>${escHtml(a.details || 'No extra details recorded.')}</pre></td>`;
            tbody.appendChild(detail);
        }
    });
}

setInterval(() => {
    if (document.getElementById('tab-activity').classList.contains('active')) loadActivity();
}, 10000);

async function clearActivity() {
    if (!confirm('Clear ALL activity log? Cannot undo.')) return;
    try {
        await fetch('/api/activity/clear', {method: 'POST'});
        loadActivity();
    } catch (e) {
        alert('Error: ' + e);
    }
}

// Utilities
function escapeHtml(text) {
    const div = document.createElement('div');
    div.textContent = text;
    return div.innerHTML;
}

function truncate(str, len) {
    if (str && str.length > len) return str.substring(0, len) + '...';
    return str;
}

// ============================================================================
// WIFI TRAFFIC MONITOR
// ============================================================================
let trafficTimer = null;
let trafficEnabled = true;
let trafficShownInterval = 60;
let allConnections = [];

function startTrafficMonitor() {
    fetchTrafficLive();
    fetchConnections();
    fetchEndpoints();
    fetchTrafficHistory();
    fetchWifiNetworks();
    scheduleTraffic();
}

// Refresh the page's numbers as often as the server takes new ones.
function scheduleTraffic() {
    if (trafficTimer) clearInterval(trafficTimer);
    trafficTimer = setInterval(() => {
        if (getCurrentTab() === 'traffic' && trafficEnabled) {
            fetchTrafficLive();
            fetchConnections();
            fetchEndpoints();
            fetchTrafficHistory();
        }
    }, trafficShownInterval * 1000);
}

let wifiEnabled = false;
let wifiTimer = null;

async function fetchWifiNetworks() {
    const statusEl = document.getElementById('wifiStatus');
    try {
        const res = await fetch('/api/traffic/wifi');
        const data = await res.json();
        wifiEnabled = data.enabled;
        const btn = document.getElementById('wifiToggleBtn');
        btn.textContent = wifiEnabled ? 'Turn Off Wi-Fi Scan' : 'Turn On Wi-Fi Scan';
        btn.className = wifiEnabled ? 'active-btn' : '';

        // Check often while it is on, and not at all while it is off.
        if (wifiEnabled && !wifiTimer) {
            wifiTimer = setInterval(() => { if (getCurrentTab() === 'traffic') fetchWifiNetworks(); }, 5000);
        } else if (!wifiEnabled && wifiTimer) {
            clearInterval(wifiTimer);
            wifiTimer = null;
        }

        const when = data.last_scan ? new Date(data.last_scan).toLocaleTimeString() : '';
        if (!wifiEnabled) {
            statusEl.textContent = when ? `Off. Showing the last scan, from ${when}.`
                                        : 'Off. Press the button to look for nearby networks.';
        } else if (data.error) {
            statusEl.textContent = data.error;
        } else if (!when) {
            statusEl.innerHTML = '<span class="loader"></span> Scanning...';
        } else {
            statusEl.textContent = `On. ${data.count} network(s) found at ${when}.`;
        }

        document.getElementById('wifiBody').innerHTML = data.networks.map(n => `
            <tr>
                <td>${escHtml(n.ssid)}</td>
                <td>${escHtml(n.bssid)}</td>
                <td>${escHtml(n.signal)}%</td>
                <td>${escHtml(n.channel)} (${escHtml(n.freq)})</td>
                <td>${escHtml(n.security)}</td>
            </tr>
        `).join('') || `<tr><td colspan="5" class="text-muted">${wifiEnabled ? 'No networks yet' : 'Scan is off'}</td></tr>`;
    } catch (e) {
        statusEl.innerHTML = `<span class="text-danger">Error: ${escHtml(e)}</span>`;
    }
}

async function toggleWifiScan() {
    const btn = document.getElementById('wifiToggleBtn');
    btn.disabled = true;
    try {
        await fetch('/api/traffic/wifi/toggle', {
            method: 'POST',
            headers: {'Content-Type': 'application/json'},
            body: JSON.stringify({enabled: !wifiEnabled})
        });
        await fetchWifiNetworks();
    } finally {
        btn.disabled = false;
    }
}

function showTrafficState(enabled, interval) {
    trafficEnabled = enabled;
    const btn = document.getElementById('trafficToggleBtn');
    btn.disabled = false;
    btn.textContent = enabled ? 'Pause Monitor' : 'Resume Monitor';
    btn.className = enabled ? '' : 'active-btn';
    document.getElementById('trafficInterval').textContent = `| Interval: ${interval}s${enabled ? '' : ' | Paused'}`;
    const input = document.getElementById('trafficIntervalInput');
    if (document.activeElement !== input && trafficShownInterval !== interval) input.value = interval;
    if (trafficShownInterval !== interval) {
        trafficShownInterval = interval;
        scheduleTraffic();
    }
}

async function refreshTraffic() {
    const btn = document.getElementById('trafficRefreshBtn');
    btn.disabled = true;
    try {
        await fetch('/api/traffic/refresh', {method: 'POST'});
        await Promise.all([fetchTrafficLive(), fetchConnections(), fetchEndpoints(), fetchTrafficHistory()]);
    } finally {
        btn.disabled = false;
    }
}

async function fetchTrafficLive() {
    try {
        const res = await fetch('/api/traffic/live');
        const data = await res.json();
        showTrafficState(data.enabled, data.interval);

        if (data.status === 'waiting') {
            document.getElementById('trafficStatus').innerHTML =
                `<span class="loader"></span> Waiting for first snapshot (every ${escHtml(data.interval)}s)...`;
            return;
        }

        const ago = Math.round((Date.now() - new Date(data.timestamp).getTime()) / 1000);

        document.getElementById('trafficStatus').textContent = `Last update: ${ago}s ago`;

        document.getElementById('trafficSent').textContent = data.total_sent_formatted || '--';
        document.getElementById('trafficRecv').textContent = data.total_recv_formatted || '--';
        document.getElementById('trafficPktsSent').textContent = data.packets_sent?.toLocaleString() || '--';
        document.getElementById('trafficPktsRecv').textContent = data.packets_recv?.toLocaleString() || '--';
        document.getElementById('trafficConnCount').textContent = data.connection_count || '--';
        document.getElementById('trafficTimestamp').textContent = new Date(data.timestamp).toLocaleTimeString();

        // Render protocol distribution
        renderProtocols(data.protocols || {});

        // Render connection states
        renderConnStates(data.conn_states || {});

        // Render top talkers
        renderTalkers(data.top_talkers || []);
    } catch (e) {
        document.getElementById('trafficStatus').innerHTML = `<span class="text-danger">Error: ${escHtml(e)}</span>`;
    }
}

async function fetchTrafficHistory() {
    try {
        const res = await fetch('/api/traffic/history?limit=30');
        const data = await res.json();
        renderTrafficChart(data.history || []);
    } catch (e) {}
}

let allEndpoints = [];

async function fetchEndpoints() {
    try {
        const sort = document.getElementById('endpointSort').value;
        const res = await fetch('/api/traffic/endpoints?limit=500&sort=' + encodeURIComponent(sort));
        const data = await res.json();
        allEndpoints = data.endpoints || [];
        renderEndpoints(allEndpoints);
        document.getElementById('endpointCountLabel').textContent =
            `(${data.count} shown / ${data.total_tracked} tracked)`;
    } catch (e) {
        document.getElementById('endpointBody').innerHTML =
            `<tr><td colspan="8" class="text-danger">Error: ${escHtml(e)}</td></tr>`;
    }
}

function renderEndpoints(eps) {
    const tbody = document.getElementById('endpointBody');
    if (!eps.length) {
        tbody.innerHTML = '<tr><td colspan="8" class="text-muted">No endpoints recorded yet</td></tr>';
        return;
    }
    tbody.innerHTML = eps.map(e => {
        const proc = (e.processes || []).join(', ');
        const first = e.first_seen ? new Date(e.first_seen).toLocaleString() : 'N/A';
        const last = e.last_seen ? new Date(e.last_seen).toLocaleString() : 'N/A';
        return `
            <tr>
                <td class="text-sm"><a href="#" onclick="investigateIP(${jsArg(e.ip)});return false;">${escHtml(e.ip)}</a> ${reportBtn('traffic', e.ip)}</td>
                <td class="text-sm">${escHtml(e.port)}</td>
                <td class="text-sm">${escHtml(e.protocol || 'N/A')}</td>
                <td class="text-sm">${escHtml(proc || 'N/A')}</td>
                <td class="text-sm">${escHtml(e.device_name || 'N/A')}</td>
                <td class="text-sm">${escHtml(e.count)}</td>
                <td class="text-sm">${first}</td>
                <td class="text-sm">${last}</td>
            </tr>
        `;
    }).join('');
}

function filterEndpoints() {
    const f = document.getElementById('endpointFilter').value.toLowerCase();
    const filtered = allEndpoints.filter(e =>
        (e.ip && e.ip.toLowerCase().includes(f)) ||
        (String(e.port).includes(f)) ||
        (e.protocol && e.protocol.toLowerCase().includes(f)) ||
        ((e.processes || []).join(',').toLowerCase().includes(f)) ||
        (e.device_name && e.device_name.toLowerCase().includes(f))
    );
    renderEndpoints(filtered);
}

async function fetchConnections() {
    try {
        const res = await fetch('/api/traffic/connections?limit=100');
        const data = await res.json();
        allConnections = data.connections || [];
        renderConnections(allConnections);
        document.getElementById('connCountLabel').textContent = `(${data.count})`;
    } catch (e) {
        document.getElementById('connectionsBody').innerHTML =
            `<tr><td colspan="7" class="text-danger">Error: ${escHtml(e)}</td></tr>`;
    }
}

function renderTrafficChart(history) {
    const chart = document.getElementById('trafficChart');
    if (!history.length) return;

    const maxBytes = Math.max(...history.flatMap(h => [h.bytes_sent, h.bytes_recv]), 1);

    chart.innerHTML = history.map(h => {
        const sentH = Math.max((h.bytes_sent / maxBytes) * 100, 1);
        const recvH = Math.max((h.bytes_recv / maxBytes) * 100, 1);
        const ts = new Date(h.timestamp).toLocaleTimeString([], {hour: '2-digit', minute: '2-digit'});
        return `
            <div style="display:flex;flex-direction:column;justify-content:flex-end;height:100%;flex:1;min-width:8px;" title="${ts} | ↑${formatBytes(h.bytes_sent)} ↓${formatBytes(h.bytes_recv)} | ${escHtml(h.connections)} conns">
                <div style="background:#6d4aff;height:${sentH}%;border-radius:2px 2px 0 0;"></div>
                <div style="background:#0a0;height:${recvH}%;border-radius:0 0 2px 2px;"></div>
            </div>
        `;
    }).join('');
}

function renderProtocols(protocols) {
    const container = document.getElementById('protocolChart');
    if (!Object.keys(protocols).length) {
        container.innerHTML = '<span class="text-muted text-sm">No protocols detected</span>';
        return;
    }
    const max = Math.max(...Object.values(protocols), 1);
    container.innerHTML = Object.entries(protocols).map(([proto, count]) => {
        const pct = (count / max) * 100;
        return `
            <div style="display:flex;align-items:center;gap:8px;margin:4px 0;">
                <div style="width:120px;font-size:0.78rem;color:#aaa;text-align:right;">${escHtml(proto)}</div>
                <div style="flex:1;background:#1a1a1a;border-radius:3px;height:16px;overflow:hidden;">
                    <div style="background:linear-gradient(90deg,#6d4aff,#9d4edd);height:100%;width:${pct}%;border-radius:3px;"></div>
                </div>
                <div style="width:40px;font-size:0.78rem;color:#6d4aff;">${count}</div>
            </div>
        `;
    }).join('');
}

function renderConnStates(states) {
    const container = document.getElementById('connStates');
    if (!Object.keys(states).length) {
        container.innerHTML = '<span class="text-muted text-sm">No connection states</span>';
        return;
    }
    container.innerHTML = Object.entries(states).map(([state, count]) => {
        const color = state === 'ESTABLISHED' ? 'badge-green' :
                      state === 'LISTEN' ? 'badge-gray' :
                      state === 'TIME_WAIT' ? 'badge-yellow' : 'badge-gray';
        return `<span class="badge ${color}">${escHtml(state)}: ${count}</span>`;
    }).join('');
}

function renderTalkers(talkers) {
    const tbody = document.getElementById('talkersBody');
    if (!talkers.length) {
        tbody.innerHTML = '<tr><td colspan="5" class="text-muted">No data yet</td></tr>';
        return;
    }
    tbody.innerHTML = talkers.map(t => `
        <tr>
            <td>${escHtml(t.ip)}</td>
            <td>${escHtml(t.mac || 'N/A')}</td>
            <td>${escHtml(t.device_name || 'N/A')}</td>
            <td><span class="badge badge-purple">${escHtml(t.count)}</span></td>
            <td>
                <button onclick="investigateIP(${jsArg(t.ip)})" class="text-sm">🔍 Investigate</button>
            </td>
        </tr>
    `).join('');
}

function renderConnections(conns) {
    const tbody = document.getElementById('connectionsBody');
    if (!conns.length) {
        tbody.innerHTML = '<tr><td colspan="7" class="text-muted">No active connections</td></tr>';
        return;
    }
    tbody.innerHTML = conns.map(c => {
        const statusClass = c.status === 'ESTABLISHED' ? 'text-success' :
                           c.status === 'LISTEN' ? 'text-muted' : '';
        return `
            <tr>
                <td class="text-sm">${escHtml(c.process || 'N/A')}</td>
                <td class="text-sm">${escHtml(c.laddr || 'N/A')}</td>
                <td class="text-sm">${escHtml(c.raddr || 'N/A')} ${ipv4Of(c.raddr) ? reportBtn('traffic', ipv4Of(c.raddr)) : ''}</td>
                <td class="text-sm">${escHtml(c.mac || 'N/A')}</td>
                <td class="text-sm">${escHtml(c.device_name || 'N/A')}</td>
                <td class="text-sm ${statusClass}">${escHtml(c.status)}</td>
                <td class="text-sm">${escHtml(c.pid || 'N/A')}</td>
            </tr>
        `;
    }).join('');
}

function filterConnections() {
    const filter = document.getElementById('connFilter').value.toLowerCase();
    const filtered = allConnections.filter(c =>
        (c.laddr && c.laddr.toLowerCase().includes(filter)) ||
        (c.raddr && c.raddr.toLowerCase().includes(filter)) ||
        (c.process && c.process.toLowerCase().includes(filter)) ||
        (c.status && c.status.toLowerCase().includes(filter)) ||
        (c.mac && c.mac.toLowerCase().includes(filter)) ||
        (c.device_name && c.device_name.toLowerCase().includes(filter))
    );
    renderConnections(filtered);
}

function investigateIP(ip) {
    // Strip port if present
    investigateFull(ip.split(':')[0]);
}

async function toggleTrafficMonitor() {
    try {
        const res = await fetch('/api/traffic/toggle', {
            method: 'POST',
            headers: {'Content-Type': 'application/json'},
            body: JSON.stringify({enabled: !trafficEnabled})
        });
        const data = await res.json();
        if (!res.ok) throw new Error(data.error);
        showTrafficState(data.enabled, trafficShownInterval);
    } catch (e) {
        alert('Error: ' + e);
    }
}

async function setTrafficInterval() {
    const val = parseInt(document.getElementById('trafficIntervalInput').value);
    if (!val || val < 10) return alert('Minimum 10 seconds');
    try {
        const res = await fetch('/api/traffic/interval', {
            method: 'POST',
            headers: {'Content-Type': 'application/json'},
            body: JSON.stringify({interval: val})
        });
        const data = await res.json();
        if (data.ok) {
            showTrafficState(trafficEnabled, data.interval);
            document.getElementById('trafficIntervalInput').value = data.interval;
        }
    } catch (e) {
        alert('Error: ' + e);
    }
}

// Byte formatter
function formatBytes(bytes) {
    if (bytes === 0) return '0 B';
    const k = 1024;
    const sizes = ['B', 'KB', 'MB', 'GB'];
    const i = Math.floor(Math.log(bytes) / Math.log(k));
    return parseFloat((bytes / Math.pow(k, i)).toFixed(1)) + ' ' + sizes[i];
}

// Load status on page load
// ============================================================================
// AUTO-OSINT ENGINE
// ============================================================================
let osintTimer = null;
let osintEngineEnabled = true;
let osintFilter = 'all';
let osintResults = [];

function startOsintMonitor() {
    if (osintTimer) clearInterval(osintTimer);
    fetchOsintLive();
    fetchOsintResults();
    osintTimer = setInterval(() => {
        if (getCurrentTab() === 'osint') {
            fetchOsintLive();
            fetchOsintResults();
        }
    }, 5000); // Refresh every 5 seconds
}

async function fetchOsintLive() {
    try {
        const res = await fetch('/api/osint/auto/live');
        const data = await res.json();

        osintEngineEnabled = data.enabled;

        const statusEl = document.getElementById('osintEngineStatus');
        if (!data.enabled) {
            statusEl.innerHTML = '<span class="text-danger">⚠ Engine paused</span>';
        } else if (data.processing) {
            statusEl.innerHTML = `<span class="loader"></span> Investigating: <strong>${escHtml(data.current_target)}</strong>`;
        } else {
            statusEl.innerHTML = '<span class="text-success">✓ Engine active — monitoring</span>';
        }

        document.getElementById('osintQueueSize').textContent =
            data.queue_size ? `| Queue: ${data.queue_size} pending` : '| Queue empty';

        document.getElementById('osintTotalProcessed').textContent = data.stats.total_processed;
        document.getElementById('osintIpsDone').textContent = data.stats.ips_investigated;
        document.getElementById('osintDomainsDone').textContent = data.stats.domains_investigated;
        document.getElementById('osintThreatsFound').textContent = data.stats.threats_found;
        document.getElementById('osintErrors').textContent = data.stats.errors;
        document.getElementById('osintCurrent').textContent = data.current_target || 'Idle';

        // Render queue
        renderOsintQueue(data.queue || []);

        // Update toggle button
        const btn = document.getElementById('osintToggleBtn');
        btn.textContent = data.enabled ? 'Pause Engine' : 'Resume Engine';
        btn.className = data.enabled ? '' : 'active-btn';
    } catch (e) {
        document.getElementById('osintEngineStatus').innerHTML = `<span class="text-danger">Error: ${escHtml(e)}</span>`;
    }
}

async function fetchOsintResults() {
    try {
        const url = osintFilter === 'all'
            ? '/api/osint/auto/results?limit=50'
            : `/api/osint/auto/results?limit=50&classification=${osintFilter}`;
        const res = await fetch(url);
        const data = await res.json();
        osintResults = data.results || [];
        renderOsintResults(osintResults);
    } catch (e) {
        document.getElementById('osintResultsFeed').innerHTML =
            `<span class="text-danger">Error: ${escHtml(e)}</span>`;
    }
}

let osintView = 'feed';
function setOsintView(v) {
    osintView = v;
    document.getElementById('osintViewFeed').className = v === 'feed' ? 'active-btn text-sm' : 'text-sm';
    document.getElementById('osintViewTable').className = v === 'table' ? 'active-btn text-sm' : 'text-sm';
    document.getElementById('osintResultsFeed').classList.toggle('hidden', v !== 'feed');
    document.getElementById('osintResultsTable').classList.toggle('hidden', v !== 'table');
    renderOsintResults(osintResults);
}

function osintClassColor(c) {
    return c === 'malicious' ? '#f44' : c === 'suspicious' ? '#ff0' : c === 'clean' ? '#0f0' :
           c === 'identified' ? '#08f' : c === 'located' ? '#8cf' : '#888';
}

function osintTop(results, getter, n) {
    const m = {};
    results.forEach(r => { const k = getter(r); if (k) m[k] = (m[k] || 0) + 1; });
    return Object.entries(m).sort((a, b) => b[1] - a[1]).slice(0, n);
}

function osintBar(label, count, max, color, onclick) {
    const pct = max ? Math.round(count / max * 100) : 0;
    const attrs = onclick ? ` class="osint-bar-row clickable" onclick="${onclick}"` : ' class="osint-bar-row"';
    return `<div${attrs}><span class="osint-bar-label" title="${escapeHtml(label)}">${escapeHtml(label)}</span>`
         + `<span class="osint-bar-track"><span class="osint-bar-fill" style="width:${pct}%;background:${color};"></span></span>`
         + `<span class="osint-bar-count">${count}</span></div>`;
}

function renderOsintAnalytics(results) {
    document.getElementById('osintAnalyticsCount').textContent = `(${results.length} shown)`;
    const ACCENT = '#2d8fce';

    const order = ['malicious', 'suspicious', 'clean', 'identified', 'located', 'unknown'];
    const counts = {};
    results.forEach(r => { counts[r.classification] = (counts[r.classification] || 0) + 1; });
    const present = order.filter(c => counts[c]);
    const maxC = Math.max(1, ...present.map(c => counts[c]));
    document.getElementById('osintClassBars').innerHTML = present.length
        ? present.map(c => osintBar(c, counts[c], maxC, osintClassColor(c), `filterOsint('${c}')`)).join('')
        : '<span class="text-muted text-sm">No data yet</span>';

    function panel(elId, pairs) {
        const el = document.getElementById(elId);
        if (!pairs.length) { el.innerHTML = '<span class="text-muted text-sm">No data yet</span>'; return; }
        const mx = Math.max(1, ...pairs.map(p => p[1]));
        el.innerHTML = pairs.map(p => osintBar(p[0], p[1], mx, ACCENT, null)).join('');
    }
    panel('osintTopCountries', osintTop(results, r => r.geo && r.geo.country, 5));
    panel('osintTopISPs', osintTop(results, r => r.geo && r.geo.isp, 5));
    panel('osintTopASNs', osintTop(results, r => r.asn, 5));
}

function renderOsintTable(results) {
    const wrap = document.getElementById('osintResultsTable');
    if (!results.length) { wrap.innerHTML = '<div class="text-muted text-sm">No results yet.</div>'; return; }
    const rows = results.map(r => {
        const threat = r.threat_score !== null && r.threat_score !== undefined ? r.threat_score : '—';
        const country = r.geo ? (r.geo.country || '—') : '—';
        const isp = r.geo ? (r.geo.isp || '—') : '—';
        return `<tr>
            <td class="text-sm">${r.type === 'domain' ? '🌐' : '📡'} ${escapeHtml(r.target)}</td>
            <td class="text-sm">${escapeHtml(r.resolved_ip || '—')}</td>
            <td class="text-sm" style="color:${osintClassColor(r.classification)}">${escapeHtml(r.classification)}</td>
            <td class="text-sm">${threat}</td>
            <td class="text-sm">${escapeHtml(country)}</td>
            <td class="text-sm">${escapeHtml(isp)}</td>
            <td class="text-sm">${escapeHtml(r.asn || '—')}</td>
            <td class="text-sm">${new Date(r.timestamp).toLocaleTimeString()}</td>
            <td>${reportBtn('osint', r.target)}</td>
        </tr>`;
    }).join('');
    wrap.innerHTML = `<table><thead><tr>
        <th>Target</th><th>Resolved IP</th><th>Class</th><th>Threat</th><th>Country</th><th>ISP</th><th>ASN</th><th>Time</th><th></th>
    </tr></thead><tbody>${rows}</tbody></table>`;
}

function renderOsintResults(results) {
    const feed = document.getElementById('osintResultsFeed');
    renderOsintAnalytics(results);
    renderOsintTable(results);
    if (osintView === 'table') { return; }
    if (!results.length) {
        feed.innerHTML = '<div class="text-muted text-sm">No results yet — waiting for investigations...</div>';
        return;
    }

    feed.innerHTML = results.map(r => {
        const threatBadge = r.threat_score !== null
            ? (r.threat_score > 50 ? '<span class="badge badge-red">THREAT</span>'
               : r.threat_score > 20 ? '<span class="badge badge-yellow">SUSPICIOUS</span>'
               : '<span class="badge badge-green">CLEAN</span>')
            : '';

        const classColor = r.classification === 'malicious' ? '#f44' :
                          r.classification === 'suspicious' ? '#ff0' :
                          r.classification === 'clean' ? '#0f0' :
                          r.classification === 'identified' ? '#08f' :
                          r.classification === 'located' ? '#8cf' : '#888';

        const geo = r.geo
            ? `${r.geo.city}, ${r.geo.country} | ${r.geo.isp}`
            : 'No geolocation';
        const asn = r.asn ? `ASN: ${r.asn}` : '';
        const rdns = r.reverse_dns ? `rDNS: ${r.reverse_dns}` : '';
        const dnsInfo = r.dns_records
            ? Object.entries(r.dns_records)
                .filter(([_, v]) => v.length > 0)
                .map(([k, v]) => `${k}: ${v.join(', ')}`)
                .join(' | ')
            : '';
        const subs = r.subdomains
            ? `<details><summary class="text-sm text-muted">Subdomains (${escHtml(r.subdomains.length)})</summary><div class="output mt-1" style="max-height:150px;font-size:0.72rem;">${escHtml(r.subdomains.join('\n'))}</div></details>`
            : '';
        const whois = r.whois
            ? `<details><summary class="text-sm text-muted">WHOIS</summary><div class="output mt-1" style="max-height:200px;font-size:0.72rem;">${escHtml(r.whois.substring(0, 1500))}</div></details>`
            : '';
        const notes = r.notes && r.notes.length
            ? `<div class="text-sm text-danger mt-1">⚠ ${escHtml(r.notes.join('; '))}</div>`
            : '';

        return `
            <div style="background:#0a0a0a;border-left:3px solid ${classColor};padding:0.75rem 1rem;margin:0.5rem 0;border-radius:0 4px 4px 0;">
                <div class="flex-row" style="justify-content:space-between;">
                    <div>
                        <strong style="color:${classColor}">${r.type === 'domain' ? '🌐' : '📡'} ${escapeHtml(r.target)}</strong>
                        ${r.resolved_ip ? `<span class="text-sm text-muted ml-2">→ ${escHtml(r.resolved_ip)}</span>` : ''}
                    </div>
                    <div class="flex-row">
                        ${threatBadge}
                        <span class="badge badge-gray" style="font-size:0.65rem;">${escHtml(r.classification.toUpperCase())}</span>
                        <span class="text-sm text-muted">${new Date(r.timestamp).toLocaleTimeString()}</span>
                    </div>
                </div>
                <div class="text-sm mt-1">
                    <div>${escapeHtml(geo)}</div>
                    ${asn ? `<div class="text-muted">${escapeHtml(asn)}</div>` : ''}
                    ${rdns ? `<div class="text-muted">${escapeHtml(rdns)}</div>` : ''}
                    ${dnsInfo ? `<div class="text-muted mt-1"><strong>DNS:</strong> ${escapeHtml(dnsInfo)}</div>` : ''}
                </div>
                ${subs}
                ${whois}
                ${notes}
                <div class="flex-row mt-1">
                    <button onclick="investigateMore(${jsArg(r.target)})" class="text-sm">🔍 Full Investigation</button>
                    <button onclick="createCaseFromOsint(${jsArg(r.target)}, ${jsArg(r.classification)})" class="text-sm">📁 Create Case</button>
                    ${reportBtn('osint', r.target)}
                </div>
            </div>
        `;
    }).join('');
}

function renderOsintQueue(queue) {
    const el = document.getElementById('osintQueueList');
    if (!queue.length) {
        el.innerHTML = '<span class="text-muted text-sm">Queue empty</span>';
        return;
    }
    el.innerHTML = queue.map(q => `
        <div style="padding:0.3rem 0;border-bottom:1px solid #1a1a1a;">
            <span class="text-sm">${q.type === 'domain' ? '🌐' : '📡'} ${escapeHtml(q.target)}</span>
            <span class="text-sm text-muted ml-2">from ${escapeHtml(q.source)}</span>
        </div>
    `).join('');
}

function filterOsint(classification) {
    osintFilter = classification;
    // Update button states
    ['All', 'Malicious', 'Suspicious', 'Clean', 'Identified', 'Located', 'Unknown'].forEach(f => {
        const btn = document.getElementById('osintFilter' + f);
        if (btn) btn.classList.remove('active-btn');
    });
    const suffix = classification.charAt(0).toUpperCase() + classification.slice(1);
    const activeBtn = document.getElementById('osintFilter' + suffix);
    if (activeBtn) activeBtn.classList.add('active-btn');
    fetchOsintResults();
}

async function toggleOsintEngine() {
    try {
        await fetch('/api/osint/auto/toggle', {method: 'POST'});
        fetchOsintLive();
    } catch (e) {
        alert('Error: ' + e);
    }
}

async function clearOsintResults() {
    if (!confirm('Clear all OSINT results?')) return;
    try {
        await fetch('/api/osint/auto/clear', {method: 'POST'});
        fetchOsintResults();
    } catch (e) {
        alert('Error: ' + e);
    }
}

async function manualEnqueue() {
    investigateFull(document.getElementById('manualOsintTarget').value);
}

function investigateMore(target) {
    investigateFull(target);
}

function createCaseFromOsint(target, classification) {
    switchTab('investigations');
    document.getElementById('caseTitle').value = `Investigation: ${target}`;
    document.getElementById('caseSummary').value = `Auto-OSINT classification: ${classification}\nTarget: ${target}`;
}

window.addEventListener('DOMContentLoaded', () => {
    loadStatus();
    startHud();
    startLiveMonitor();
    startTrafficMonitor();
    startOsintMonitor();
});
