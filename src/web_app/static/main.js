const tableBody = document.getElementById('tableBody');
const feedView = document.getElementById('feedView');
const consoleLayout = document.getElementById('trafficTable').dataset.layout === 'console';
const viewButtons = [...document.querySelectorAll('[data-view]')];
const viewTitles = {queries: 'Recent queries', alerts: 'Tunnel alerts', observations: 'Behavior observations'};
const formatCount = new Intl.NumberFormat();
const formatTime = new Intl.DateTimeFormat(undefined, {hour: '2-digit', minute: '2-digit', second: '2-digit', hour12: false});
const openRows = new Set();
let renderedFeed;
let latestQueries = [];
let latestAlerts = [];
let latestObservations = [];
let resetVersion = 0;

function element(tag, text, className) {
    const node = document.createElement(tag);
    if (text !== undefined) node.textContent = text;
    if (className) node.className = className;
    return node;
}

function setText(id, text) {
    const node = document.getElementById(id);
    if (node && node.textContent !== String(text)) node.textContent = text;
}

function detailsFor(item) {
    const row = element('tr', undefined, 'pcap-details');
    row.hidden = !openRows.has(item.id);
    const cell = element('td');
    cell.colSpan = 5;
    const panel = element('div', undefined, 'pcap-panel');
    panel.append(element('div', item.observation ? 'Behavior observation evidence' : 'DNS alert evidence', 'pcap-header'));
    const lines = [
        ['Query name', item.domain],
        ['Server', item.server],
        ['Captured', new Date(item.timestamp * 1000).toLocaleString()],
        ['Packet size', item.packet_size === null ? 'Unavailable' : `${item.packet_size} bytes`],
        ['Signals', item.signals.join(', ') || 'None'],
    ];
    if (item.model) {
        lines.push(['Random Forest', item.model.rf_pred ? 'Flagged' : 'No signal']);
        lines.push(['Isolation Forest', item.model.iso_pred ? 'Flagged' : 'No signal']);
        lines.push(['LSTM score', item.model.lstm_prob.toFixed(3)]);
    }
    if (item.evidence) {
        const e = item.evidence;
        lines.push(['Grouping', `${item.group_kind}: ${item.group_value}`]);
        lines.push(['Alert window', `${e.unique_suspicious} distinct suspicious names across ${e.queries} queries in ${e.seconds}s`]);
        lines.push(['Suspicious queries', `${Math.round(e.suspicious_fraction * 100)}% of this window`]);
        const f = e.behavioral_features || {};
        lines.push(['Window context', `${f.unique_name_ratio === undefined ? '—' : `${Math.round(f.unique_name_ratio * 100)}% unique names`}, ${f.qtype_diversity ?? '—'} query types, ${f.query_rate_per_second ?? '—'} queries/s`]);
        lines.push(['Mean label entropy', f.mean_label_entropy ?? '—']);
        if (f.interarrival_cv !== undefined) lines.push(['Interarrival variation (CV)', f.interarrival_cv]);
        if (f.mean_query_size !== undefined) lines.push(['Mean query size', `${f.mean_query_size} bytes`]);
        lines.push(['Feature note', 'Context for review; not standalone detection inputs']);
    }
    if (item.response) {
        lines.push(['DNS response', `RCODE ${item.response.rcode}, ${item.response.answer_count} answers`]);
        lines.push(['Response time', `${item.response.latency_ms} ms`]);
    }
    if (item.observation) {
        const e = item.observation;
        lines.push(['Registered domain', e.domain]);
        lines.push(['Observation window', `${e.new_names} newly seen names out of ${e.distinct_names} distinct names in ${e.seconds / 60} min`]);
        lines.push(['Observation threshold', `${e.threshold} newly seen names`]);
        lines.push(['Baseline', e.baseline_reference === null ? 'Learning (initial threshold)' :
            `${e.baseline_reference} new names at the 90th percentile across ${e.baseline_windows} prior windows`]);
        lines.push(['Current detector', {normal: 'No signal', suspicious: 'Suspicious', alert: 'Tunnel activity'}[item.severity]]);
    }
    const grid = element('dl', undefined, 'pcap-grid');
    for (const [label, value] of lines) {
        const field = element('div', undefined, 'pcap-field');
        field.append(element('dt', label, 'pcap-label'), element('dd', value, 'pcap-value'));
        grid.append(field);
    }
    panel.append(grid);
    if (item.packet_hex) {
        panel.append(element('div', 'Captured bytes (up to 512)', 'pcap-hex-title'),
            element('div', item.packet_hex, 'pcap-hex'));
    }
    cell.append(panel);
    row.append(cell);
    return row;
}

function renderFeed() {
    const view = feedView.value;
    const feed = {queries: latestQueries, alerts: latestAlerts, observations: latestObservations}[view];
    // Rows can gain correlated DNS response details without a new query ID.
    // Include the mutable response state so those updates are rendered promptly.
    const identity = `${feedView.value}:${JSON.stringify(feed.map(item => [item.id, item.response]))}`;
    if (identity === renderedFeed) return;
    renderedFeed = identity;
    setText('feedHeading', viewTitles[view]);
    setText('feedCount', `${formatCount.format(feed.length)} shown`);
    const restoreFocus = tableBody.contains(document.activeElement)
        ? document.activeElement.getAttribute('aria-controls') : null;
    const activeIds = new Set([...latestQueries, ...latestAlerts, ...latestObservations].map(item => item.id));
    for (const id of openRows) {
        if (!activeIds.has(id)) openRows.delete(id);
    }
    const rows = document.createDocumentFragment();
    if (!feed.length) {
        const row = element('tr');
        row.id = 'emptyRow';
        const message = {queries: 'No DNS queries captured yet.', alerts: 'No tunnel alerts yet.',
            observations: 'No behavior observations yet.'}[view];
        const cell = element('td', message, 'empty-cell');
        cell.colSpan = 5;
        row.append(cell);
        rows.append(row);
    }
    for (const item of [...feed].reverse()) {
        const row = element('tr');
        const timeCell = element('td', formatTime.format(item.timestamp * 1000), 'time-cell');
        timeCell.title = new Date(item.timestamp * 1000).toLocaleString();
        const clientCell = element('td', item.client, 'client-cell');
        const domainCell = element('td', item.domain, 'domain-cell');
        const typeCell = element('td', undefined, 'type-cell');
        typeCell.title = item.qtype || 'Unknown';
        typeCell.append(element('span', item.qtype || '—', 'record-type'));
        if (consoleLayout) {
            const meta = element('span', undefined, 'compact-query-meta');
            const type = element('span', item.qtype || '—');
            type.title = 'Record type';
            const time = element('span', timeCell.textContent);
            time.title = timeCell.title;
            const client = element('span', item.client);
            client.title = 'Client';
            meta.append(type, time, client);
            domainCell.append(meta);
        }
        row.append(...(consoleLayout
            ? [domainCell, typeCell, clientCell, timeCell]
            : [timeCell, clientCell, domainCell, typeCell]));
        const verdictCell = element('td');
        if (item.severity === 'normal' && !item.observation) {
            verdictCell.append(element('span', 'No signal', 'badge badge-benign'));
            row.append(verdictCell);
            rows.append(row);
            continue;
        }
        const details = detailsFor(item);
        const label = item.observation ? 'Behavior observation' : item.new_alert ? 'Tunnel alert' :
            item.severity === 'alert' ? 'Ongoing activity' : 'Suspicious';
        const variant = item.observation ? 'badge-observation' : item.severity === 'alert' ? 'badge-malicious' : 'badge-warning';
        const badge = element('button', label, `badge ${variant}`);
        badge.type = 'button';
        details.id = `details-${item.id}`;
        badge.setAttribute('aria-controls', details.id);
        badge.setAttribute('aria-expanded', String(!details.hidden));
        badge.addEventListener('click', () => {
            details.hidden = !details.hidden;
            if (details.hidden) openRows.delete(item.id);
            else openRows.add(item.id);
            badge.setAttribute('aria-expanded', String(!details.hidden));
        });
        verdictCell.append(badge);
        row.append(verdictCell);
        rows.append(row, details);
    }
    tableBody.replaceChildren(rows);
    if (restoreFocus) {
        const previous = [...tableBody.querySelectorAll('button')].find(node =>
            node.getAttribute('aria-controls') === restoreFocus);
        previous?.focus({preventScroll: true});
    }
}

function updateViewControls() {
    for (const button of viewButtons) {
        button.setAttribute('aria-pressed', String(button.dataset.view === feedView.value));
    }
    const reset = document.getElementById('resetBtn');
    reset.disabled = feedView.value !== 'queries';
    if (consoleLayout) reset.hidden = reset.disabled;
}

function lastTraffic(status) {
    const timestamp = status.last_packet ?? status.last_query;
    if (timestamp === null) return 'No traffic seen';
    if (status.source.startsWith('Replay:')) return `Recorded at ${formatTime.format(timestamp * 1000)}`;
    const age = Math.max(0, Math.floor(status.now - timestamp));
    if (age < 2) return 'Last traffic just now';
    const duration = age < 60 ? `${age}s` : age < 3600 ? `${Math.floor(age / 60)}m` : `${Math.floor(age / 3600)}h`;
    return `Last traffic ${duration} ago`;
}

function displayInterface(value) {
    const label = (value || '').replace(/[\u200e\u200f]/g, '').trim();
    return /^(?:\\Device\\|NPF_|[{][\da-f-]{36}[}])/i.test(label) ? '' : label;
}

function renderStatus(status) {
    const seen = lastTraffic(status);
    const adapter = displayInterface(status.interface);
    setText('captureSource', status.source);
    setText('captureInterface', adapter);
    setText('captureAge', seen);
    setText('queryCount', formatCount.format(status.queries));
    setText('alertCount', formatCount.format(status.alerts));
    document.getElementById('alertCount')?.classList.toggle('has-alerts', status.alerts > 0);
    setText('observationCount', status.observe_behavior ? formatCount.format(status.observations) : 'Off');
    setText('observationSummary', status.observe_behavior
        ? `${formatCount.format(status.observation_queries)} queries profiled` : '');
    setText('processingTime', status.processing_ms === null ? '—' : `${status.processing_ms} ms`);
    const health = document.getElementById('captureStatus');
    health.dataset.state = status.capture;
    const stateLabel = {listening: 'Capture listening', replaying: 'Replaying', 'replay complete': 'Replay complete',
        failed: 'Capture failed', starting: 'Starting capture', not_started: 'Waiting for capture', stopped: 'Capture stopped'};
    setText('captureStatus', consoleLayout ? (stateLabel[status.capture] || status.capture)
        : [`Capture: ${status.capture}`, adapter, seen].filter(Boolean).join(' · '));
    const metrics = consoleLayout ? [] : [`${status.queries} queries`, `${status.alerts} alerts`];
    if (!consoleLayout && status.processing_ms !== null) metrics.push(`Last processing delay ${status.processing_ms} ms`);
    if (status.queue_depth) metrics.push(`${status.queue_depth} queued`);
    if (status.responses) metrics.push(`${status.correlated_responses}/${status.responses} responses correlated`);
    if (status.pending_transactions) metrics.push(`${status.pending_transactions} DNS requests awaiting responses`);
    if (status.last_response_ms !== null) metrics.push(`Last DNS response ${status.last_response_ms} ms`);
    if (status.dns_retransmissions) metrics.push(`${status.dns_retransmissions} DNS retransmissions`);
    if (status.expired_transactions || status.evicted_transactions) {
        metrics.push(`DNS correlation expired ${status.expired_transactions} · evicted ${status.evicted_transactions}`);
    }
    if (status.dropped) metrics.push(`${status.dropped} dropped`);
    if (status.evicted_groups) metrics.push(`${status.evicted_groups} groups evicted`);
    if (status.late_queries) metrics.push(`${status.late_queries} out-of-order queries`);
    if (status.truncated_windows) metrics.push(`${status.truncated_windows} window events evicted`);
    const option = feedView.querySelector('option[value="observations"]');
    option.hidden = option.disabled = !status.observe_behavior;
    const observationButton = viewButtons.find(button => button.dataset.view === 'observations');
    if (observationButton) observationButton.hidden = option.disabled;
    if (option.disabled && feedView.value === 'observations') {
        feedView.value = 'queries';
    }
    updateViewControls();
    if (status.observe_behavior) {
        if (!consoleLayout) metrics.push(`${status.observations} behavior observations · ${status.observation_queries} queries profiled`);
        if (status.observation_group_evictions || status.observation_name_evictions) {
            metrics.push(`Observation history evicted: ${status.observation_group_evictions} groups, ${status.observation_name_evictions} names`);
        }
    }
    metrics.push(status.models ? 'ML models loaded' : status.model_status === 'failed_rules_only'
        ? 'ML unavailable · rules only' : 'Rules only');
    setText('captureMetrics', metrics.join(' · '));
    setText('captureError', status.last_error ?? '');
}

async function poll() {
    const version = resetVersion;
    try {
        const responses = await Promise.all(['/api/status', '/api/live_traffic', '/api/alerts', '/api/observations'].map(url => fetch(url)));
        if (responses.some(response => !response.ok)) throw new Error('Dashboard API unavailable');
        const [status, traffic, alerts, observations] = await Promise.all(responses.map(response => response.json()));
        if (version === resetVersion) {
            latestQueries = traffic;
            latestAlerts = alerts;
            latestObservations = observations;
            renderStatus(status);
            renderFeed();
        }
    } catch (error) {
        const health = document.getElementById('captureStatus');
        health.dataset.state = 'disconnected';
        health.textContent = 'Dashboard disconnected';
        setText('captureAge', '');
        setText('captureError', error.message);
    } finally {
        setTimeout(poll, 2000);
    }
}

document.getElementById('resetBtn').addEventListener('click', async () => {
    try {
        const response = await fetch('/api/reset', { method: 'POST' });
        if (!response.ok) throw new Error('Could not clear the feed');
        resetVersion += 1;
        latestQueries = [];
        renderFeed();
    } catch (error) {
        document.getElementById('captureError').textContent = error.message;
    }
});
function changeView() {
    updateViewControls();
    renderFeed();
}
feedView.addEventListener('change', changeView);
for (const button of viewButtons) {
    button.addEventListener('click', () => {
        feedView.value = button.dataset.view;
        changeView();
    });
}
poll();
