/**
 * AgentOps SRE - Incident Correlation Engine Console Module (v0.10.0)
 * Lists deterministic incident clusters, inspects original signals,
 * correlation reasons, evidence references, and temporal deployment associations.
 */

import { fetchJson, escapeHtml, formatTime } from './api.js';

let isLoadingClusters = false;
let isRunningCorrelation = false;
let selectedClusterId = null;
let corrEventSource = null;

function severityClass(severity) {
  const s = String(severity || '').toUpperCase();
  if (s === 'CRITICAL') return 'status-danger';
  if (s === 'ERROR') return 'status-danger';
  if (s === 'WARNING') return 'status-warning';
  return 'status-info';
}

function clusterStatusClass(status) {
  const s = String(status || '').toUpperCase();
  if (s === 'RESOLVED') return 'status-healthy';
  if (s === 'UPDATED') return 'status-warning';
  return 'status-danger';
}

export async function loadIncidentClusters(statusFilter = null, severityFilter = null) {
  if (isLoadingClusters) return;
  isLoadingClusters = true;

  const tbody = document.getElementById('incidentClustersBody');
  const countBadge = document.getElementById('incidentClustersCount');
  const navPill = document.getElementById('incidentClustersPill');

  const params = new URLSearchParams({ limit: '50' });
  const sevEl = document.getElementById('clusterSeverityFilter');
  const statusEl = document.getElementById('clusterStatusFilter');
  const effSeverity = severityFilter ?? (sevEl ? sevEl.value : '');
  const effStatus = statusFilter ?? (statusEl ? statusEl.value : '');
  if (effSeverity) params.set('severity', effSeverity);
  if (effStatus) params.set('status', effStatus);

  try {
    const { ok, data, error } = await fetchJson(`/api/incidents/clusters?${params.toString()}`);
    if (!ok || !data) {
      if (tbody) {
        tbody.innerHTML = `<tr><td colspan="7" class="text-center text-danger py-4">Failed to load incident clusters: ${escapeHtml(error || (data && data.error) || 'API error')}</td></tr>`;
      }
      return;
    }

    const clusters = data.clusters || [];
    if (countBadge) countBadge.textContent = `${clusters.length} cluster${clusters.length === 1 ? '' : 's'}`;
    if (navPill) {
      const openCount = clusters.filter((c) => c.status !== 'RESOLVED').length;
      navPill.textContent = String(openCount);
      navPill.style.display = openCount > 0 ? 'inline-block' : 'none';
    }

    if (!tbody) return;
    if (clusters.length === 0) {
      tbody.innerHTML = `<tr><td colspan="7" class="text-center text-muted py-4">No incident clusters recorded yet. Click <strong>Run Correlation</strong> to collect and correlate signals from Prometheus, Loki, and Kubernetes.</td></tr>`;
      return;
    }

    tbody.innerHTML = clusters.map((c) => {
      const workloads = (c.affected_workloads || []).slice(0, 3).map(escapeHtml).join(', ');
      const extraWl = (c.affected_workloads || []).length > 3 ? ` +${c.affected_workloads.length - 3}` : '';
      const depCount = (c.deployment_associations || []).length;
      const depBadge = depCount > 0
        ? `<span class="badge badge-info" title="Temporally associated deployments (causation not confirmed)">${depCount} deploy${depCount === 1 ? '' : 's'}</span>`
        : `<span class="text-muted text-xs">--</span>`;
      const rowActive = c.incident_id === selectedClusterId ? ' class="queue-row corr-row-selected"' : ' class="queue-row"';

      return `
        <tr${rowActive}>
          <td class="mono font-bold">
            <a href="javascript:void(0)" class="text-accent" onclick="viewIncidentCluster('${escapeHtml(c.incident_id)}')">${escapeHtml(c.incident_id)}</a>
          </td>
          <td><span class="status-pill ${severityClass(c.severity)}">${escapeHtml(c.severity || 'WARNING')}</span></td>
          <td><span class="status-pill ${clusterStatusClass(c.status)}">${escapeHtml(c.status || 'OPEN')}</span></td>
          <td class="mono text-xs">${workloads || '--'}${extraWl}</td>
          <td class="mono">${escapeHtml(c.signal_count ?? 0)}</td>
          <td>${depBadge}</td>
          <td class="text-xs">
            <div>${escapeHtml(formatTime(c.last_seen))}</div>
            <button class="btn-sm btn-secondary mt-1" onclick="viewIncidentCluster('${escapeHtml(c.incident_id)}')">Inspect</button>
          </td>
        </tr>
      `;
    }).join('');
  } catch (err) {
    console.error('Failed to load incident clusters:', err);
    if (tbody) {
      tbody.innerHTML = `<tr><td colspan="7" class="text-center text-danger py-4">Error loading incident clusters: ${escapeHtml(err.message)}</td></tr>`;
    }
  } finally {
    isLoadingClusters = false;
  }
}

export async function runCorrelationNow() {
  if (isRunningCorrelation) return;
  isRunningCorrelation = true;

  const btn = document.getElementById('btnRunCorrelation');
  const feedback = document.getElementById('correlationRunFeedback');
  const nsInput = document.getElementById('correlationNamespaceInput');
  const winInput = document.getElementById('correlationWindowInput');

  if (btn) {
    btn.disabled = true;
    btn.textContent = 'Running...';
  }
  if (feedback) {
    feedback.style.display = 'block';
    feedback.className = 'mt-2 text-xs mono text-muted';
    feedback.textContent = 'Collecting real signals from Prometheus, Loki, and Kubernetes...';
  }

  const body = { collect_live: true };
  if (nsInput && nsInput.value.trim()) {
    body.namespaces = nsInput.value.split(',').map((s) => s.trim()).filter(Boolean);
  }
  if (winInput && winInput.value) {
    body.window_seconds = parseInt(winInput.value, 10);
  }

  try {
    const { ok, status, data, error } = await fetchJson('/api/correlation/run', {
      method: 'POST',
      body: JSON.stringify(body),
    });

    if (!ok || !data) {
      if (feedback) {
        feedback.className = 'mt-2 text-xs mono text-danger';
        feedback.textContent = `Correlation failed [${status}]: ${(data && data.error) || error || 'Unknown error'}`;
      }
      return;
    }

    const srcSummary = (data.source_status || [])
      .map((s) => `${s.source}:${s.available ? `${s.signals_collected} sig` : 'unavailable'}`)
      .join(' | ');

    if (feedback) {
      feedback.className = 'mt-2 text-xs mono text-success';
      feedback.textContent =
        `Run ${data.run_id} done in ${data.duration_ms}ms — ` +
        `${data.clusters_total} cluster(s), ${data.signals_persisted} new / ${data.signals_deduplicated} dedup signal(s) [${srcSummary}]`;
    }

    await loadIncidentClusters();
    if (data.incident_ids && data.incident_ids.length > 0) {
      await viewIncidentCluster(data.incident_ids[0]);
    }
  } catch (err) {
    if (feedback) {
      feedback.className = 'mt-2 text-xs mono text-danger';
      feedback.textContent = `Correlation error: ${err.message}`;
    }
  } finally {
    isRunningCorrelation = false;
    if (btn) {
      btn.disabled = false;
      btn.textContent = 'Run Correlation';
    }
  }
}

export async function viewIncidentCluster(incidentId) {
  if (!incidentId) return;
  selectedClusterId = incidentId;

  const card = document.getElementById('clusterDetailCard');
  const titleEl = document.getElementById('clusterDetailTitle');
  const metaEl = document.getElementById('clusterDetailMeta');
  const reasonsEl = document.getElementById('clusterDetailReasons');
  const depsEl = document.getElementById('clusterDetailDeployments');
  const signalsBody = document.getElementById('clusterDetailSignalsBody');
  const investigateBtn = document.getElementById('btnInvestigateCluster');

  if (card) card.style.display = 'block';
  if (titleEl) titleEl.textContent = `Loading ${incidentId}...`;

  const { ok, data, error } = await fetchJson(`/api/incidents/clusters/${encodeURIComponent(incidentId)}`);
  if (!ok || !data || !data.cluster) {
    if (titleEl) titleEl.textContent = `Failed to load cluster ${incidentId}`;
    if (metaEl) metaEl.textContent = error || (data && data.error) || 'Cluster not found';
    return;
  }

  const c = data.cluster;
  if (titleEl) titleEl.textContent = c.title || c.incident_id;

  if (metaEl) {
    metaEl.innerHTML = `
      <div class="metric-row mt-2">
        <div class="metric-block">
          <span class="metric-label">Incident ID</span>
          <span class="metric-val mono text-xs">${escapeHtml(c.incident_id)}</span>
        </div>
        <div class="metric-block">
          <span class="metric-label">Severity</span>
          <span class="status-pill ${severityClass(c.severity)}">${escapeHtml(c.severity)}</span>
        </div>
        <div class="metric-block">
          <span class="metric-label">Status</span>
          <span class="status-pill ${clusterStatusClass(c.status)}">${escapeHtml(c.status)}</span>
        </div>
        <div class="metric-block">
          <span class="metric-label">Signals</span>
          <span class="metric-val mono">${escapeHtml(c.signal_count)}</span>
        </div>
        <div class="metric-block">
          <span class="metric-label">First Seen</span>
          <span class="metric-val mono text-xs">${escapeHtml(formatTime(c.first_seen))}</span>
        </div>
        <div class="metric-block">
          <span class="metric-label">Last Seen</span>
          <span class="metric-val mono text-xs">${escapeHtml(formatTime(c.last_seen))}</span>
        </div>
      </div>
      <div class="text-xs text-muted mt-2">
        <strong>Affected Workloads:</strong> <span class="mono">${escapeHtml((c.affected_workloads || []).join(', ') || '--')}</span>
        &nbsp;|&nbsp;
        <strong>Affected Services:</strong> <span class="mono">${escapeHtml((c.affected_services || []).join(', ') || '--')}</span>
      </div>
    `;
  }

  if (reasonsEl) {
    const reasons = c.correlation_reasons || [];
    reasonsEl.innerHTML = reasons.length
      ? `<ul class="corr-reasons-list">${reasons.map((r) => `<li>${escapeHtml(r)}</li>`).join('')}</ul>`
      : `<p class="text-muted text-xs">No correlation reasons recorded.</p>`;
  }

  if (depsEl) {
    const deps = c.deployment_associations || [];
    if (deps.length === 0) {
      depsEl.innerHTML = `<p class="text-muted text-xs">No deployment events temporally associated within the correlation window.</p>`;
    } else {
      depsEl.innerHTML = `
        <div class="alert-box alert-info text-xs mb-2">
          Temporal correlation only — deployment proximity does <strong>not</strong> confirm root cause.
        </div>
        <div class="table-responsive">
          <table class="data-table">
            <thead>
              <tr>
                <th>Deployment</th>
                <th>Revision</th>
                <th>Relationship</th>
                <th>Delta (s)</th>
                <th>Image</th>
                <th>Explanation</th>
              </tr>
            </thead>
            <tbody>
              ${deps.map((d) => `
                <tr>
                  <td class="mono text-xs">${escapeHtml(d.deployment_id)}</td>
                  <td class="mono text-xs">${escapeHtml(d.version_or_revision)}</td>
                  <td><span class="badge badge-info">${escapeHtml(d.temporal_relationship)}</span></td>
                  <td class="mono text-xs">${escapeHtml(d.delta_seconds)}</td>
                  <td class="mono text-xs">${escapeHtml(d.image || '--')}</td>
                  <td class="text-xs">${escapeHtml(d.explanation)}</td>
                </tr>
              `).join('')}
            </tbody>
          </table>
        </div>
      `;
    }
  }

  if (signalsBody) {
    const sigs = c.signals || [];
    if (sigs.length === 0) {
      signalsBody.innerHTML = `<tr><td colspan="6" class="text-center text-muted">No original signals attached.</td></tr>`;
    } else {
      signalsBody.innerHTML = sigs.map((s) => {
        const ref = s.evidence_reference || {};
        const refText = `${ref.ref_type || 'ref'}: ${ref.query_or_path || ref.external_id || '--'}`;
        return `
          <tr>
            <td class="mono text-xs">${escapeHtml(s.signal_id)}</td>
            <td><span class="badge badge-sm badge-info">${escapeHtml(s.source)}</span></td>
            <td><span class="status-pill ${severityClass(s.severity)}">${escapeHtml(s.severity)}</span></td>
            <td class="mono text-xs">${escapeHtml(s.namespace)}/${escapeHtml(s.workload)}</td>
            <td class="text-xs">
              <div class="font-bold mono">${escapeHtml(s.signal_type)}</div>
              <div>${escapeHtml(s.description)}</div>
            </td>
            <td class="mono text-xs" title="${escapeHtml(JSON.stringify(ref))}">
              ${escapeHtml(refText)}
              <div class="text-muted">${escapeHtml(formatTime(s.timestamp))}</div>
            </td>
          </tr>
        `;
      }).join('');
    }
  }

  if (investigateBtn && (c.affected_workloads || []).length > 0) {
    const firstWl = c.affected_workloads[0];
    const [ns, wl] = firstWl.includes('/') ? firstWl.split('/', 2) : ['demo', firstWl];
    investigateBtn.style.display = 'inline-block';
    investigateBtn.onclick = () => {
      const nsField = document.getElementById('invNamespaceSelect');
      const wlField = document.getElementById('invWorkloadSelect');
      const descField = document.getElementById('invDescriptionInput');
      if (nsField) {
        if (!Array.from(nsField.options).some((o) => o.value === ns)) {
          const opt = document.createElement('option');
          opt.value = ns;
          opt.textContent = ns;
          nsField.appendChild(opt);
        }
        nsField.value = ns;
      }
      if (wlField) {
        if (!Array.from(wlField.options).some((o) => o.value === wl)) {
          const opt = document.createElement('option');
          opt.value = wl;
          opt.textContent = wl;
          wlField.appendChild(opt);
        }
        wlField.value = wl;
      }
      if (descField) descField.value = `Correlated incident cluster ${c.incident_id}: ${c.title}`;
      if (window.switchSection) window.switchSection('investigation');
    };
  }
}

export function connectCorrelationStream() {
  if (corrEventSource) return;
  try {
    corrEventSource = new EventSource('/api/correlation/stream?max_seconds=300');
    const refresh = () => loadIncidentClusters();
    corrEventSource.addEventListener('cluster_created', refresh);
    corrEventSource.addEventListener('cluster_updated', refresh);
    corrEventSource.addEventListener('correlation_completed', refresh);
    corrEventSource.onerror = () => {
      // Allow clean reconnect only when user revisits tab
      if (corrEventSource) {
        corrEventSource.close();
        corrEventSource = null;
      }
    };
  } catch (e) {
    console.debug('Correlation SSE unavailable:', e);
  }
}
