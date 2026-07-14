'use strict';

const $ = (sel) => document.querySelector(sel);
let currentHealth = null;

// ---------- Engine health ---------------------------------------------------

async function loadHealth() {
  const meta = $('#engine-meta');
  try {
    const res = await fetch('/api/health');
    const data = await res.json();
    currentHealth = data;
    if (data.yara_compiled) {
      const depth = data.capabilities?.archive_policy?.max_depth ?? 0;
      const clamav = (data.capabilities?.engine_adapters || []).find(e => e.name === 'ClamAV');
      const avState = clamav?.available ? 'ClamAV ready' : 'ClamAV unavailable';
      const ember = (data.capabilities?.model_adapters || []).find(e => e.kind === 'machine_learning');
      const mlState = ember?.available ? 'EMBER2024 ready' : 'ML unavailable';
      meta.innerHTML = `<span class="dot dot-ok"></span>
        <span>v${escapeHtml(data.capabilities?.engine_version || '?')} · ${Number(data.threat_feed_size || 0).toLocaleString()} known-malware hashes (MalwareBazaar) · ${avState} · ${mlState}</span>`;
    } else {
      meta.innerHTML = `<span class="dot dot-err"></span>
        <span>${data.hash_db_size} hashes · ${data.reputation_db_size || 0} benign refs · YARA error</span>`;
    }
  } catch (e) {
    meta.innerHTML = `<span class="dot dot-err"></span><span>Engine offline</span>`;
  }
}
loadHealth();

// ---------- Drag & drop -----------------------------------------------------

const dropzone = $('#dropzone');
const fileInput = $('#file-input');
const demoButtons = $('#demo-buttons');

dropzone.addEventListener('dragover', (e) => {
  e.preventDefault();
  dropzone.classList.add('dragover');
});
dropzone.addEventListener('dragleave', () => dropzone.classList.remove('dragover'));
dropzone.addEventListener('drop', (e) => {
  e.preventDefault();
  dropzone.classList.remove('dragover');
  if (e.dataTransfer.files.length > 0) startScan(e.dataTransfer.files[0]);
});
fileInput.addEventListener('change', () => {
  if (fileInput.files.length > 0) startScan(fileInput.files[0]);
});
demoButtons.addEventListener('click', async (e) => {
  const btn = e.target.closest('.demo-btn');
  if (!btn) return;
  await startDemoScan(btn.dataset.sample);
});

// ---------- Scan flow -------------------------------------------------------

let lastReport = null;
let lastReportFormat = 'json';

async function startScan(file) {
  hideError();
  $('#hero').classList.add('hidden');
  $('#result').classList.add('hidden');
  $('#scanning').classList.remove('hidden');
  $('#scanning-name').textContent = file.name;

  const fd = new FormData();
  fd.append('file', file);

  try {
    const res = await fetch('/api/scan', {
      method: 'POST', body: fd,
    });
    if (!res.ok) {
      const err = await res.json().catch(() => ({ detail: res.statusText }));
      throw new Error(err.detail || `HTTP ${res.status}`);
    }
    const data = await res.json();
    delete data.external_reputation;
    lastReport = data;
    lastReportFormat = 'json';
    renderResult(data);
  } catch (e) {
    showError(e.message || 'Scan failed');
    $('#scanning').classList.add('hidden');
    $('#hero').classList.remove('hidden');
  }
}

async function startDemoScan(sampleId) {
  hideError();
  $('#hero').classList.add('hidden');
  $('#result').classList.add('hidden');
  $('#scanning').classList.remove('hidden');
  $('#scanning-name').textContent = sampleId;
  try {
    const res = await fetch(`/api/demo-samples/${encodeURIComponent(sampleId)}/scan`, { method: 'POST' });
    if (!res.ok) {
      const err = await res.json().catch(() => ({ detail: res.statusText }));
      throw new Error(err.detail || `HTTP ${res.status}`);
    }
    const data = await res.json();
    delete data.external_reputation;
    lastReport = data;
    lastReportFormat = 'json';
    renderResult(data);
  } catch (e) {
    showError(e.message || 'Demo scan failed');
    $('#scanning').classList.add('hidden');
    $('#hero').classList.remove('hidden');
  }
}

$('#rescan-btn').addEventListener('click', () => {
  fileInput.value = '';
  $('#result').classList.add('hidden');
  $('#hero').classList.remove('hidden');
});

$('#download-btn').addEventListener('click', () => {
  if (!lastReport) return;
  downloadText(JSON.stringify(lastReport, null, 2), `sentinel-${safeName(lastReport.file?.name || 'report')}.json`, 'application/json');
});
$('#download-md-btn').addEventListener('click', () => {
  if (!lastReport) return;
  downloadReport('markdown');
});
$('#download-html-btn').addEventListener('click', () => {
  if (!lastReport) return;
  downloadReport('html');
});

// ---------- Tabs ------------------------------------------------------------

$('#tabs').addEventListener('click', (e) => {
  if (!e.target.matches('.tab')) return;
  document.querySelectorAll('.tab').forEach(t => t.classList.remove('active'));
  document.querySelectorAll('.tab-panel').forEach(t => t.classList.remove('active'));
  e.target.classList.add('active');
  document.querySelector(`.tab-panel[data-panel="${e.target.dataset.tab}"]`)
          .classList.add('active');
});

$('#detection-filters').addEventListener('click', (e) => {
  const button = e.target.closest('.filter-btn');
  if (!button) return;
  document.querySelectorAll('.filter-btn').forEach(b => b.classList.remove('active'));
  button.classList.add('active');
  const filter = button.dataset.filter;
  document.querySelectorAll('#detections-tbody tr').forEach(row => {
    const show = filter === 'all' ||
      (filter === 'flagged' && row.dataset.flagged === 'true') ||
      (filter === 'other' && row.dataset.flagged !== 'true');
    row.classList.toggle('hidden', !show);
  });
});

// ---------- Render ----------------------------------------------------------

function renderResult(r) {
  $('#scanning').classList.add('hidden');
  $('#result').classList.remove('hidden');

  // Verdict + gauge
  const verdictCard = $('#verdict-card');
  verdictCard.classList.remove('v-clean','v-low','v-suspicious','v-likely','v-malicious');
  verdictCard.classList.add(`v-${r.verdict_key}`);
  $('#verdict-pill').textContent = r.verdict;
  $('#result-name').textContent = r.file.name;
  $('#verdict-meta').innerHTML = [
    `<span>📄 ${escapeHtml(r.file.size_human)}</span>`,
    `<span>⚙️ ${escapeHtml(r.pe.is_pe ? r.pe.headers.machine : 'Not a PE file')}</span>`,
    `<span>⏱️ ${r.duration_ms} ms</span>`,
    `<span>Confidence: ${escapeHtml(r.confidence || 'low')}</span>`,
    r.pe.packer ? `<span>📦 Packed: ${escapeHtml(r.pe.packer)}</span>` : '',
    r.container?.is_archive ? `<span>🗂️ ${r.container.scanned_members} archive members</span>` : '',
  ].filter(Boolean).join('');
  $('#summary-headline').textContent = r.summary?.headline || r.verdict;
  $('#summary-text').textContent = r.summary?.text || 'No summary available.';

  // Gauge animation
  const fill = $('#gauge-fill');
  const circumference = 326.7;
  fill.style.strokeDashoffset = circumference;
  $('#gauge-score').textContent = '0';
  // Animate after a tick so the transition fires.
  requestAnimationFrame(() => {
    setTimeout(() => {
      fill.style.strokeDashoffset = circumference * (1 - r.score / 100);
      animateNumber($('#gauge-score'), 0, r.score, 900);
    }, 60);
  });

  renderFactors(r.factors);
  renderDetections(r);
  renderSummary(r);
  renderFile(r);
  renderHashes(r);
  renderPE(r);
  renderImports(r);
  renderYara(r.yara);
  renderIOCs(r);
  renderSignature(r.signature);
  renderReputation(r.reputation, r.baseline, r.threat_intel);
  renderContainer(r.container);
  $('#raw-json').textContent = JSON.stringify(r, null, 2);

  // Reset to the detection table.
  document.querySelectorAll('.tab').forEach(t => t.classList.remove('active'));
  document.querySelectorAll('.tab-panel').forEach(t => t.classList.remove('active'));
  document.querySelector('.tab[data-tab="detections"]').classList.add('active');
  document.querySelector('.tab-panel[data-panel="detections"]').classList.add('active');
}

function renderDetections(r) {
  const report = r.multi_engine || {};
  const stats = report.stats || {};
  const modules = report.modules || [];
  const flagged = Number(stats.flagged || 0);
  const available = Number(stats.available || 0);
  $('#flagged-count').textContent = flagged;
  $('#available-count').textContent = available;
  $('#module-breakdown').innerHTML = [
    stats.malicious ? `<span class="mini-stat mini-malicious">${stats.malicious} malicious</span>` : '',
    stats.suspicious ? `<span class="mini-stat mini-suspicious">${stats.suspicious} suspicious</span>` : '',
    `<span class="mini-stat">${stats.undetected || 0} undetected</span>`,
    stats.unavailable ? `<span class="mini-stat">${stats.unavailable} unavailable</span>` : '',
  ].filter(Boolean).join('');
  $('#detection-title').textContent = report.summary || `${flagged}/${available} available modules flagged this file`;
  $('#analysis-disclaimer').textContent = report.disclaimer ||
    'Analysis modules are correlated signals, not independent antivirus vendors. No detection is not proof that a file is safe.';

  const labels = {
    independent_antivirus: 'Independent antivirus',
    machine_learning: 'Machine learning',
    threat_intelligence: 'Threat intelligence',
    exact_hash: 'Exact hash',
    rule_engine: 'Rule engine',
    static_analysis: 'Static analysis',
    container_analysis: 'Container analysis',
    reputation: 'Reputation',
  };
  const resultLabels = {
    malicious: 'Malicious', suspicious: 'Suspicious', undetected: 'No detection',
    trusted: 'Trusted match', unavailable: 'Unavailable', error: 'Error',
    not_applicable: 'Not applicable', not_analyzed: 'Not analyzed',
  };
  const tbody = $('#detections-tbody');
  tbody.innerHTML = modules.length ? modules.map(module => `
    <tr data-flagged="${module.flagged ? 'true' : 'false'}">
      <td>
        <div class="module-name">${escapeHtml(module.name || module.id || 'Module')}</div>
        <div class="module-version">${escapeHtml(module.version || module.status || '')}</div>
      </td>
      <td>${escapeHtml(labels[module.kind] || module.kind || 'Analysis')}</td>
      <td>
        <span class="result-badge result-${escapeAttr(module.result || 'undetected')}">
          ${escapeHtml(resultLabels[module.result] || module.result || 'Unknown')}
        </span>
        <div class="detection-name">${escapeHtml(module.detection || '')}</div>
      </td>
      <td>${escapeHtml(module.evidence || '—')}</td>
    </tr>`).join('') : '<tr><td colspan="4">No standardized module results are available.</td></tr>';

  document.querySelectorAll('.filter-btn').forEach(b => b.classList.remove('active'));
  document.querySelector('.filter-btn[data-filter="all"]').classList.add('active');
}

function renderFactors(factors) {
  const root = $('#factors-list');
  if (!factors || factors.length === 0) {
    root.innerHTML = '<div class="empty-hint">No configured detector matched. This is not proof that the file is safe.</div>';
    return;
  }
  root.innerHTML = factors.map(f => `
    <div class="factor">
      <span class="factor-cat cat-${escapeAttr(f.category.split(' ')[0])}">${escapeHtml(f.category)}</span>
      <div>
        <div class="factor-label">${escapeHtml(f.label)}</div>
        <div class="factor-detail">${escapeHtml(f.detail || '')}</div>
      </div>
      <span class="factor-weight">+${f.weight}</span>
    </div>`).join('');
}

function renderSummary(r) {
  const threatMeta = currentHealth?.capabilities?.threat_intelligence || {};
  const clamav = (currentHealth?.capabilities?.engine_adapters || []).find(e => e.name === 'ClamAV');
  $('#summary-kv').innerHTML = kvHtml({
    'Verdict': r.verdict,
    'Score band': r.score >= 90 ? 'Malicious' : r.score >= 70 ? 'Likely' : r.score >= 45 ? 'Suspicious' : r.score >= 20 ? 'Low' : 'No detection',
    'Threat intelligence': r.threat_intel?.provider ? `${r.threat_intel.provider} exact hash` : 'No exact feed match',
    'Threat feed updated': threatMeta.last_updated || 'Unknown',
    'Independent AV': clamav?.available ? `ClamAV · ${clamav.version || 'ready'}` : 'ClamAV unavailable',
    'Attack behaviors': (r.attack_behaviors || []).join(', ') || '—',
    'Baseline': r.baseline?.kind || 'none',
    'Engine': `${r.provenance?.engine || 'Sentinel'} ${r.provenance?.engine_version || ''}`.trim(),
    'Report schema': r.provenance?.report_schema_version || '—',
  });
}

function renderFile(r) {
  const root = $('#file-kv');
  root.innerHTML = kvHtml({
    'Name': r.file.name,
    'Size': r.file.size_human,
    'Magic': r.file.magic.toUpperCase(),
    'MIME': r.file.mime,
    'PE detected': r.pe.is_pe ? 'Yes' : 'No',
    'Imphash': r.pe.imphash || '—',
  });
}

function renderHashes(r) {
  $('#hash-kv').innerHTML = kvHtml({
    'MD5': r.hashes.md5,
    'SHA1': r.hashes.sha1,
    'SHA256': r.hashes.sha256,
  });
}

function renderPE(r) {
  if (!r.pe.is_pe) {
    $('#pe-headers').innerHTML = `<div class="empty-hint">${escapeHtml(r.pe.error || 'Not a PE file.')}</div>`;
    $('#sections-tbody').innerHTML = '';
    $('#anomalies').innerHTML = '<div class="empty-hint">N/A</div>';
    return;
  }
  const h = r.pe.headers;
  $('#pe-headers').innerHTML = kvHtml({
    'Machine': h.machine,
    'Subsystem': h.subsystem,
    'Compile time': h.compile_time_iso || '—',
    'Image base': h.image_base,
    'Entry point': h.entry_point,
    'Entry section': r.pe.entry_point_section || '—',
    'Linker version': h.linker_version,
    'Image size': formatBytes(h.size_of_image),
    'Code size': formatBytes(h.size_of_code),
    '.NET assembly': h.is_dotnet ? 'Yes' : 'No',
    'Type': h.dll ? 'DLL' : 'Executable',
    'Packer': r.pe.packer || '—',
    'TLS callbacks': r.pe.tls_callbacks.length || '—',
    'Checksum valid': r.pe.checksum?.valid === true ? 'Yes' : r.pe.checksum?.valid === false ? 'No' : 'Unknown',
  });

  // Sections
  const tbody = $('#sections-tbody');
  if (r.pe.sections.length === 0) {
    tbody.innerHTML = '<tr><td colspan="6">No sections.</td></tr>';
  } else {
    tbody.innerHTML = r.pe.sections.map(s => {
      const pct = Math.min(100, (s.entropy / 8) * 100);
      const flags = [
        s.readable   ? '<span class="flag-tag r">R</span>' : '',
        s.writable   ? '<span class="flag-tag w">W</span>' : '',
        s.executable ? '<span class="flag-tag x">X</span>' : '',
      ].join('');
      return `
        <tr>
          <td>${escapeHtml(s.name)}</td>
          <td>${escapeHtml(s.virtual_address)}</td>
          <td>${formatBytes(s.virtual_size)}</td>
          <td>${formatBytes(s.raw_size)}</td>
          <td>${s.entropy}<span class="entropy-bar"><span style="width:${pct}%"></span></span></td>
          <td>${flags}<span class="flag-tag">${escapeHtml(s.risk || 'low')}</span></td>
        </tr>`;
    }).join('');
  }

  // Anomalies
  const an = $('#anomalies');
  if (r.pe.anomalies.length === 0) {
    an.innerHTML = '<div class="empty-hint">No structural anomalies detected.</div>';
  } else {
    an.innerHTML = r.pe.anomalies.map(a => `
      <div class="anomaly sev-${escapeAttr(a.severity)}">
        <div class="anomaly-bar"></div>
        <div>
          <div class="anomaly-label">${escapeHtml(a.label)}</div>
          <div class="anomaly-detail">${escapeHtml(a.detail || '')}</div>
        </div>
      </div>`).join('');
  }
}

const API_GROUP_LABELS = {
  code_injection: 'Code injection',
  process_manipulation: 'Process manipulation',
  persistence: 'Persistence',
  anti_analysis: 'Anti-debug / anti-VM',
  network: 'Network / C2',
  credential_theft: 'Credential theft',
  crypto: 'Cryptography',
  dynamic_loading: 'Dynamic resolution',
  filesystem: 'Filesystem',
};

function renderImports(r) {
  const groupRoot = $('#api-groups');
  const groups = r.pe.suspicious_apis || {};
  const keys = Object.keys(groups);
  if (keys.length === 0) {
    groupRoot.innerHTML = '<div class="empty-hint">No APIs from the suspicious-API watchlist were imported.</div>';
  } else {
    groupRoot.innerHTML = keys.map(k => `
      <div class="api-group">
        <div class="api-group-title">
          ${escapeHtml(API_GROUP_LABELS[k] || k)}
          <small>${groups[k].length} APIs</small>
        </div>
        <div class="api-list">
          ${groups[k].map(a => `<span class="api-chip">${escapeHtml(a)}</span>`).join('')}
        </div>
      </div>`).join('');
  }

  // Full imports list (collapsible)
  const list = $('#imports-list');
  const imports = r.pe.imports || [];
  if (imports.length === 0) {
    list.innerHTML = '<div class="empty-hint">No imports found (statically linked or non-PE).</div>';
  } else {
    list.innerHTML = imports.map(imp => `
      <div class="import-entry">
        <div class="import-dll">
          <span>${escapeHtml(imp.dll || '?')}</span>
          <small>${imp.functions.length} functions ▾</small>
        </div>
        <div class="import-funcs">
          ${imp.functions.map(f => `<span class="api-chip">${escapeHtml(f)}</span>`).join('')}
        </div>
      </div>`).join('');
    list.querySelectorAll('.import-dll').forEach(el => {
      el.addEventListener('click', () => el.parentElement.classList.toggle('open'));
    });
  }
}

function renderYara(matches) {
  const root = $('#yara-list');
  if (!matches || matches.length === 0) {
    root.innerHTML = '<div class="yara-empty">No YARA rules matched.</div>';
    return;
  }
  root.innerHTML = matches.map(m => {
    const meta = m.meta || {};
    const metaTags = [];
    if (meta.severity) metaTags.push(`severity: ${meta.severity}`);
    if (meta.score)    metaTags.push(`score: ${meta.score}`);
    if (m.tags && m.tags.length) metaTags.push(`tags: ${m.tags.join(',')}`);
    const stringIds = (m.matched_strings || []).map(s => `<span class="api-chip">${escapeHtml(s)}</span>`).join('');
    return `
      <div class="yara-card">
        <div class="yara-rule">${escapeHtml(m.rule)}</div>
        <div class="yara-meta">${metaTags.map(t => `<span>${escapeHtml(t)}</span>`).join('')}</div>
        <div class="yara-desc">${escapeHtml(meta.description || '')}</div>
        ${stringIds ? `<div class="api-list" style="margin-top:10px">${stringIds}</div>` : ''}
      </div>`;
  }).join('');
}

function renderSignature(signature) {
  const root = $('#signature-kv');
  if (!signature || !signature.present) {
    root.innerHTML = '<div class="empty-hint">No Authenticode certificate table present.</div>';
    return;
  }
  const cert = (signature.certificates && signature.certificates[0]) || {};
  root.innerHTML = kvHtml({
    'Status': signature.status || 'present_unverified',
    'Subjects': (signature.signer_subjects || []).join(' | ') || '—',
    'Issuer': (signature.issuer_subjects || []).join(' | ') || '—',
    'Cert count': (signature.certificates || []).length,
    'Fingerprint': cert.fingerprint_sha256 || '—',
  });
}

function renderReputation(reputation, baseline, threatIntel) {
  const root = $('#reputation-kv');
  if (threatIntel && threatIntel.known_malicious) {
    root.innerHTML = kvHtml({
      'Threat provider': threatIntel.provider || 'Threat feed',
      'Classification': 'Known malicious hash',
      'Exact match': `${threatIntel.matched_algorithm || 'sha256'}:${(threatIntel.matched_hash || '').slice(0, 16)}…`,
      'Source': threatIntel.source || 'offline feed',
    });
    return;
  }
  if (!reputation || Object.keys(reputation).length === 0) {
    root.innerHTML = '<div class="empty-hint">No exact benign corpus match.</div>';
    return;
  }
  root.innerHTML = kvHtml({
    'Family': reputation.family || '—',
    'Match': `${reputation.matched_algorithm || 'hash'}:${(reputation.matched_hash || '').slice(0, 16)}…`,
    'Source': reputation.source || '—',
    'Baseline cap': baseline?.cap ?? '—',
  });
}

function renderIOCs(r) {
  const flags = $('#ioc-flags');
  if (!r.iocs.behavior_flags.length) {
    flags.innerHTML = '<div class="empty-hint">No behaviour flags raised.</div>';
  } else {
    flags.innerHTML = r.iocs.behavior_flags.map(f =>
      `<div class="ioc-flag">${escapeHtml(f)}</div>`).join('');
  }

  const urls = $('#ioc-urls');
  urls.innerHTML = r.iocs.urls.length
    ? r.iocs.urls.map(u => `<span>${escapeHtml(u)}</span>`).join('')
    : '<div class="empty-hint">None found.</div>';

  const ips = $('#ioc-ips');
  ips.innerHTML = r.iocs.ipv4.length
    ? r.iocs.ipv4.map(u => `<span>${escapeHtml(u)}</span>`).join('')
    : '<div class="empty-hint">None found.</div>';

  const domains = $('#ioc-domains');
  domains.innerHTML = r.iocs.domains?.length
    ? r.iocs.domains.map(u => `<span>${escapeHtml(u)}</span>`).join('')
    : '<div class="empty-hint">None found.</div>';

  const emails = $('#ioc-emails');
  emails.innerHTML = r.iocs.emails?.length
    ? r.iocs.emails.map(u => `<span>${escapeHtml(u)}</span>`).join('')
    : '<div class="empty-hint">None found.</div>';

  const registry = $('#ioc-registry');
  registry.innerHTML = r.iocs.registry_keys?.length
    ? r.iocs.registry_keys.map(u => `<span>${escapeHtml(u)}</span>`).join('')
    : '<div class="empty-hint">None found.</div>';

  const paths = $('#ioc-paths');
  const pathBits = [
    ...(r.iocs.windows_paths || []),
    ...(r.iocs.mutexes || []),
  ];
  paths.innerHTML = pathBits.length
    ? pathBits.map(u => `<span>${escapeHtml(u)}</span>`).join('')
    : '<div class="empty-hint">None found.</div>';

  $('#strings-count').textContent = r.iocs.string_count;
  $('#strings-pre').textContent = (r.iocs.string_sample || []).join('\n');
}

function renderContainer(container) {
  const tab = $('#archive-tab');
  const panel = $('#archive-panel');
  if (!container || !container.is_archive) {
    tab.classList.add('hidden');
    panel.classList.add('hidden');
    return;
  }
  tab.classList.remove('hidden');
  panel.classList.remove('hidden');

  const policy = container.policy || {};
  $('#container-kv').innerHTML = kvHtml({
    'Format': String(container.format || 'unknown').toUpperCase(),
    'Members': `${container.scanned_members || 0} scanned / ${container.declared_members || 0} declared`,
    'Skipped': container.skipped_members || 0,
    'Extracted': formatBytes(container.total_extracted_bytes || 0),
    'Max depth': policy.max_depth ?? '—',
    'Member limit': policy.max_members ?? '—',
    'Size budget': formatBytes(policy.max_total_extracted_bytes),
    'Ratio limit': policy.max_compression_ratio ? `${policy.max_compression_ratio}:1` : '—',
    'ML scan budget': policy.max_ml_scans ?? '—',
  });

  const children = container.children || [];
  $('#archive-tree').innerHTML = children.length
    ? children.map(child => archiveNode(child, 0)).join('')
    : '<div class="empty-hint">No archive members were eligible for scanning.</div>';
  const warnings = collectArchiveWarnings(container);
  $('#archive-warnings').innerHTML = warnings.length
    ? warnings.map(w => `<div class="archive-warning">${escapeHtml(w)}</div>`).join('')
    : '<div class="archive-safe">All inspected members stayed within the configured safety policy.</div>';
}

function archiveNode(child, depth) {
  const member = child.archive_member || {};
  const nested = child.container?.children || [];
  const details = [
    formatBytes(member.uncompressed_size ?? child.file?.size),
    member.compressed_size !== undefined ? `${member.compression_ratio || 0}:1 ratio` : '',
    child.hash_match ? `hash: ${child.hash_match.family || 'known-bad'}` : '',
    child.yara?.length ? `${child.yara.length} YARA hit(s)` : '',
  ].filter(Boolean).join(' · ');
  return `<div class="archive-node depth-${Math.min(depth, 3)}">
    <div class="archive-node-head">
      <div>
        <div class="archive-node-name">${escapeHtml(child.file?.name || 'member')}</div>
        <div class="archive-node-detail">${escapeHtml(details || 'Scanned')}</div>
      </div>
      <div class="archive-node-verdict v-${escapeAttr(child.verdict_key || 'clean')}">
        ${escapeHtml(child.verdict || 'Unknown')} · ${Number(child.score || 0)}/100
      </div>
    </div>
    ${nested.length ? `<div class="archive-children">${nested.map(n => archiveNode(n, depth + 1)).join('')}</div>` : ''}
  </div>`;
}

function collectArchiveWarnings(container, prefix = '') {
  const own = (container?.warnings || []).map(w => `${prefix}${w}`);
  for (const child of container?.children || []) {
    if (child.container?.is_archive) {
      own.push(...collectArchiveWarnings(child.container, `${child.file?.name || 'member'}: `));
    }
  }
  return own;
}

// ---------- Helpers ---------------------------------------------------------

function kvHtml(obj) {
  return Object.entries(obj).map(([k, v]) =>
    `<div>${escapeHtml(k)}</div><div>${escapeHtml(String(v ?? '—'))}</div>`).join('');
}

function formatBytes(n) {
  if (n === undefined || n === null) return '—';
  if (n < 1024) return `${n} B`;
  const u = ['KB','MB','GB'];
  let i = -1;
  do { n /= 1024; i++; } while (n >= 1024 && i < u.length - 1);
  return `${n.toFixed(1)} ${u[i]}`;
}

function safeName(name) {
  return String(name ?? 'report').replace(/[^a-z0-9._-]/gi, '_');
}

function downloadText(text, filename, mime) {
  const blob = new Blob([text], { type: mime });
  const url = URL.createObjectURL(blob);
  const a = document.createElement('a');
  a.href = url;
  a.download = filename;
  a.click();
  URL.revokeObjectURL(url);
}

function downloadReport(format) {
  if (!lastReport) return;
  const safe = safeName(lastReport.file?.name || 'report');
  if (format === 'markdown') {
    const text = buildMarkdown(lastReport);
    downloadText(text, `sentinel-${safe}.md`, 'text/markdown');
  } else if (format === 'html') {
    const text = buildHtml(lastReport);
    downloadText(text, `sentinel-${safe}.html`, 'text/html');
  }
}

function buildMarkdown(r) {
  return [
    '# Sentinel report',
    '',
    `- File: \`${r.file.name}\``,
    `- Verdict: **${r.verdict}**`,
    `- Score: \`${r.score}/100\``,
    `- Confidence: \`${r.confidence || 'low'}\``,
    '',
    '## Summary',
    r.summary?.text || 'No summary available.',
    '',
    '## Analysis modules',
    r.multi_engine?.summary || 'No standardized module results available.',
    ...(r.multi_engine?.modules || []).map(m =>
      `- ${m.name || m.id}: ${m.result || m.status} — ${m.detection || ''} (${m.evidence || ''})`),
    '',
    `_${r.multi_engine?.disclaimer || 'No detection is not proof that a file is safe.'}_`,
    '',
    '## Evidence',
    ...(r.factors || []).map(f => `- [${f.category}] ${f.label} (+${f.weight}): ${f.detail || ''}`),
    '',
    '## Signature / reputation',
    '```json',
    JSON.stringify({ signature: r.signature, reputation: r.reputation,
      threat_intel: r.threat_intel, baseline: r.baseline }, null, 2),
    '```',
    '',
    '## IOCs',
    '```json',
    JSON.stringify(r.iocs || {}, null, 2),
    '```',
    '',
    '## Container analysis',
    '```json',
    JSON.stringify(r.container || {}, null, 2),
    '```',
    '',
    '## Raw JSON',
    '```json',
    JSON.stringify(r, null, 2),
    '```',
  ].join('\n');
}

function buildHtml(r) {
  const esc = escapeHtml;
  const evidence = (r.factors || []).map(f => `
    <tr><td>${esc(f.category)}</td><td>${esc(f.label)}</td><td>${esc(`+${f.weight}`)}</td><td>${esc(f.detail || '')}</td></tr>
  `).join('');
  const modules = (r.multi_engine?.modules || []).map(m => `
    <tr><td>${esc(m.name || m.id || 'Module')}</td><td>${esc(m.kind || '')}</td><td>${esc(m.status || '')}</td><td>${esc(m.result || '')}: ${esc(m.detection || '')}</td><td>${esc(m.evidence || '')}</td></tr>
  `).join('');
  return `<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <title>Sentinel Report</title>
  <style>
    body { font-family: Inter, system-ui, sans-serif; margin: 0; padding: 24px; background: #0b1020; color: #e8ecff; }
    .wrap { max-width: 1100px; margin: 0 auto; }
    .card { background: rgba(255,255,255,0.05); border: 1px solid rgba(255,255,255,0.12); border-radius: 8px; padding: 16px; margin-bottom: 16px; }
    table { width: 100%; border-collapse: collapse; }
    th, td { text-align: left; border-bottom: 1px solid rgba(255,255,255,0.08); padding: 8px 10px; vertical-align: top; }
    pre { white-space: pre-wrap; word-break: break-word; margin: 0; }
    .muted { color: #99a3c7; }
  </style>
</head>
<body>
  <div class="wrap">
    <div class="card">
      <h1>${esc(r.file?.name || 'Sentinel report')}</h1>
      <div class="muted">${esc(r.verdict)} · score ${r.score}/100 · confidence ${esc(r.confidence || 'low')} · ${esc(String(r.duration_ms || 0))} ms</div>
      <div>${esc(r.summary?.headline || '')}</div>
      <div>${esc(r.summary?.text || 'No summary available.')}</div>
    </div>
    <div class="card">
      <h2>Analysis modules</h2>
      <div class="muted">${esc(r.multi_engine?.summary || 'No standardized module results available.')}</div>
      <table>
        <thead><tr><th>Module</th><th>Type</th><th>Status</th><th>Result</th><th>Evidence</th></tr></thead>
        <tbody>${modules || '<tr><td colspan="5">No module results.</td></tr>'}</tbody>
      </table>
      <div class="muted">${esc(r.multi_engine?.disclaimer || '')}</div>
    </div>
    <div class="card">
      <h2>Evidence</h2>
      <table>
        <thead><tr><th>Category</th><th>Label</th><th>Weight</th><th>Detail</th></tr></thead>
        <tbody>${evidence || '<tr><td colspan="4">No notable signals.</td></tr>'}</tbody>
      </table>
    </div>
    <div class="card">
      <h2>Signature / reputation</h2>
      <pre>${esc(JSON.stringify({ signature: r.signature, reputation: r.reputation,
        threat_intel: r.threat_intel, baseline: r.baseline }, null, 2))}</pre>
    </div>
    <div class="card">
      <h2>IOCs</h2>
      <pre>${esc(JSON.stringify(r.iocs || {}, null, 2))}</pre>
    </div>
    <div class="card">
      <h2>Container analysis</h2>
      <pre>${esc(JSON.stringify(r.container || {}, null, 2))}</pre>
    </div>
    <div class="card">
      <h2>Raw JSON</h2>
      <pre>${esc(JSON.stringify(r, null, 2))}</pre>
    </div>
  </div>
</body>
</html>`;
}

function animateNumber(el, from, to, duration) {
  const start = performance.now();
  function step(t) {
    const p = Math.min(1, (t - start) / duration);
    const eased = 1 - Math.pow(1 - p, 3);
    el.textContent = Math.round(from + (to - from) * eased);
    if (p < 1) requestAnimationFrame(step);
  }
  requestAnimationFrame(step);
}

function escapeHtml(s) {
  return String(s ?? '')
    .replaceAll('&','&amp;')
    .replaceAll('<','&lt;')
    .replaceAll('>','&gt;')
    .replaceAll('"','&quot;')
    .replaceAll("'",'&#39;');
}
function escapeAttr(s) {
  return String(s ?? '').replace(/[^a-z0-9_-]/gi, '');
}

function showError(msg) {
  const t = $('#toast');
  t.textContent = `⚠ ${msg}`;
  t.classList.remove('hidden');
  setTimeout(() => t.classList.add('hidden'), 5000);
}
function hideError() { $('#toast').classList.add('hidden'); }
