(() => {
  'use strict';

  const VIEW_META = {
    dashboard: ['Dashboard', 'Container overview and recent bundle verification'],
    bundler: ['Bundler', 'Select two payloads and configure standalone container packaging'],
    payloads: ['Payloads', 'Per-payload execution arguments, virtual filenames, and dependencies'],
    packer: ['Packer', 'Compression algorithm, footprint metrics, and signature verification'],
    metadata: ['Metadata', 'Windows RT_VERSION strings and multi-resolution RT_GROUP_ICON editor'],
    protection: ['Protection', 'Cryptographic envelopes, Custom VM policy, and runtime safety modules'],
    kernel: ['Kernel Protection', 'Optional WDM x64 driver (ObRegisterCallbacks, ProcessNotify, ImageNotify)'],
    analysis: ['Binary Analysis', 'PE disk vs virtual layout, section entropy, and diagnostics'],
    build: ['Build Settings', 'Output destination, progress, and mandatory verification checks'],
    history: ['Build History', 'Previous builds, ratios, and verification status'],
    logs: ['Logs', 'Live bundler and verification event stream'],
    settings: ['Settings', 'Custom allowed extensions and workbench defaults']
  };

  let nextReqId = 1;
  const pending = new Map();

  function rpc(method, params = {}, additionalObjects = null) {
    const id = String(nextReqId++);
    return new Promise((resolve, reject) => {
      pending.set(id, { resolve, reject });
      const payload = { id, method, params };
      if (window.chrome && window.chrome.webview) {
        if (additionalObjects && window.chrome.webview.postMessageWithAdditionalObjects) {
          window.chrome.webview.postMessageWithAdditionalObjects(payload, additionalObjects);
        } else {
          window.chrome.webview.postMessage(payload);
        }
      } else {
        reject(new Error('WebView2 bridge unavailable'));
      }
    });
  }

  const state = {
    payloads: [null, null],
    companions: [],
    profile: 'Balanced',
    protectionFlags: 0,
    protectionFeatures: [],
    iconMode: 'default',
    iconPath: '',
    defaultIcon: null,
    history: [],
    settings: {},
    lastOutputPath: ''
  };

  function fmtBytes(bytes) {
    if (!bytes || bytes <= 0) return '0 B';
    const units = ['B', 'KiB', 'MiB', 'GiB'];
    let idx = 0;
    let val = Number(bytes);
    while (val >= 1024 && idx < units.length - 1) {
      val /= 1024;
      idx++;
    }
    return `${idx === 0 ? val : val.toFixed(2)} ${units[idx]}`;
  }

  function fmtHex(num) {
    return '0x' + Number(num >>> 0).toString(16).toUpperCase().padStart(8, '0');
  }

  function toast(msg, kind = 'info') {
    const stack = document.getElementById('toastStack');
    const el = document.createElement('div');
    el.className = `toast ${kind}`;
    el.textContent = msg;
    stack.appendChild(el);
    setTimeout(() => el.remove(), 4200);
  }

  function switchView(viewName) {
    document.querySelectorAll('.nav-item').forEach((b) => {
      b.classList.toggle('active', b.dataset.view === viewName);
    });
    document.querySelectorAll('.view').forEach((v) => {
      v.classList.toggle('active', v.id === `view-${viewName}`);
    });
    const meta = VIEW_META[viewName] || [viewName, ''];
    document.getElementById('pageTitle').textContent = meta[0];
    document.getElementById('pageSubtitle').textContent = meta[1];
    if (viewName === 'kernel' && typeof refreshKernelStatus === 'function') {
      refreshKernelStatus();
    }
  }

  function renderPayloadSlot(slot) {
    const p = state.payloads[slot];
    const prefix = `p${slot}`;
    const pdPrefix = `pd${slot}`;
    if (!p) {
      document.getElementById(`${prefix}Title`).textContent = slot === 0
        ? 'Drop primary executable, library, script, or driver'
        : 'Drop secondary executable, library, script, or driver';
      ['Name', 'Size', 'Type', 'Hash', 'Ver', 'Desc', 'Path'].forEach((k) => {
        document.getElementById(`${prefix}${k}`).textContent = '—';
      });
      document.getElementById(`${prefix}Compat`).style.display = 'none';
      document.getElementById(`${pdPrefix}Type`).textContent = 'Unassigned';
      document.getElementById(`${pdPrefix}Deps`).textContent = 'No payload selected';
      updatePackerPreview();
      return;
    }

    document.getElementById(`${prefix}Title`).textContent = p.fileName;
    document.getElementById(`${prefix}Name`).textContent = p.fileName;
    document.getElementById(`${prefix}Size`).textContent = fmtBytes(p.fileSize);
    document.getElementById(`${prefix}Type`).textContent = `${p.detectedType.toUpperCase()} · ${p.architecture}`;
    document.getElementById(`${prefix}Hash`).textContent = p.sha256 || '—';
    document.getElementById(`${prefix}Ver`).textContent = p.fileVersion || '—';
    document.getElementById(`${prefix}Desc`).textContent = p.fileDescription || '—';
    document.getElementById(`${prefix}Path`).textContent = p.originalPath;

    const compatEl = document.getElementById(`${prefix}Compat`);
    compatEl.style.display = 'block';
    if (p.compatible) {
      compatEl.className = 'compat-banner ok';
      compatEl.textContent = p.warnings && p.warnings.length
        ? `Compatible (${p.warnings[0]})`
        : 'Compatible and verified for packaging';
    } else {
      compatEl.className = 'compat-banner err';
      compatEl.textContent = p.rejectionReason || 'Incompatible input file';
    }

    document.getElementById(`${pdPrefix}Type`).textContent = `${p.detectedType.toUpperCase()} (${p.architecture})`;
    const virtInput = document.getElementById(`${pdPrefix}VirtualName`);
    if (!virtInput.value) virtInput.value = p.fileName;
    const deps = (p.dependencies && p.dependencies.length) ? p.dependencies.join(', ') : 'None';
    document.getElementById(`${pdPrefix}Deps`).textContent = `Dependencies: ${deps}\nVM policy: ${p.vmCompatibility || 'N/A'}`;

    updatePackerPreview();
  }

  function updatePackerPreview() {
    const sum = (state.payloads[0]?.fileSize || 0) + (state.payloads[1]?.fileSize || 0);
    document.getElementById('pkSourceSize').textContent = fmtBytes(sum);
  }

  async function assignPayloadPath(slot, path) {
    try {
      const customExtensions = document.getElementById('setCustomExts').value || '';
      const info = await rpc('inspectPayload', { path, customExtensions });
      state.payloads[slot] = info;
      document.getElementById(`pd${slot}VirtualName`).value = info.fileName || '';
      renderPayloadSlot(slot);
      if (!info.compatible) {
        toast(info.rejectionReason || 'Unsupported payload', 'err');
      }
    } catch (err) {
      toast(err.message, 'err');
    }
  }

  function renderProtectionTable() {
    const tbody = document.getElementById('protectionTableBody');
    tbody.innerHTML = '';
    const isCustom = state.profile === 'Custom';
    for (const f of state.protectionFeatures) {
      const checked = (state.protectionFlags & f.flagBit) !== 0;
      const tr = document.createElement('tr');
      tr.innerHTML = `
        <td><input type="checkbox" data-bit="${f.flagBit}" ${checked ? 'checked' : ''} ${isCustom ? '' : 'disabled'} /></td>
        <td><div>${f.name}</div><div class="muted-text">${f.requirements}</div></td>
        <td>${f.securityPurpose}</td>
        <td>${f.compatibility}</td>
        <td class="mono">${f.performanceCost}</td>
        <td><span class="tag ${checked ? 'ok' : ''}">${checked ? (f.verificationStatus || 'enabled') : 'disabled'}</span></td>
      `;
      const cb = tr.querySelector('input[type="checkbox"]');
      cb.addEventListener('change', () => {
        if (cb.checked) state.protectionFlags |= f.flagBit;
        else state.protectionFlags &= ~f.flagBit;
        renderProtectionTable();
      });
      tbody.appendChild(tr);
    }
    document.getElementById('passphraseField').style.display =
      document.getElementById('keyModeSelect').value === '4' ? 'flex' : 'none';
  }

  async function selectProfile(profileName) {
    state.profile = profileName;
    document.querySelectorAll('#profileTabs .seg-btn').forEach((b) => {
      b.classList.toggle('active', b.dataset.profile === profileName);
    });
    if (profileName !== 'Custom') {
      const res = await rpc('getProfileFlags', { profile: profileName });
      state.protectionFlags = res.flags;
      state.protectionFeatures = res.features;
    }
    renderProtectionTable();
  }

  function renderAnalysisReport(diag) {
    if (!diag || !diag.peReport) return;
    const pe = diag.peReport;
    document.getElementById('anEntropy').textContent = pe.overallEntropy.toFixed(3);
    document.getElementById('anArch').textContent = `${pe.architecture} (${pe.isPe32Plus ? 'PE32+' : 'PE32'})`;
    document.getElementById('anChecksum').textContent = pe.checkSumMatches
      ? `Checksum valid (${fmtHex(pe.headerCheckSum)})`
      : `Checksum mismatch (${fmtHex(pe.headerCheckSum)})`;
    document.getElementById('anVmStatus').textContent = diag.vmPolicyExecutedOk ? 'Verified' : (diag.customVmSectionPresent ? 'Failed' : 'Not present');
    document.getElementById('anVmCycles').textContent = `VM cycles: ${diag.vmCycles || 0}`;
    document.getElementById('anExposure').textContent = diag.staticExposureClean ? 'Clean' : 'Exposed';
    document.getElementById('anSigDetail').textContent = `Signature: ${diag.signature?.status || 'unknown'}`;

    const secBody = document.getElementById('analysisSectionsBody');
    secBody.innerHTML = '';
    for (const s of pe.sections || []) {
      const tr = document.createElement('tr');
      const entTag = s.entropy >= 7.2 ? 'warn' : 'ok';
      tr.innerHTML = `
        <td class="mono">${s.name}</td>
        <td class="mono">${fmtHex(s.rawOffset)}</td>
        <td class="mono">${fmtBytes(s.rawSize)}</td>
        <td class="mono">${fmtHex(s.virtualAddress)}</td>
        <td class="mono">${fmtBytes(s.virtualSize)}</td>
        <td class="mono">${s.characteristics}</td>
        <td><span class="tag ${entTag}">${Number(s.entropy).toFixed(2)}</span></td>
        <td>${s.classification || '—'}</td>
        <td><span class="tag ${s.integrityStatus === 'valid' ? 'ok' : 'err'}">${s.integrityStatus}</span></td>
      `;
      secBody.appendChild(tr);
    }

    const anomBody = document.getElementById('analysisAnomaliesBody');
    anomBody.innerHTML = '';
    for (const a of diag.anomalyChecks || []) {
      const tr = document.createElement('tr');
      const tagCls = a.status === 'ok' ? 'ok' : (a.status === 'warning' ? 'warn' : 'err');
      tr.innerHTML = `
        <td>${a.name}</td>
        <td><span class="tag ${tagCls}">${a.status}</span></td>
        <td>${a.detail}</td>
      `;
      anomBody.appendChild(tr);
    }
    if (!(diag.anomalyChecks || []).length) {
      anomBody.innerHTML = '<tr><td colspan="3" class="empty-cell">No anomaly checks returned</td></tr>';
    }

    const dirBody = document.getElementById('analysisDirsBody');
    dirBody.innerHTML = '';
    for (const d of pe.directories || []) {
      const tr = document.createElement('tr');
      tr.innerHTML = `
        <td>${d.name}</td>
        <td class="mono">${d.present ? fmtHex(d.virtualAddress) : '—'}</td>
        <td class="mono">${d.present ? fmtBytes(d.size) : '—'}</td>
        <td><span class="tag ${d.present ? 'ok' : ''}">${d.present ? 'present' : 'empty'}</span></td>
      `;
      dirBody.appendChild(tr);
    }

    const impBody = document.getElementById('analysisImportsBody');
    impBody.innerHTML = '';
    for (const imp of pe.imports || []) {
      const tr = document.createElement('tr');
      tr.innerHTML = `<td class="mono">${imp.dllName}</td><td class="mono">${imp.functionCount}</td>`;
      impBody.appendChild(tr);
    }
    if (!(pe.imports || []).length) {
      impBody.innerHTML = '<tr><td colspan="2" class="empty-cell">No import descriptors</td></tr>';
    }
  }

  function renderDashboard() {
    const h = state.history || [];
    document.getElementById('statTotalBuilds').textContent = String(h.length);
    const verifiedCount = h.filter((r) => r.verified).length;
    document.getElementById('statVerifiedCount').textContent = `${verifiedCount} verified builds`;

    if (h.length > 0) {
      const last = h[0];
      const base = last.outputPath.split(/[\\/]/).pop() || last.outputPath;
      document.getElementById('statLastExe').textContent = base;
      document.getElementById('statLastSize').textContent = fmtBytes(last.finalExeBytes);
      document.getElementById('statLastDuration').textContent = `${Math.round(last.durationMs)} ms`;
      document.getElementById('statLastProfile').textContent = `${last.profileName} profile`;
    }

    const chart = document.getElementById('dashboardChart');
    const sample = h.slice(0, 6);
    if (!sample.length) {
      chart.innerHTML = '<div class="empty-state">Build a bundle to view size comparison metrics</div>';
    } else {
      const maxVal = Math.max(...sample.map((r) => Math.max(r.sourceTotalBytes, r.finalExeBytes, 1)));
      chart.innerHTML = sample.map((r) => {
        const wSrc = Math.max(4, Math.round((r.sourceTotalBytes / maxVal) * 100));
        const wOut = Math.max(4, Math.round((r.finalExeBytes / maxVal) * 100));
        return `
          <div class="bar-row">
            <span class="mono truncate">${r.buildId}</span>
            <div class="bar-tracks">
              <div class="bar-track" title="Source: ${fmtBytes(r.sourceTotalBytes)}"><div class="bar-fill-src" style="width:${wSrc}%"></div></div>
              <div class="bar-track" title="Output: ${fmtBytes(r.finalExeBytes)}"><div class="bar-fill-out" style="width:${wOut}%"></div></div>
            </div>
            <span class="mono">${fmtBytes(r.finalExeBytes)}</span>
          </div>
        `;
      }).join('');
    }

    const recentEl = document.getElementById('dashboardRecentList');
    if (!sample.length) {
      recentEl.innerHTML = '<div class="empty-state">No builds recorded yet</div>';
    } else {
      recentEl.innerHTML = sample.map((r) => `
        <div class="list-row">
          <div class="truncate">
            <div class="mono">${r.buildId}</div>
            <div class="muted-text truncate">${r.profileName} · ${fmtBytes(r.finalExeBytes)}</div>
          </div>
          <span class="tag ${r.success ? 'ok' : 'err'}">${r.success ? 'verified' : 'failed'}</span>
        </div>
      `).join('');
    }
  }

  function renderHistory() {
    const tbody = document.getElementById('historyTableBody');
    const h = state.history || [];
    if (!h.length) {
      tbody.innerHTML = '<tr><td colspan="8" class="empty-cell">No builds recorded</td></tr>';
      return;
    }
    tbody.innerHTML = '';
    for (const r of h) {
      const tr = document.createElement('tr');
      tr.innerHTML = `
        <td class="mono">${r.buildId}</td>
        <td class="mono">${r.timestamp}</td>
        <td>${r.profileName}</td>
        <td class="mono">${fmtBytes(r.finalExeBytes)}</td>
        <td class="mono">${(r.compressionRatio * 100).toFixed(1)}%</td>
        <td class="mono">${Math.round(r.durationMs)} ms</td>
        <td><span class="tag ${r.success ? 'ok' : 'err'}">${r.success ? 'verified' : 'failed'}</span></td>
        <td><button class="btn btn-secondary btn-sm">Inspect</button></td>
      `;
      tr.querySelector('button').addEventListener('click', async () => {
        try {
          const diag = await rpc('analyzeBinary', { path: r.outputPath, passphrase: '' });
          renderAnalysisReport(diag);
          switchView('analysis');
        } catch (err) {
          toast(err.message, 'err');
        }
      });
      tbody.appendChild(tr);
    }
  }

  function appendLogLine(entry) {
    const el = document.getElementById('logConsole');
    const row = document.createElement('div');
    row.className = 'log-line';
    row.innerHTML = `
      <span class="log-ts">${entry.timestamp}</span>
      <span class="log-lvl-${entry.level}">${entry.level}</span>
      <span class="muted-text">[${entry.category}]</span>
      <span></span>
    `;
    row.lastElementChild.textContent = entry.message;
    el.appendChild(row);
    el.scrollTop = el.scrollHeight;
  }

  function setIconPreview(previewUrl, label, frames) {
    document.getElementById('iconPreviewImg').src = previewUrl;
    document.getElementById('iconSourceLabel').textContent = label;
    document.getElementById('iconResList').textContent = (frames || [])
      .map((f) => `${f.width}x${f.height}`)
      .join(', ') || 'No frames';
  }

  function splitLines(id) {
    return (document.getElementById(id).value || '')
      .split(/\r?\n/)
      .map((s) => s.trim())
      .filter(Boolean);
  }

  function platSpecFromSelect(id) {
    const v = document.getElementById(id).value;
    if (v === 'required') return { enabled: true, required: true };
    if (v === 'optional') return { enabled: true, required: false };
    return { enabled: false, required: false };
  }

  function setPlatSelect(id, spec) {
    if (!spec || !spec.enabled) document.getElementById(id).value = 'disabled';
    else document.getElementById(id).value = spec.required ? 'required' : 'optional';
  }

  let webhookEndpoints = [];
  let cachedPresets = [];

  function renderWebhookTable() {
    const tbody = document.getElementById('webhookListBody');
    if (!tbody) return;
    if (!webhookEndpoints.length) {
      tbody.innerHTML = '<tr><td colspan="5" class="empty-cell">No webhooks configured</td></tr>';
      return;
    }
    tbody.innerHTML = '';
    webhookEndpoints.forEach((ep, idx) => {
      const tr = document.createElement('tr');
      tr.innerHTML = `
        <td>${ep.display_name || ep.id}</td>
        <td class="mono">${ep.provider}</td>
        <td class="mono">${(ep.delivery_modes || []).join(', ') || 'all'}</td>
        <td class="mono muted-text">${ep.redacted || (ep.encrypted_url_b64 ? '[DPAPI encrypted]' : '[missing]')}</td>
        <td><button class="btn btn-ghost btn-sm" data-rm="${idx}">Remove</button></td>
      `;
      tr.querySelector('button').addEventListener('click', () => {
        webhookEndpoints.splice(idx, 1);
        renderWebhookTable();
      });
      tbody.appendChild(tr);
    });
  }

  async function refreshPresetsList() {
    try {
      const r = await rpc('listPresets', {});
      cachedPresets = r.presets || [];
      for (const selId of ['selPresetList', 'selPresetCmpA', 'selPresetCmpB']) {
        const sel = document.getElementById(selId);
        if (!sel) continue;
        const prev = sel.value;
        sel.innerHTML = cachedPresets.map((p) => `<option value="${p.name}">${p.name}${p.builtin ? ' (Built-in)' : ''}</option>`).join('');
        if (prev && cachedPresets.some((p) => p.name === prev)) sel.value = prev;
      }
      if (cachedPresets.length >= 2 && document.getElementById('selPresetCmpB')) {
        document.getElementById('selPresetCmpB').selectedIndex = 1;
      }
    } catch (_) {}
  }

  function collectProtectionPolicy() {
    const crcOn = document.getElementById('chkIntegrityCrc').checked;
    return {
      schema_version: 1,
      preset_name: document.getElementById('txtPresetName')?.value.trim() || 'Custom',
      anti_sandbox: {
        enabled: document.getElementById('chkAntiSandbox').checked,
        policy: document.getElementById('selAntiSandboxPolicy').value,
        min_confidence_to_block: Math.min(100, Math.max(1, Number(document.getElementById('numSandboxThreshold').value || 70))),
        check_hardware_consistency: true,
        check_system_config: true,
        check_hypervisor_artifacts: true
      },
      anti_debugger: {
        enabled: document.getElementById('chkAntiDebugger').checked,
        policy: document.getElementById('selAntiDebuggerPolicy').value,
        allow_in_dev_env: document.getElementById('chkAllowDevDbg').checked,
        check_user_mode_api: true,
        check_remote_debugger: true,
        check_hardware_breakpoints: true
      },
      anti_dumper: {
        enabled: document.getElementById('chkAntiDumper').checked,
        policy: document.getElementById('selAntiDumperPolicy').value,
        check_executable_sections: true,
        check_loaded_modules: true,
        check_image_headers: true
      },
      vmhardenedloader: {
        enabled: document.getElementById('chkVmHardened').checked,
        policy: document.getElementById('selVmHardenedPolicy').value,
        min_independent_evidence: Math.min(10, Math.max(1, Number(document.getElementById('numVmEvidence').value || 2))),
        scan_loaded_drivers: true,
        scan_services_registry: true,
        signature_db_path: document.getElementById('txtSigDbPath').value.trim()
      },
      platform_requirements: {
        hvci: platSpecFromSelect('platHvci'),
        tpm20: platSpecFromSelect('platTpm20'),
        ftpm: platSpecFromSelect('platFtpm'),
        secure_boot: platSpecFromSelect('platSecureBoot'),
        iommu: platSpecFromSelect('platIommu'),
        vbs: platSpecFromSelect('platVbs'),
        memory_integrity: platSpecFromSelect('platMemInt')
      },
      integrity: {
        enabled: crcOn,
        policy: document.getElementById('selAntiDumperPolicy').value,
        crc32: crcOn,
        crc64: crcOn,
        sha256: crcOn,
        sha384: document.getElementById('chkSha384').checked,
        sha512: document.getElementById('chkSha512').checked,
        cryptographic_verification: crcOn,
        verify_sections: crcOn,
        verify_modules: crcOn,
        verify_config: crcOn,
        runtime_monitoring: document.getElementById('chkRuntimeMonitor').checked,
        verify_interval_ms: Math.min(300000, Math.max(1000, Number(document.getElementById('numVerifyInterval').value || 10000)))
      },
      blacklist: {
        enabled: document.getElementById('chkBlacklistEnabled').checked,
        policy: document.getElementById('selBlacklistPolicy').value,
        match_mode: document.getElementById('selBlacklistMatchMode').value,
        case_sensitive: false,
        blocked_usernames: splitLines('blUsernames'),
        blocked_computer_names: splitLines('blComputers'),
        blocked_file_paths: splitLines('blFiles'),
        blocked_process_names: splitLines('blProcesses'),
        blocked_registry_keys: splitLines('blRegKeys'),
        blocked_env_vars: splitLines('blEnvVars')
      },
      windows_compatibility: {
        enabled: document.getElementById('chkWinCompatEnabled').checked,
        policy: document.getElementById('selWinPolicy').value,
        min_version_preset: document.getElementById('selWinMinPreset').value,
        custom_min_build: Math.min(65535, Math.max(10240, Number(document.getElementById('numWinCustomBuild').value || 17763))),
        required_arch: document.getElementById('selWinArch').value,
        detect_version_spoofing: document.getElementById('chkWinAntiSpoof').checked
      },
      internet_requirement: {
        enabled: document.getElementById('chkInternetRequired').checked,
        policy: document.getElementById('selInternetPolicy').value,
        probe_url: document.getElementById('txtInternetProbeUrl').value.trim() || 'https://www.msftconnecttest.com/connecttest.txt',
        timeout_ms: 4000
      },
      instance_control: {
        scope: document.getElementById('selInstanceScope').value,
        max_instances: Math.min(64, Math.max(1, Number(document.getElementById('numInstanceLimit').value || 1))),
        instance_identity: document.getElementById('txtInstanceIdentity').value.trim(),
        duplicate_action: document.getElementById('selDuplicateAction').value,
        custom_message: document.getElementById('txtInstanceCustomMsg').value,
        enable_stale_recovery: true
      },
      webhooks: {
        enabled: document.getElementById('chkWebhooksEnabled').checked,
        summary_interval_ms: 30000,
        endpoints: webhookEndpoints.map(({ redacted, ...rest }) => rest)
      },
      process_protection: {
        enabled: document.getElementById('chkProcProtEnabled').checked,
        mode: document.getElementById('selProcProtMode').value,
        identity_validation: document.getElementById('chkProcIdentity').checked,
        handle_security_audit: document.getElementById('chkProcHandleAudit').checked,
        memory_integrity: document.getElementById('chkProcMemMod').checked,
        module_integrity: document.getElementById('chkProcMemMod').checked,
        executable_integrity: document.getElementById('chkProcMemMod').checked,
        apply_restricted_dacl: document.getElementById('chkProcDacl').checked,
        child_process_policy: document.getElementById('chkChildInherit').checked ? 'inherit' : 'audit',
        event_reporting: true
      },
      child_process_protection: {
        enabled: document.getElementById('chkChildProtEnabled').checked,
        inherit_parent_policy: document.getElementById('chkChildInherit').checked,
        identity_validation: true,
        executable_integrity: true,
        memory_integrity: true,
        module_integrity: true,
        lifecycle_monitoring: true,
        unexpected_termination_detection: document.getElementById('chkChildTermDetect').checked
      },
      kernel_driver: {
        enabled: document.getElementById('chkKernelEnabled').checked,
        policy: document.getElementById('selKernelPolicy').value,
        driver_path: document.getElementById('txtKernelDriverPath').value.trim(),
        auto_install_service: document.getElementById('chkKernelAutoInstall').checked,
        strip_process_handles: document.getElementById('chkKernelStripProc').checked,
        strip_thread_handles: document.getElementById('chkKernelStripThread').checked,
        protect_child_processes: document.getElementById('chkKernelProtectChild').checked,
        audit_image_loads: document.getElementById('chkKernelAuditImages').checked,
        allow_system_peers: document.getElementById('chkKernelAllowPeers').checked,
        require_driver_active: document.getElementById('chkKernelRequireActive').checked
      }
    };
  }

  function applyProtectionPolicy(pol) {
    if (!pol || typeof pol !== 'object') return;
    if (pol.anti_sandbox) {
      document.getElementById('chkAntiSandbox').checked = !!pol.anti_sandbox.enabled;
      document.getElementById('selAntiSandboxPolicy').value = pol.anti_sandbox.policy || 'audit';
      document.getElementById('numSandboxThreshold').value = String(pol.anti_sandbox.min_confidence_to_block ?? 70);
    }
    if (pol.anti_debugger) {
      document.getElementById('chkAntiDebugger').checked = !!pol.anti_debugger.enabled;
      document.getElementById('selAntiDebuggerPolicy').value = pol.anti_debugger.policy || 'audit';
      document.getElementById('chkAllowDevDbg').checked = pol.anti_debugger.allow_in_dev_env !== false;
    }
    if (pol.anti_dumper) {
      document.getElementById('chkAntiDumper').checked = !!pol.anti_dumper.enabled;
      document.getElementById('selAntiDumperPolicy').value = pol.anti_dumper.policy || 'audit';
    }
    if (pol.integrity) {
      document.getElementById('chkIntegrityCrc').checked = pol.integrity.enabled !== false;
      document.getElementById('chkSha384').checked = !!pol.integrity.sha384;
      document.getElementById('chkSha512').checked = !!pol.integrity.sha512;
      document.getElementById('chkRuntimeMonitor').checked = !!pol.integrity.runtime_monitoring;
      document.getElementById('numVerifyInterval').value = String(pol.integrity.verify_interval_ms ?? 10000);
    }
    if (pol.vmhardenedloader) {
      document.getElementById('chkVmHardened').checked = !!pol.vmhardenedloader.enabled;
      document.getElementById('selVmHardenedPolicy').value = pol.vmhardenedloader.policy || 'audit';
      document.getElementById('numVmEvidence').value = String(pol.vmhardenedloader.min_independent_evidence ?? 2);
      document.getElementById('txtSigDbPath').value = pol.vmhardenedloader.signature_db_path || '';
    }
    if (pol.platform_requirements) {
      setPlatSelect('platHvci', pol.platform_requirements.hvci);
      setPlatSelect('platTpm20', pol.platform_requirements.tpm20);
      setPlatSelect('platFtpm', pol.platform_requirements.ftpm);
      setPlatSelect('platSecureBoot', pol.platform_requirements.secure_boot);
      setPlatSelect('platIommu', pol.platform_requirements.iommu);
      setPlatSelect('platVbs', pol.platform_requirements.vbs);
      setPlatSelect('platMemInt', pol.platform_requirements.memory_integrity);
    }
    if (pol.blacklist) {
      document.getElementById('chkBlacklistEnabled').checked = !!pol.blacklist.enabled;
      document.getElementById('selBlacklistPolicy').value = pol.blacklist.policy || 'enforce';
      document.getElementById('selBlacklistMatchMode').value = pol.blacklist.match_mode || 'any';
      document.getElementById('blUsernames').value = (pol.blacklist.blocked_usernames || []).join('\n');
      document.getElementById('blComputers').value = (pol.blacklist.blocked_computer_names || []).join('\n');
      document.getElementById('blFiles').value = (pol.blacklist.blocked_file_paths || []).join('\n');
      document.getElementById('blProcesses').value = (pol.blacklist.blocked_process_names || []).join('\n');
      document.getElementById('blRegKeys').value = (pol.blacklist.blocked_registry_keys || []).join('\n');
      document.getElementById('blEnvVars').value = (pol.blacklist.blocked_env_vars || []).join('\n');
    }
    if (pol.windows_compatibility) {
      document.getElementById('chkWinCompatEnabled').checked = !!pol.windows_compatibility.enabled;
      document.getElementById('selWinPolicy').value = pol.windows_compatibility.policy || 'enforce';
      document.getElementById('selWinMinPreset').value = pol.windows_compatibility.min_version_preset || 'win10_1809';
      document.getElementById('numWinCustomBuild').value = String(pol.windows_compatibility.custom_min_build ?? 17763);
      document.getElementById('selWinArch').value = pol.windows_compatibility.required_arch || 'any';
      document.getElementById('chkWinAntiSpoof').checked = pol.windows_compatibility.detect_version_spoofing !== false;
    }
    if (pol.internet_requirement) {
      document.getElementById('chkInternetRequired').checked = !!pol.internet_requirement.enabled;
      document.getElementById('selInternetPolicy').value = pol.internet_requirement.policy || 'enforce';
      document.getElementById('txtInternetProbeUrl').value = pol.internet_requirement.probe_url || 'https://www.msftconnecttest.com/connecttest.txt';
    }
    if (pol.instance_control) {
      document.getElementById('selInstanceScope').value = pol.instance_control.scope || 'unlimited';
      document.getElementById('numInstanceLimit').value = String(pol.instance_control.max_instances ?? 1);
      document.getElementById('txtInstanceIdentity').value = pol.instance_control.instance_identity || '';
      document.getElementById('selDuplicateAction').value = pol.instance_control.duplicate_action || 'block_new';
      document.getElementById('txtInstanceCustomMsg').value = pol.instance_control.custom_message || 'Another instance of this application is already running.';
    }
    if (pol.webhooks) {
      document.getElementById('chkWebhooksEnabled').checked = !!pol.webhooks.enabled;
      webhookEndpoints = (pol.webhooks.endpoints || []).map((e) => ({ ...e }));
      renderWebhookTable();
    }
    if (pol.process_protection) {
      document.getElementById('chkProcProtEnabled').checked = !!pol.process_protection.enabled;
      document.getElementById('selProcProtMode').value = pol.process_protection.mode || 'audit';
      document.getElementById('chkProcDacl').checked = !!pol.process_protection.apply_restricted_dacl;
      document.getElementById('chkProcIdentity').checked = pol.process_protection.identity_validation !== false;
      document.getElementById('chkProcHandleAudit').checked = pol.process_protection.handle_security_audit !== false;
      document.getElementById('chkProcMemMod').checked = pol.process_protection.memory_integrity !== false;
    }
    if (pol.child_process_protection) {
      document.getElementById('chkChildProtEnabled').checked = !!pol.child_process_protection.enabled;
      document.getElementById('chkChildInherit').checked = pol.child_process_protection.inherit_parent_policy !== false;
      document.getElementById('chkChildTermDetect').checked = pol.child_process_protection.unexpected_termination_detection !== false;
    }
    if (pol.kernel_driver) {
      document.getElementById('chkKernelEnabled').checked = !!pol.kernel_driver.enabled;
      document.getElementById('selKernelPolicy').value = pol.kernel_driver.policy || 'audit';
      document.getElementById('txtKernelDriverPath').value = pol.kernel_driver.driver_path || '';
      document.getElementById('chkKernelAutoInstall').checked = !!pol.kernel_driver.auto_install_service;
      document.getElementById('chkKernelStripProc').checked = pol.kernel_driver.strip_process_handles !== false;
      document.getElementById('chkKernelStripThread').checked = pol.kernel_driver.strip_thread_handles !== false;
      document.getElementById('chkKernelProtectChild').checked = pol.kernel_driver.protect_child_processes !== false;
      document.getElementById('chkKernelAuditImages').checked = pol.kernel_driver.audit_image_loads !== false;
      document.getElementById('chkKernelAllowPeers').checked = pol.kernel_driver.allow_system_peers !== false;
      document.getElementById('chkKernelRequireActive').checked = !!pol.kernel_driver.require_driver_active;
    }
  }

  function parseCustomEnvVars() {
    const out = {};
    const lines = (document.getElementById('customEnvTextarea').value || '').split(/\r?\n/);
    for (const line of lines) {
      const idx = line.indexOf('=');
      if (idx > 0) {
        const k = line.slice(0, idx).trim();
        const v = line.slice(idx + 1);
        if (k) out[k] = v;
      }
    }
    return out;
  }

  function renderCompanions() {
    const tbody = document.getElementById('companionListBody');
    if (!state.companions.length) {
      tbody.innerHTML = '<tr><td colspan="4" class="empty-cell">No companion assets attached</td></tr>';
      return;
    }
    tbody.innerHTML = '';
    state.companions.forEach((c, idx) => {
      const tr = document.createElement('tr');
      tr.innerHTML = `
        <td class="mono">${c.fileName}</td>
        <td class="mono">${fmtBytes(c.fileSize)}</td>
        <td class="mono truncate" style="max-width:240px;">${c.sha256 || '—'}</td>
        <td><button class="btn btn-ghost btn-sm">Remove</button></td>
      `;
      tr.querySelector('button').addEventListener('click', () => {
        state.companions.splice(idx, 1);
        renderCompanions();
      });
      tbody.appendChild(tr);
    });
  }

  function updateSigningVisibility() {
    const mode = document.getElementById('signingModeSelect').value;
    document.getElementById('pfxPathField').style.display = mode === 'pfx' ? 'flex' : 'none';
    document.getElementById('pfxPassField').style.display = mode === 'pfx' ? 'flex' : 'none';
    document.getElementById('selfSignSubjectField').style.display = mode === 'self_signed' ? 'flex' : 'none';
    document.getElementById('timestampUrlField').style.display = mode !== 'none' ? 'flex' : 'none';
  }

  function collectBuildRequest(outPath) {
    const payloads = [];
    for (let i = 0; i < 2; i++) {
      if (!state.payloads[i]) continue;
      payloads.push({
        sourcePath: state.payloads[i].originalPath,
        virtualName: document.getElementById(`pd${i}VirtualName`).value.trim() || state.payloads[i].fileName,
        payloadType: state.payloads[i].detectedType,
        arguments: document.getElementById(`pd${i}Args`).value,
        dllEntryPoint: document.getElementById(`pd${i}DllEntry`).value || 'DualPackPluginMain',
        waitForExit: document.getElementById(`pd${i}Wait`).checked,
        extractOnly: false
      });
    }
    for (const c of state.companions) {
      payloads.push({
        sourcePath: c.originalPath,
        virtualName: c.fileName,
        payloadType: 'custom',
        arguments: '',
        dllEntryPoint: '',
        waitForExit: false,
        extractOnly: true
      });
    }

    return {
      outputPath: outPath,
      customExtensions: document.getElementById('setCustomExts').value || '',
      profile: state.profile,
      protectionFlags: state.protectionFlags,
      protectionPolicy: collectProtectionPolicy(),
      compression: document.getElementById('compressionSelect').value,
      launchMode: Number(document.getElementById('launchModeSelect').value),
      workingDirMode: Number(document.getElementById('workingDirSelect').value),
      singleInstance: document.getElementById('chkSingleInstance').checked,
      randomizeStagingPaths: document.getElementById('chkRandomizeStaging').checked,
      mutexName: document.getElementById('mutexNameInput').value.trim(),
      packageVersion: Number(document.getElementById('packageVersionInput').value || 1),
      keyMode: Number(document.getElementById('keyModeSelect').value),
      passphrase: document.getElementById('passphraseInput').value,
      customEnvVars: parseCustomEnvVars(),
      iconMode: state.iconMode,
      iconPath: state.iconPath,
      restoreDefaultIcon: state.iconMode === 'default',
      executionLevel: document.getElementById('buildExecutionLevel').value || 'asInvoker',
      requireSignedOutputCheck: document.getElementById('chkRequireSigned').checked,
      signing: {
        mode: document.getElementById('signingModeSelect').value,
        pfxPath: document.getElementById('pfxPathInput').value.trim(),
        pfxPassword: document.getElementById('pfxPassInput').value,
        selfSignedSubject: document.getElementById('selfSignSubjectInput').value.trim() || 'CN=DualPack Local Dev',
        timestampUrl: document.getElementById('timestampUrlInput').value.trim()
      },
      metadata: {
        productName: document.getElementById('metaProductName').value,
        fileDescription: document.getElementById('metaFileDesc').value,
        companyName: document.getElementById('metaCompany').value,
        internalName: document.getElementById('metaInternal').value,
        originalFilename: document.getElementById('metaOrigFile').value,
        productVersion: document.getElementById('metaProductVer').value,
        fileVersion: document.getElementById('metaFileVer').value,
        copyright: document.getElementById('metaCopyright').value,
        legalTrademarks: document.getElementById('metaTrademarks').value,
        comments: document.getElementById('metaComments').value,
        languageId: document.getElementById('metaLanguage').value === '' ? 1033 : Number(document.getElementById('metaLanguage').value),
        codePage: 1200
      },
      payloads
    };
  }

  async function triggerBuild() {
    if (!state.payloads[0] || !state.payloads[1]) {
      toast('Select two payloads in Bundler before building', 'err');
      switchView('bundler');
      return;
    }
    if (!state.payloads[0].compatible || !state.payloads[1].compatible) {
      toast('One or more selected payloads failed compatibility inspection', 'err');
      switchView('bundler');
      return;
    }

    let outPath = document.getElementById('buildOutputInput').value.trim() ||
                  document.getElementById('bundlerOutputPath').value.trim();
    if (!outPath) {
      const picked = await rpc('pickSaveExe', { defaultName: 'DualPackBundle.exe' });
      if (picked.cancelled || !picked.path) return;
      outPath = picked.path;
      document.getElementById('bundlerOutputPath').value = outPath;
      document.getElementById('buildOutputInput').value = outPath;
    }

    const req = collectBuildRequest(outPath);

    document.getElementById('btnCancelBuild').style.display = 'inline-flex';
    document.getElementById('topbarBuildStatus').textContent = 'Building';
    document.getElementById('buildProgressBar').style.width = '4%';
    document.getElementById('buildPctLabel').textContent = '4%';
    document.getElementById('buildStageLabel').textContent = 'Starting build';
    switchView('build');

    try {
      await rpc('startBuild', req);
    } catch (err) {
      document.getElementById('btnCancelBuild').style.display = 'none';
      document.getElementById('topbarBuildStatus').textContent = 'Error';
      toast(err.message, 'err');
    }
  }

  function handleBuildComplete(rep) {
    document.getElementById('btnCancelBuild').style.display = 'none';
    document.getElementById('topbarBuildStatus').textContent = rep.success ? 'Verified' : (rep.cancelled ? 'Cancelled' : 'Failed');
    document.getElementById('buildProgressBar').style.width = rep.success ? '100%' : '0%';
    document.getElementById('buildPctLabel').textContent = rep.success ? '100%' : '0%';
    document.getElementById('buildStageLabel').textContent = rep.success ? 'Completed and verified' : (rep.errorMessage || 'Failed');

    document.getElementById('bsBuildId').textContent = rep.buildId || '—';
    document.getElementById('bsOutHash').textContent = rep.outputSha256 || '—';
    document.getElementById('bsFinalSize').textContent = fmtBytes(rep.finalExeBytes);
    document.getElementById('bsEnc').textContent = rep.encryptionAlgorithm || '—';
    document.getElementById('bsExecLevel').textContent = rep.executionLevel || 'asInvoker';
    document.getElementById('bsDuration').textContent = `${Math.round(rep.durationMs)} ms`;

    if (Array.isArray(rep.featureStatuses) && rep.featureStatuses.length) {
      state.protectionFeatures = rep.featureStatuses;
      renderProtectionTable();
    }

    // Update Packer metrics
    document.getElementById('pkSourceSize').textContent = fmtBytes(rep.sourceTotalBytes);
    document.getElementById('pkCompSize').textContent = fmtBytes(rep.compressedTotalBytes);
    document.getElementById('pkFinalSize').textContent = fmtBytes(rep.finalExeBytes);
    document.getElementById('pkRatio').textContent = `${(rep.compressionRatio * 100).toFixed(1)}%`;
    document.getElementById('packerIntegrityVal').value = rep.allVerificationsPassed ? 'Passed all checks' : 'Failed verification';
    document.getElementById('pkSigStatus').textContent = `Authenticode: ${rep.diagnostics?.signature?.status || 'unsigned'}`;

    const verList = document.getElementById('buildVerificationList');
    verList.innerHTML = (rep.verificationSteps || []).map((v) => `
      <div class="list-row">
        <div>
          <div>${v.name}</div>
          <div class="muted-text">${v.detail}</div>
        </div>
        <span class="tag ${v.passed ? 'ok' : 'err'}">${v.passed ? 'passed' : 'failed'}</span>
      </div>
    `).join('');

    if (rep.success) {
      state.lastOutputPath = rep.outputExePath;
      document.getElementById('btnOpenOutputFolder').style.display = 'inline-flex';
      document.getElementById('btnLaunchMonitored').disabled = false;
      renderAnalysisReport(rep.diagnostics);
      toast('Bundle built and verified successfully', 'ok');
    } else {
      document.getElementById('btnLaunchMonitored').disabled = true;
      toast(rep.errorMessage || 'Build failed', 'err');
    }

    // Refresh history
    rpc('getInitialState').then((init) => {
      state.history = init.history || [];
      renderDashboard();
      renderHistory();
    });
  }

  function renderMonitorRows(statuses) {
    const tbody = document.getElementById('runtimeMonitorBody');
    tbody.innerHTML = '';
    for (const s of statuses || []) {
      const tr = document.createElement('tr');
      const cls = (s.state === 'exited' && s.exitCode === 0) ? 'ok' : (s.state === 'failed' ? 'err' : 'warn');
      tr.innerHTML = `
        <td class="mono">${s.virtualName}</td>
        <td class="mono">${s.payloadType}</td>
        <td class="mono">${s.pid || '—'}</td>
        <td><span class="tag ${cls}">${s.state}</span></td>
        <td class="mono">${s.completed ? s.exitCode : '—'}</td>
        <td>${s.errorMessage || (s.completed ? 'Completed' : 'Active')}</td>
      `;
      tbody.appendChild(tr);
    }
  }

  // Incoming messages from C++ BridgeController
  if (window.chrome && window.chrome.webview) {
    window.chrome.webview.addEventListener('message', (e) => {
      const msg = e.data;
      if (!msg) return;
      if (msg.type === 'response') {
        const p = pending.get(msg.id);
        if (!p) return;
        pending.delete(msg.id);
        if (msg.ok) p.resolve(msg.result);
        else p.reject(new Error(msg.error || 'Operation failed'));
      } else if (msg.type === 'event') {
        if (msg.event === 'buildProgress') {
          document.getElementById('buildProgressBar').style.width = `${msg.data.percent}%`;
          document.getElementById('buildPctLabel').textContent = `${msg.data.percent}%`;
          document.getElementById('buildStageLabel').textContent = msg.data.stage;
        } else if (msg.event === 'buildComplete') {
          handleBuildComplete(msg.data);
        } else if (msg.event === 'runtimeMonitorUpdate') {
          renderMonitorRows(msg.data.statuses);
        } else if (msg.event === 'runtimeMonitorComplete') {
          renderMonitorRows(msg.data.payloadStatuses);
          document.getElementById('btnLaunchMonitored').disabled = false;
          toast(msg.data.success ? 'Monitored execution completed and cleaned up' : (msg.data.errorMessage || 'Monitored run failed'), msg.data.success ? 'ok' : 'err');
        } else if (msg.event === 'logEntry') {
          appendLogLine(msg.data);
        }
      }
    });
  }

  // Bind UI navigation & controls
  document.querySelectorAll('.nav-item').forEach((btn) => {
    btn.addEventListener('click', () => switchView(btn.dataset.view));
  });
  document.querySelectorAll('[data-goto]').forEach((btn) => {
    btn.addEventListener('click', () => switchView(btn.dataset.goto));
  });

  [0, 1].forEach((slot) => {
    const zone = document.getElementById(`dropZone${slot}`);
    document.getElementById(`btnPickPayload${slot}`).addEventListener('click', async () => {
      const r = await rpc('pickFile', { filter: 'payload' });
      if (!r.cancelled && r.path) assignPayloadPath(slot, r.path);
    });
    zone.addEventListener('click', async () => {
      const r = await rpc('pickFile', { filter: 'payload' });
      if (!r.cancelled && r.path) assignPayloadPath(slot, r.path);
    });
    document.getElementById(`btnClearPayload${slot}`).addEventListener('click', () => {
      state.payloads[slot] = null;
      document.getElementById(`pd${slot}VirtualName`).value = '';
      renderPayloadSlot(slot);
    });

    zone.addEventListener('dragover', (e) => {
      e.preventDefault();
      zone.classList.add('dragover');
    });
    zone.addEventListener('dragleave', () => zone.classList.remove('dragover'));
    zone.addEventListener('drop', async (e) => {
      e.preventDefault();
      zone.classList.remove('dragover');
      const files = e.dataTransfer && e.dataTransfer.files;
      if (!files || !files.length) return;
      try {
        const customExtensions = document.getElementById('setCustomExts').value || '';
        const info = await rpc('resolveDroppedFile', { customExtensions }, [files[0]]);
        state.payloads[slot] = info;
        document.getElementById(`pd${slot}VirtualName`).value = info.fileName || '';
        renderPayloadSlot(slot);
      } catch (err) {
        toast(err.message, 'err');
      }
    });
  });

  const syncOutputInputs = (val) => {
    document.getElementById('bundlerOutputPath').value = val;
    document.getElementById('buildOutputInput').value = val;
  };
  document.getElementById('bundlerOutputPath').addEventListener('input', (e) => {
    document.getElementById('buildOutputInput').value = e.target.value;
  });
  document.getElementById('buildOutputInput').addEventListener('input', (e) => {
    document.getElementById('bundlerOutputPath').value = e.target.value;
  });

  document.getElementById('btnPickOutputExe').addEventListener('click', async () => {
    const r = await rpc('pickSaveExe', { defaultName: 'DualPackBundle.exe' });
    if (!r.cancelled && r.path) syncOutputInputs(r.path);
  });
  document.getElementById('btnPickBuildOutput').addEventListener('click', async () => {
    const r = await rpc('pickSaveExe', { defaultName: 'DualPackBundle.exe' });
    if (!r.cancelled && r.path) syncOutputInputs(r.path);
  });

  document.getElementById('btnQuickBuild').addEventListener('click', triggerBuild);
  document.getElementById('btnStartBuildPage').addEventListener('click', triggerBuild);
  document.getElementById('btnCancelBuild').addEventListener('click', () => rpc('cancelBuild'));
  document.getElementById('signingModeSelect').addEventListener('change', updateSigningVisibility);
  document.getElementById('btnPickPfx').addEventListener('click', async () => {
    const r = await rpc('pickFile', { filter: 'pfx' });
    if (!r.cancelled && r.path) document.getElementById('pfxPathInput').value = r.path;
  });
  document.getElementById('btnAddCompanion').addEventListener('click', async () => {
    const r = await rpc('pickFile', { filter: 'any' });
    if (r.cancelled || !r.path) return;
    const ext = (r.path.split('.').pop() || '').toLowerCase();
    const info = await rpc('inspectPayload', { path: r.path, customExtensions: ext ? `.${ext}` : '' });
    if (!info.exists) {
      toast(info.rejectionReason || 'File cannot be read', 'err');
      return;
    }
    state.companions.push(info);
    renderCompanions();
  });
  document.getElementById('btnSaveProject').addEventListener('click', async () => {
    const outPath = document.getElementById('buildOutputInput').value.trim() ||
                    document.getElementById('bundlerOutputPath').value.trim();
    const r = await rpc('saveProject', collectBuildRequest(outPath));
    if (!r.cancelled) toast('Project saved: ' + r.path.split(/[\\/]/).pop(), 'ok');
  });
  document.getElementById('btnLoadProject').addEventListener('click', async () => {
    const r = await rpc('loadProject');
    if (r.cancelled || !r.project) return;
    const p = r.project;
    syncOutputInputs(p.outputExePath || '');
    document.getElementById('setCustomExts').value = p.customExtensionsCsv || '';
    document.getElementById('compressionSelect').value = p.compression || 'mszip';
    document.getElementById('launchModeSelect').value = String(p.launchMode ?? 2);
    document.getElementById('workingDirSelect').value = String(p.workingDirMode ?? 0);
    document.getElementById('chkSingleInstance').checked = !!p.singleInstance;
    document.getElementById('chkRandomizeStaging').checked = p.randomizeStagingPaths !== false;
    document.getElementById('mutexNameInput').value = p.mutexName || '';
    document.getElementById('packageVersionInput').value = String(p.packageVersion || 1);
    document.getElementById('keyModeSelect').value = String(p.keyMode || 1);
    document.getElementById('buildExecutionLevel').value = p.executionLevel || 'asInvoker';
    document.getElementById('chkRequireSigned').checked = !!p.requireSignedOutputCheck;
    if (p.signing) {
      document.getElementById('signingModeSelect').value = p.signing.mode || 'none';
      document.getElementById('pfxPathInput').value = p.signing.pfxPath || '';
      document.getElementById('selfSignSubjectInput').value = p.signing.selfSignedSubject || 'CN=DualPack Local Dev';
      document.getElementById('timestampUrlInput').value = p.signing.timestampUrl || '';
      updateSigningVisibility();
    }
    if (p.customEnvVars) {
      document.getElementById('customEnvTextarea').value = Object.entries(p.customEnvVars).map(([k, v]) => `${k}=${v}`).join('\n');
    }
    if (p.metadata) {
      document.getElementById('metaProductName').value = p.metadata.productName || '';
      document.getElementById('metaFileDesc').value = p.metadata.fileDescription || '';
      document.getElementById('metaCompany').value = p.metadata.companyName || '';
      document.getElementById('metaInternal').value = p.metadata.internalName || '';
      document.getElementById('metaOrigFile').value = p.metadata.originalFilename || '';
      document.getElementById('metaProductVer').value = p.metadata.productVersion || '1.0.0.0';
      document.getElementById('metaFileVer').value = p.metadata.fileVersion || '1.0.0.0';
      document.getElementById('metaCopyright').value = p.metadata.copyright || '';
      document.getElementById('metaTrademarks').value = p.metadata.legalTrademarks || '';
      document.getElementById('metaComments').value = p.metadata.comments || '';
      if (p.metadata.languageId !== undefined) document.getElementById('metaLanguage').value = String(p.metadata.languageId);
    }
    if (p.profile) await selectProfile(p.profile);
    if (p.profile === 'Custom' && p.protectionFlags !== undefined) {
      state.protectionFlags = p.protectionFlags;
      renderProtectionTable();
    }
    if (p.protectionPolicy) {
      applyProtectionPolicy(p.protectionPolicy);
    }
    state.payloads = [null, null];
    state.companions = [];
    const pls = p.payloads || [];
    let primaryIdx = 0;
    for (const pl of pls) {
      if (pl.extractOnly) {
        const ext = (pl.sourcePath.split('.').pop() || '').toLowerCase();
        const info = await rpc('inspectPayload', { path: pl.sourcePath, customExtensions: ext ? `.${ext}` : '' });
        if (info.exists) state.companions.push(info);
      } else if (primaryIdx < 2) {
        await assignPayloadPath(primaryIdx, pl.sourcePath);
        document.getElementById(`pd${primaryIdx}VirtualName`).value = pl.virtualName || '';
        document.getElementById(`pd${primaryIdx}Args`).value = pl.arguments || '';
        document.getElementById(`pd${primaryIdx}DllEntry`).value = pl.dllEntryPoint || 'DualPackPluginMain';
        document.getElementById(`pd${primaryIdx}Wait`).checked = pl.waitForExit !== false;
        primaryIdx++;
      }
    }
    renderCompanions();
    toast('Project loaded: ' + r.path.split(/[\\/]/).pop(), 'ok');
  });
  function renderKernelDriverStatus(r) {
    const env = r.hostEnv || {};
    const live = r.liveStatus || {};
    const badge = document.getElementById('kdrvConnBadge');
    badge.textContent = live.connected ? 'Connected' : 'Disconnected';
    badge.className = 'tag ' + (live.connected ? 'ok' : 'warn');
    document.getElementById('kdrvElevated').textContent = env.is_elevated ? 'Administrator' : 'Standard user';
    document.getElementById('kdrvTestSign').textContent = env.test_signing_enabled ? 'Enabled' : 'Disabled';
    document.getElementById('kdrvBinary').textContent = env.driver_binary_exists
      ? (env.driver_binary_signed ? 'Present (Signed)' : 'Present (Unsigned)')
      : 'Missing';
    document.getElementById('kdrvService').textContent = env.service_state || 'Unknown';
    if (live.connected) {
      const cbs = [];
      if (live.ob_callbacks_active) cbs.push('ObCallbacks');
      if (live.process_notify_active) cbs.push('ProcessNotify');
      if (live.image_notify_active) cbs.push('ImageNotify');
      document.getElementById('kdrvCallbacks').textContent = cbs.length ? cbs.join(', ') : 'None';
      document.getElementById('kdrvCounters').textContent = `${live.protected_pid_count || 0} PIDs / ${live.blocked_handle_count || 0} blocked`;
    } else {
      document.getElementById('kdrvCallbacks').textContent = 'Inactive';
      document.getElementById('kdrvCounters').textContent = '0 PIDs / 0 blocked';
    }
    document.getElementById('kdrvSigDetail').textContent = env.signature_detail || '';
  }

  async function refreshKernelStatus() {
    try {
      const r = await rpc('getKernelDriverStatus', { driverPath: document.getElementById('txtKernelDriverPath').value.trim() });
      renderKernelDriverStatus(r);
    } catch (e) { toast(e.message, 'err'); }
  }

  document.querySelectorAll('#protSubTabs .policy-tab').forEach((btn) => {
    btn.addEventListener('click', () => {
      document.querySelectorAll('#protSubTabs .policy-tab').forEach((b) => b.classList.toggle('active', b === btn));
      document.querySelectorAll('.prot-subpanel').forEach((p) => {
        p.style.display = (p.id === 'prot-sub-' + btn.dataset.subtab) ? 'block' : 'none';
      });
      if (btn.dataset.subtab === 'presets') refreshPresetsList();
    });
  });

  document.getElementById('btnRefreshKernelStatus').addEventListener('click', refreshKernelStatus);
  document.getElementById('btnInstallKernelDriver').addEventListener('click', async () => {
    try {
      const r = await rpc('installKernelDriver', { driverPath: document.getElementById('txtKernelDriverPath').value.trim() });
      renderKernelDriverStatus(r);
      toast(r.message || 'Kernel driver started', 'ok');
    } catch (e) {
      toast(e.message, 'err');
      refreshKernelStatus();
    }
  });
  document.getElementById('btnStopKernelDriver').addEventListener('click', async () => {
    try {
      const r = await rpc('stopKernelDriver', { driverPath: document.getElementById('txtKernelDriverPath').value.trim() });
      renderKernelDriverStatus(r);
      toast(r.message || 'Kernel driver stopped', 'ok');
    } catch (e) { toast(e.message, 'err'); }
  });
  document.getElementById('btnPollKernelEvents').addEventListener('click', async () => {
    try {
      const r = await rpc('pollKernelEvents', {});
      const evs = r.events || [];
      const tb = document.getElementById('kernelEventsBody');
      tb.innerHTML = evs.length
        ? evs.map((e) => `<tr><td class="mono">${e.event_type}</td><td class="mono">${e.source_pid}</td><td class="mono">${e.target_pid}</td><td class="mono">${e.desired_access} -> ${e.granted_access}</td><td>${e.evidence}</td></tr>`).join('')
        : '<tr><td colspan="5" class="empty-cell">No pending kernel telemetry events</td></tr>';
      if (r.liveStatus) renderKernelDriverStatus({ hostEnv: {}, liveStatus: r.liveStatus });
    } catch (e) { toast(e.message, 'err'); }
  });

  document.getElementById('btnApplyPreset').addEventListener('click', () => {
    const name = document.getElementById('selPresetList').value;
    const found = cachedPresets.find((p) => p.name === name);
    if (found && found.config) {
      applyProtectionPolicy(found.config);
      toast('Applied preset: ' + name, 'ok');
    }
  });
  document.getElementById('btnSavePreset').addEventListener('click', async () => {
    const name = document.getElementById('txtPresetName').value.trim();
    if (!name) return toast('Enter a preset name', 'err');
    try {
      await rpc('savePreset', { name, description: document.getElementById('txtPresetDesc').value.trim(), config: collectProtectionPolicy() });
      await refreshPresetsList();
      toast('Preset saved: ' + name, 'ok');
    } catch (e) { toast(e.message, 'err'); }
  });
  document.getElementById('btnDuplicatePreset').addEventListener('click', async () => {
    const src = document.getElementById('selPresetList').value;
    const dst = document.getElementById('txtPresetName').value.trim() || (src + ' Copy');
    try {
      await rpc('duplicatePreset', { sourceName: src, newName: dst });
      await refreshPresetsList();
      toast('Duplicated preset to: ' + dst, 'ok');
    } catch (e) { toast(e.message, 'err'); }
  });
  document.getElementById('btnDeletePreset').addEventListener('click', async () => {
    const name = document.getElementById('selPresetList').value;
    try {
      await rpc('deletePreset', { name });
      await refreshPresetsList();
      toast('Deleted preset: ' + name, 'ok');
    } catch (e) { toast(e.message, 'err'); }
  });
  document.getElementById('btnExportPreset').addEventListener('click', async () => {
    try {
      const r = await rpc('exportPreset', { name: document.getElementById('selPresetList').value });
      if (!r.cancelled) toast('Exported preset (webhook secrets stripped)', 'ok');
    } catch (e) { toast(e.message, 'err'); }
  });
  document.getElementById('btnImportPreset').addEventListener('click', async () => {
    try {
      const r = await rpc('importPreset', {});
      if (!r.cancelled) {
        await refreshPresetsList();
        toast('Imported preset: ' + (r.name || ''), 'ok');
      }
    } catch (e) { toast(e.message, 'err'); }
  });
  document.getElementById('btnComparePresets').addEventListener('click', async () => {
    try {
      const r = await rpc('comparePresets', {
        leftName: document.getElementById('selPresetCmpA').value,
        rightName: document.getElementById('selPresetCmpB').value
      });
      const tb = document.getElementById('presetDiffBody');
      const diffs = r.diffs || [];
      tb.innerHTML = diffs.length
        ? diffs.map((d) => `<tr><td class="mono">${d.fieldPath}</td><td class="mono">${d.leftValue}</td><td class="mono">${d.rightValue}</td></tr>`).join('')
        : '<tr><td colspan="3" class="empty-cell">No differences between selected presets</td></tr>';
    } catch (e) { toast(e.message, 'err'); }
  });

  document.getElementById('btnAddWebhook').addEventListener('click', async () => {
    const url = document.getElementById('whUrlInput').value.trim();
    const displayName = document.getElementById('whDisplayName').value.trim() || 'DualPack Webhook';
    if (!url) return toast('Enter a webhook HTTPS URL', 'err');
    try {
      const enc = await rpc('encryptWebhookUrl', { url, blockPrivateNetworks: true });
      webhookEndpoints.push({
        id: 'wh_' + Date.now(),
        display_name: displayName,
        provider: document.getElementById('whProvider').value,
        enabled: true,
        encrypted_url_b64: enc.encryptedUrlB64,
        redacted: enc.redacted,
        template_kind: document.getElementById('whTemplateKind').value,
        custom_template: document.getElementById('whCustomTemplate').value.trim(),
        delivery_modes: [document.getElementById('whDeliveryMode').value],
        event_filters: [],
        max_retries: 2,
        timeout_ms: 5000,
        cooldown_ms: 1000,
        rate_limit_per_min: 20,
        block_private_networks: true
      });
      document.getElementById('whUrlInput').value = '';
      renderWebhookTable();
      toast('Webhook URL encrypted via DPAPI and added', 'ok');
    } catch (e) { toast(e.message, 'err'); }
  });
  document.getElementById('btnPreviewWebhook').addEventListener('click', async () => {
    try {
      const r = await rpc('previewWebhook', {
        displayName: document.getElementById('whDisplayName').value.trim() || 'DualPack Webhook',
        provider: document.getElementById('whProvider').value,
        templateKind: document.getElementById('whTemplateKind').value,
        customTemplate: document.getElementById('whCustomTemplate').value.trim(),
        appName: document.getElementById('metaProductName').value.trim() || 'DualPack Bundle'
      });
      const box = document.getElementById('whPreviewBox');
      box.style.display = 'block';
      box.textContent = r.payload || '';
    } catch (e) { toast(e.message, 'err'); }
  });
  document.getElementById('btnTestWebhook').addEventListener('click', async () => {
    if (!webhookEndpoints.length) return toast('Add a webhook first', 'err');
    const ep = webhookEndpoints[webhookEndpoints.length - 1];
    try {
      const r = await rpc('testWebhook', {
        id: ep.id, displayName: ep.display_name, provider: ep.provider,
        encryptedUrlB64: ep.encrypted_url_b64, templateKind: ep.template_kind,
        customTemplate: ep.custom_template, timeoutMs: ep.timeout_ms,
        blockPrivateNetworks: ep.block_private_networks
      });
      toast('Test webhook delivered (HTTP ' + r.httpStatus + ')', 'ok');
    } catch (e) { toast('Webhook test failed: ' + e.message, 'err'); }
  });

  document.getElementById('btnRefreshProcStatus').addEventListener('click', async () => {
    try {
      const pol = collectProtectionPolicy();
      const r = await rpc('getProcessProtectionStatus', { processProtection: pol.process_protection });
      const snap = r.processSnapshot || {};
      const id = snap.identity || {};
      const aud = snap.accessAudit || {};
      document.getElementById('procIdentitySummary').textContent =
        `PID ${id.pid || '?'} (${id.executableName || ''}, ${id.architecture || ''}) · Created ${id.creationTimestamp || ''} · Elevated=${id.isElevated ? 'Admin' : 'Standard'} · Handles=${aud.openHandleCount || 0} · Status=${snap.protectionStatus || ''}`;
      const aclTb = document.getElementById('procAclBody');
      const entries = aud.entries || [];
      aclTb.innerHTML = entries.length
        ? entries.map((e) => `<tr><td class="mono">${e.trusteeSid}</td><td class="mono">${e.accessCategory}</td><td class="mono">${(e.classifiedRights || []).join(', ')}</td><td><span class="tag ${e.verificationStatus === 'verified' ? 'ok' : 'warn'}">${e.verificationStatus}</span></td></tr>`).join('')
        : '<tr><td colspan="4" class="empty-cell">No DACL entries returned</td></tr>';
      const kidTb = document.getElementById('childProcBody');
      const kids = r.childProcesses || [];
      kidTb.innerHTML = kids.length
        ? kids.map((k) => `<tr><td class="mono">#${k.slotIndex} (${k.label})</td><td class="mono">${k.identity?.pid || 0}</td><td class="mono truncate">${k.identity?.executableName || ''}</td><td><span class="tag ok">${k.protectionStatus}</span></td><td><span class="tag ${k.integrityStatus === 'Valid' ? 'ok' : 'err'}">${k.integrityStatus}</span></td><td class="mono">${k.runtimeStatus}</td><td class="mono">${k.lastVerification}</td></tr>`).join('')
        : '<tr><td colspan="7" class="empty-cell">No child processes recorded yet</td></tr>';
    } catch (e) { toast(e.message, 'err'); }
  });

  document.getElementById('btnRefreshEvents').addEventListener('click', async () => {
    try {
      const r = await rpc('getEventHistory', {});
      const tb = document.getElementById('eventHistoryBody');
      const evs = (r.events || []).slice().reverse();
      tb.innerHTML = evs.length
        ? evs.map((e) => `<tr><td class="mono">${e.timestamp}</td><td class="mono">${e.eventType}</td><td class="mono">${e.module}</td><td><span class="tag ${e.severity === 'critical' ? 'err' : (e.severity === 'warning' ? 'warn' : 'ok')}">${e.severity}</span></td><td>${e.evidence}</td></tr>`).join('')
        : '<tr><td colspan="5" class="empty-cell">No protection events recorded</td></tr>';
    } catch (e) { toast(e.message, 'err'); }
  });

  document.getElementById('btnRunProtDiag').addEventListener('click', async () => {
    try {
      const res = await rpc('runProtectionDiagnostics', { protectionPolicy: collectProtectionPolicy() });
      const asmt = res.assessment || {};
      const ws = res.windowsSnapshot || {};
      document.getElementById('protDiagSummary').textContent =
        `${asmt.allowed ? 'ALLOWED' : 'BLOCKED'} · Win Build ${ws.rtlBuild || '?'} (ntoskrnl=${ws.ntoskrnlBuild || '?'}, ${ws.architecture || '?'}) · ${res.signatureDbCount || 0} verified signatures · ${asmt.timestamp || ''}`;
      const tbody = document.getElementById('protDiagBody');
      tbody.innerHTML = '';
      for (const m of asmt.modules || []) {
        const tr = document.createElement('tr');
        const cls = m.blocked ? 'err' : (m.passed ? 'ok' : 'warn');
        const stLabel = m.blocked ? 'blocked' : (!m.enabled ? 'disabled' : (m.passed ? 'passed' : 'warning'));
        tr.innerHTML = `<td class="mono">${m.module}</td><td><span class="tag ${cls}">${stLabel}</span></td><td class="mono">${m.confidenceScore}/100</td><td>${m.summary}</td>`;
        tbody.appendChild(tr);
      }
      toast('Live system protection diagnostics completed', asmt.allowed ? 'ok' : 'err');
    } catch (err) {
      toast(err.message, 'err');
    }
  });
  document.getElementById('btnOpenOutputFolder').addEventListener('click', () => {
    if (state.lastOutputPath) rpc('openOutputFolder', { path: state.lastOutputPath });
  });
  document.getElementById('btnLaunchMonitored').addEventListener('click', async () => {
    if (!state.lastOutputPath) return;
    document.getElementById('btnLaunchMonitored').disabled = true;
    try {
      await rpc('launchMonitoredBundle', {
        path: state.lastOutputPath,
        passphrase: document.getElementById('passphraseInput').value
      });
    } catch (err) {
      document.getElementById('btnLaunchMonitored').disabled = false;
      toast(err.message, 'err');
    }
  });
  document.getElementById('buildExecutionLevel').addEventListener('change', (e) => {
    document.getElementById('uacPolicyHint').textContent = e.target.value === 'requireAdministrator'
      ? 'Embeds requireAdministrator manifest — Windows UAC prompt appears at launch'
      : 'Runs with caller permissions without UAC prompt';
  });

  document.getElementById('btnPickIconFile').addEventListener('click', async () => {
    const r = await rpc('pickFile', { filter: 'icon' });
    if (r.cancelled || !r.path) return;
    try {
      const ico = await rpc('inspectIcon', { path: r.path });
      state.iconMode = 'ico';
      state.iconPath = r.path;
      setIconPreview(ico.previewDataUrl, r.path.split(/[\\/]/).pop(), ico.frames);
    } catch (err) {
      toast(err.message, 'err');
    }
  });

  document.getElementById('btnExtractIconExe').addEventListener('click', async () => {
    const r = await rpc('pickFile', { filter: 'exe' });
    if (r.cancelled || !r.path) return;
    try {
      const ico = await rpc('extractIconFromExe', { path: r.path });
      state.iconMode = 'exe';
      state.iconPath = '';
      setIconPreview(ico.previewDataUrl, `Extracted from ${r.path.split(/[\\/]/).pop()}`, ico.frames);
    } catch (err) {
      toast(err.message, 'err');
    }
  });

  document.getElementById('btnRestoreDefaultIcon').addEventListener('click', async () => {
    await rpc('clearExtractedIcon');
    state.iconMode = 'default';
    state.iconPath = '';
    if (state.defaultIcon) {
      setIconPreview(state.defaultIcon.previewDataUrl, 'Default DualPack icon', state.defaultIcon.frames);
    }
  });

  document.getElementById('btnImportMetaFromExe').addEventListener('click', async () => {
    const r = await rpc('pickFile', { filter: 'exe' });
    if (r.cancelled || !r.path) return;
    try {
      const m = await rpc('readMetadataFromExe', { path: r.path });
      document.getElementById('metaProductName').value = m.productName || '';
      document.getElementById('metaFileDesc').value = m.fileDescription || '';
      document.getElementById('metaCompany').value = m.companyName || '';
      document.getElementById('metaInternal').value = m.internalName || '';
      document.getElementById('metaOrigFile').value = m.originalFilename || '';
      document.getElementById('metaProductVer').value = m.productVersion || '1.0.0.0';
      document.getElementById('metaFileVer').value = m.fileVersion || '1.0.0.0';
      document.getElementById('metaCopyright').value = m.copyright || '';
      document.getElementById('metaTrademarks').value = m.legalTrademarks || '';
      document.getElementById('metaComments').value = m.comments || '';
      if (m.languageId !== undefined) {
        const sel = document.getElementById('metaLanguage');
        const valStr = String(m.languageId);
        if ([...sel.options].some((o) => o.value === valStr)) sel.value = valStr;
      }
      toast('Imported metadata from executable', 'ok');
    } catch (err) {
      toast(err.message, 'err');
    }
  });

  document.querySelectorAll('#profileTabs .seg-btn').forEach((btn) => {
    btn.addEventListener('click', () => selectProfile(btn.dataset.profile));
  });
  document.getElementById('keyModeSelect').addEventListener('change', renderProtectionTable);

  document.getElementById('btnPickAnalyzeExe').addEventListener('click', async () => {
    const r = await rpc('pickFile', { filter: 'bundle' });
    if (r.cancelled || !r.path) return;
    try {
      const diag = await rpc('analyzeBinary', {
        path: r.path,
        passphrase: document.getElementById('passphraseInput').value
      });
      renderAnalysisReport(diag);
      toast(diag.overallPassed ? 'Bundle integrity verified' : 'PE inspected (see diagnostics)', diag.overallPassed ? 'ok' : 'info');
    } catch (err) {
      toast(err.message, 'err');
    }
  });

  document.getElementById('btnClearHistory').addEventListener('click', async () => {
    await rpc('clearHistory');
    state.history = [];
    renderDashboard();
    renderHistory();
  });

  document.getElementById('btnClearLogs').addEventListener('click', async () => {
    await rpc('clearLogs');
    document.getElementById('logConsole').innerHTML = '';
  });

  document.getElementById('btnSaveSettings').addEventListener('click', async () => {
    const settings = {
      customExtensions: document.getElementById('setCustomExts').value,
      defaultProfile: document.getElementById('setDefaultProfile').value
    };
    await rpc('saveSettings', { settings });
    toast('Settings saved', 'ok');
  });

  // Bootstrap initial state
  async function init() {
    try {
      const data = await rpc('getInitialState');
      state.history = data.history || [];
      state.settings = data.settings || {};
      state.defaultIcon = data.defaultIcon || null;
      state.protectionFeatures = data.protectionFeatures || [];
      state.protectionFlags = state.protectionFeatures.reduce((acc, f) => (f.enabled ? (acc | f.flagBit) : acc), 0);

      const dot = document.getElementById('sidebarEngineDot');
      const txt = document.getElementById('sidebarEngineText');
      if (data.runtimeStubReady && data.cngSelfTestOk) {
        dot.className = 'status-dot ok';
        txt.textContent = 'Engine & CNG ready';
        document.getElementById('statEngineState').textContent = 'Ready';
      } else {
        dot.className = 'status-dot err';
        txt.textContent = 'Runtime stub missing';
        document.getElementById('statEngineState').textContent = 'Stub missing';
      }

      if (state.settings.customExtensions) {
        document.getElementById('setCustomExts').value = state.settings.customExtensions;
      }
      if (state.settings.defaultProfile) {
        document.getElementById('setDefaultProfile').value = state.settings.defaultProfile;
        await selectProfile(state.settings.defaultProfile);
      } else {
        renderProtectionTable();
      }

      if (state.defaultIcon) {
        setIconPreview(state.defaultIcon.previewDataUrl, 'Default DualPack icon', state.defaultIcon.frames);
      }

      (data.logs || []).forEach(appendLogLine);
      renderDashboard();
      renderHistory();
    } catch (err) {
      toast('Failed initializing DualPack bridge: ' + err.message, 'err');
    }
  }

  init();
})();
