/* casspeed — Speed test UI */
/* Progressive enhancement: page works without this file (form POST fallback) */

(function () {
  'use strict';

  /* ── Constants ──────────────────────────────────────────────────── */
  /* Gauge arc length for a 180-degree semicircle at r=100 */
  /* Arc path used: from 180deg to 0deg on a 240x140 viewport */
  var GAUGE_ARC_LENGTH = 220;

  /* Max scale for gauge needle — anything above this shows as full */
  var GAUGE_MAX_MBPS = 1000;

  var translations = {};
  var toastRegion = document.getElementById('toast-container');
  var toastConfig = toastRegion ? toastRegion.dataset : {};
  try { translations = JSON.parse(toastConfig.homeTranslations || '{}'); } catch (_) {}
  var apiBase = toastConfig.apiBase || '/api/v1';
  var basePath = toastConfig.basePath || '';

  function t(key, values) {
    var value = translations;
    key.split('.').forEach(function (part) { value = value && value[part]; });
    value = typeof value === 'string' ? value : key;
    Object.keys(values || {}).forEach(function (name) {
      value = value.replace('{' + name + '}', values[name]);
    });
    return value;
  }

  function pagePath(path) {
    if (!path || path.indexOf('//') === 0 || /^[a-z][a-z0-9+.-]*:/i.test(path)) { return path; }
    if (basePath && (path === basePath || path.indexOf(basePath + '/') === 0)) { return path; }
    return path.charAt(0) === '/' ? basePath + path : basePath + '/' + path;
  }

  var sessionDraftKey = 'casspeed.session-draft.v1';
  var sessionExpiryDialog = document.getElementById('session-expired-dialog');
  var sessionExpiryAction = sessionExpiryDialog && sessionExpiryDialog.querySelector('[data-session-expired-action]');

  function sessionProtectedPage() {
    return sessionExpiryDialog && sessionExpiryDialog.getAttribute('data-session-protected') === 'true';
  }

  function sessionExpiredPage() {
    return sessionExpiryDialog && sessionExpiryDialog.getAttribute('data-session-expired') === 'true';
  }

  function sessionDraftFormSignature(form) {
    return [form.id || '', form.name || '', (form.method || 'get').toLowerCase(), form.action || ''].join('|');
  }

  function sessionDraftFormKey(form, forms, index) {
    var signature = sessionDraftFormSignature(form);
    var occurrence = 0;
    for (var previous = 0; previous < index; previous++) {
      if (sessionDraftFormSignature(forms[previous]) === signature) { occurrence++; }
    }
    return [signature, occurrence].join('|');
  }

  function readSessionDraft() {
    try {
      var raw = window.sessionStorage.getItem(sessionDraftKey);
      return raw ? JSON.parse(raw) : null;
    } catch (_) {
      return null;
    }
  }

  function saveSessionDraft(confirmed) {
    if (!sessionProtectedPage()) { return; }
    var forms = Array.prototype.slice.call(document.forms).filter(function (form) {
      return !form.matches('form[action*="/server/auth/login"]');
    });
    var draft = {
      path: window.location.pathname + window.location.search,
      confirmed: Boolean(confirmed),
      savedAt: Date.now(),
      forms: forms.map(function (form, formIndex) {
        return {
          key: sessionDraftFormKey(form, forms, formIndex),
          controls: Array.prototype.map.call(form.elements, function (control, index) {
            var type = (control.type || '').toLowerCase();
            var name = (control.name || '').toLowerCase();
            if (!control.name || control.disabled || /^(hidden|password|file|submit|button|reset|image)$/.test(type) || /(csrf|password|secret|token|credential|auth)/.test(name)) { return null; }
            if (type === 'checkbox' || type === 'radio') {
              return { index: index, type: type, value: control.value, checked: control.checked };
            }
            if (control.tagName === 'SELECT' && control.multiple) {
              return { index: index, type: 'select-multiple', values: Array.prototype.filter.call(control.options, function (option) { return option.selected; }).map(function (option) { return option.value; }) };
            }
            return { index: index, type: type, value: control.value };
          }).filter(Boolean)
        };
      })
    };
    try { window.sessionStorage.setItem(sessionDraftKey, JSON.stringify(draft)); } catch (_) {}
  }

  function restoreSessionDraft() {
    var draft = readSessionDraft();
    if (!draft) { return; }
    var expiredLogin = sessionExpiredPage();
    if (expiredLogin && Date.now() - draft.savedAt < 30 * 60 * 1000) {
      draft.confirmed = true;
      try { window.sessionStorage.setItem(sessionDraftKey, JSON.stringify(draft)); } catch (_) {}
      return;
    }
    if (!draft.confirmed || Date.now() - draft.savedAt >= 30 * 60 * 1000 || draft.path !== window.location.pathname + window.location.search) {
      try { window.sessionStorage.removeItem(sessionDraftKey); } catch (_) {}
      return;
    }
    var forms = Array.prototype.slice.call(document.forms).filter(function (form) {
      return !form.matches('form[action*="/server/auth/login"]');
    });
    draft.forms.forEach(function (saved) {
      var formIndex = forms.findIndex(function (candidate, index) {
        return sessionDraftFormKey(candidate, forms, index) === saved.key;
      });
      var form = forms[formIndex];
      if (!form) { return; }
      saved.controls.forEach(function (item) {
        var control = form.elements[item.index];
        if (!control || control.name.toLowerCase().match(/csrf|password|secret|token|credential|auth/)) { return; }
        if (item.type === 'checkbox' || item.type === 'radio') {
          if (control.value === item.value) { control.checked = item.checked; }
        } else if (item.type === 'select-multiple') {
          Array.prototype.forEach.call(control.options, function (option) { option.selected = item.values.indexOf(option.value) !== -1; });
        } else if (typeof item.value === 'string') {
          control.value = item.value;
        }
      });
    });
    try { window.sessionStorage.removeItem(sessionDraftKey); } catch (_) {}
  }

  function sessionLoginURL() {
    var loginURL = new URL(pagePath('/server/auth/login'), window.location.origin);
    loginURL.searchParams.set('redirect', window.location.pathname + window.location.search);
    loginURL.searchParams.set('session_expired', '1');
    return loginURL.pathname + loginURL.search;
  }

  function showSessionExpiryDialog() {
    if (!sessionExpiryDialog || typeof sessionExpiryDialog.showModal !== 'function') { return; }
    saveSessionDraft(true);
    if (sessionExpiryAction) {
      var expiredLogin = sessionExpiredPage();
      sessionExpiryAction.href = expiredLogin ? (sessionExpiryDialog.getAttribute('data-session-expired-url') || '#username') : sessionLoginURL();
    }
    if (sessionExpiryDialog.open && sessionExpiredPage()) { sessionExpiryDialog.close(); }
    if (!sessionExpiryDialog.open) { sessionExpiryDialog.showModal(); }
    if (sessionExpiryAction) { sessionExpiryAction.focus(); }
  }

  document.addEventListener('submit', function () { saveSessionDraft(false); }, true);
  document.addEventListener('DOMContentLoaded', function () {
    restoreSessionDraft();
    if (sessionExpiredPage()) {
      showSessionExpiryDialog();
    }
  });
  window.addEventListener('pageshow', function () { restoreSessionDraft(); });
  if (sessionExpiryDialog) {
    sessionExpiryDialog.addEventListener('cancel', function (event) { event.preventDefault(); });
  }
  if (sessionExpiryAction) {
    sessionExpiryAction.addEventListener('click', function (event) {
      if (!sessionExpiredPage()) { return; }
      event.preventDefault();
      if (sessionExpiryDialog && sessionExpiryDialog.open) { sessionExpiryDialog.close(); }
      var username = document.getElementById('username');
      if (username) { username.focus(); }
    });
  }

  if (typeof window.fetch === 'function') {
    var nativeFetch = window.fetch.bind(window);
    var renderedBuildNode = document.querySelector('meta[name="build-stamp"]');
    var renderedBuild = renderedBuildNode ? renderedBuildNode.content : '';
    var buildLabels = {};
    try { buildLabels = JSON.parse((document.getElementById('toast-container') || {}).dataset.offlineStrings || '{}'); } catch (_) {}
    var buildUpdateButton = null;
    var pendingBuild = '';
    var buildReloading = false;

    function hasDirtyPageForm() {
      return Array.prototype.some.call(document.forms, function (form) {
        if (form.classList.contains('theme-toggle-form') || /\/server\/consent(?:\?|$)/.test(form.action || '')) return false;
        return Array.prototype.some.call(form.elements, function (control) {
          if (control.disabled || control.type === 'button' || control.type === 'submit' || control.type === 'reset') return false;
          if (control.type === 'checkbox' || control.type === 'radio') return control.checked !== control.defaultChecked;
          if (control.tagName === 'SELECT') return Array.prototype.some.call(control.options, function (option) { return option.selected !== option.defaultSelected; });
          return control.value !== control.defaultValue;
        });
      });
    }

    function showBuildUpdate(stamp) {
      pendingBuild = stamp;
      if (!buildUpdateButton) {
        var slot = document.getElementById('site-banner-slot') || document.body;
        var banner = document.createElement('div');
        banner.className = 'site-banner site-banner-info';
        banner.setAttribute('role', 'status');
        var label = document.createElement('span');
        label.textContent = buildLabels.update_available || 'A new version is available.';
        buildUpdateButton = document.createElement('button');
        buildUpdateButton.className = 'btn btn-primary btn-sm';
        buildUpdateButton.type = 'button';
        buildUpdateButton.textContent = buildLabels.reload || buildLabels.update_now || 'Reload';
        buildUpdateButton.addEventListener('click', reloadForBuild);
        banner.append(label, buildUpdateButton);
        slot.prepend(banner);
      }
      buildUpdateButton.hidden = !hasDirtyPageForm();
    }

    function reloadForBuild() {
      if (!pendingBuild || buildReloading) return;
      try { window.sessionStorage.setItem('casspeed_recovered', pendingBuild); } catch (_) {}
      buildReloading = true;
      window.location.reload();
    }

    document.addEventListener('input', function () {
      if (pendingBuild && hasDirtyPageForm()) buildUpdateButton.hidden = false;
    }, true);
    document.addEventListener('change', function () {
      if (pendingBuild && hasDirtyPageForm()) buildUpdateButton.hidden = false;
    }, true);
    document.addEventListener('DOMContentLoaded', function () {
      try {
        if (window.sessionStorage.getItem('casspeed_recovered') === renderedBuild) window.sessionStorage.removeItem('casspeed_recovered');
      } catch (_) {}
    });

    window.fetch = function (input, init) {
      var requestURL;
      var authorization = '';
      try {
        requestURL = new URL(typeof input === 'string' ? input : input.url, window.location.href);
        var requestHeaders = new Headers((init && init.headers) || (input && input.headers) || {});
        authorization = requestHeaders.get('Authorization') || '';
      } catch (_) {}
      return nativeFetch(input, init).then(function (response) {
        var responseBuild = response.headers.get('X-Build');
        if (renderedBuild && responseBuild && responseBuild !== renderedBuild) {
          var recovered = '';
          try { recovered = window.sessionStorage.getItem('casspeed_recovered') || ''; } catch (_) {}
          if (recovered !== responseBuild) {
            if (hasDirtyPageForm()) showBuildUpdate(responseBuild);
            else {
              try { window.sessionStorage.setItem('casspeed_recovered', responseBuild); } catch (_) {}
              if (!buildReloading) { buildReloading = true; window.setTimeout(function () { window.location.reload(); }, 0); }
            }
          }
        }
        if (sessionProtectedPage() && requestURL && requestURL.origin === window.location.origin && !authorization && response.status === 401 && response.headers.get('X-Session-Expired') === 'true') {
          showSessionExpiryDialog();
        }
        return response;
      });
    };
  }

  /* ── DOM references (set once on DOMContentLoaded) ─────────────── */
  var startBtn, testAgainBtn;
  var progressSection, progressFill, progressPct, progressStage;
  var phaseSteps;
  var statusMsg;
  var resultsSection, shareSection;
  var progressFillAnimation = null;
  var dlValue, ulValue, pingValue, jitterValue, lossValue;
  var liveNumber, liveUnit, liveStage;
  var gaugeArcAnimation = null;
  var gaugeArc, gaugeValue, gaugeUnit, gaugeLabel;
  var shareInput, shareCopyBtn;
  var shareCreateBtn, resultID, testSettings;
  var noJsFallback;

  /* ── State ──────────────────────────────────────────────────────── */
  var ws = null;
  var isRunning = false;
  /* Last known speed per stage, so we can display final even if WS has no result payload */
  var stageResults = { ping: 0, download: 0, upload: 0, jitter: 0, packetLoss: 0 };

  /* ── Init ───────────────────────────────────────────────────────── */
  document.addEventListener('DOMContentLoaded', function () {
    cacheElements();
    bindEvents();
    initNavigationMenu();

    /* Hide no-JS fallback now that JS is running */
    if (noJsFallback) {
      noJsFallback.hidden = true;
    }
  });

  function initNavigationMenu() {
    var checkbox = document.querySelector('.nav-checkbox');
    var navLinks = document.querySelector('.nav-links');
    var panel = document.querySelector('.nav-panel');
    if (!checkbox || !navLinks || !panel) { return; }

    var inertNodes = [];
    var resizePending = false;
    panel.inert = !checkbox.checked;

    function setBackgroundInert(open) {
      if (open) {
        inertNodes = [];
        Array.prototype.forEach.call(document.body.children, function (node) {
          if (node === checkbox || node === panel || node.classList.contains('nav-overlay') || node.classList.contains('site-header')) { return; }
          inertNodes.push({ node: node, inert: node.inert });
          node.inert = true;
        });
        inertNodes.push({ node: navLinks, inert: navLinks.inert });
        navLinks.inert = true;
        return;
      }
      inertNodes.forEach(function (entry) { entry.node.inert = entry.inert; });
      inertNodes = [];
    }

    function focusableElements() {
      return Array.prototype.filter.call(panel.querySelectorAll('a[href], button:not([disabled]), input:not([disabled]), select:not([disabled]), textarea:not([disabled]), [tabindex]:not([tabindex="-1"])'), function (element) {
        return element.getClientRects().length > 0 && !element.closest('[inert]');
      });
    }

    function onMenuChange() {
      var open = checkbox.checked;
      panel.inert = !open;
      setBackgroundInert(open);
      if (open) {
        var first = focusableElements()[0];
        if (first) { first.focus(); }
        else { panel.focus(); }
        return;
      }
      checkbox.focus();
    }

    checkbox.addEventListener('change', onMenuChange);
    document.addEventListener('keydown', function (event) {
      if (!checkbox.checked) { return; }
      if (event.key === 'Escape') {
        event.preventDefault();
        checkbox.checked = false;
        onMenuChange();
        return;
      }
      if (event.key !== 'Tab') { return; }
      var focusable = focusableElements();
      if (focusable.length === 0) {
        event.preventDefault();
        panel.focus();
        return;
      }
      var first = focusable[0];
      var last = focusable[focusable.length - 1];
      if (event.shiftKey && (document.activeElement === first || !panel.contains(document.activeElement))) {
        event.preventDefault();
        last.focus();
      } else if (!event.shiftKey && (document.activeElement === last || !panel.contains(document.activeElement))) {
        event.preventDefault();
        first.focus();
      }
    });

    function updateMenuForViewport() {
      if (resizePending) { return; }
      resizePending = true;
      window.requestAnimationFrame(function () {
        resizePending = false;
        var root = document.documentElement;
        var wide = window.matchMedia('(min-width: 768px)').matches;
        root.classList.remove('nav-collapsed');
        if (!wide) {
          if (checkbox.checked) {
            checkbox.checked = false;
            onMenuChange();
          }
          return;
        }
        var links = navLinks.querySelectorAll('a');
        var totalWidth = 0;
        Array.prototype.forEach.call(links, function (link) { totalWidth += link.getBoundingClientRect().width; });
        var style = window.getComputedStyle(navLinks);
        var gap = parseFloat(style.columnGap) || parseFloat(style.gap) || 0;
        if (links.length > 1) { totalWidth += gap * (links.length - 1); }
        var availableWidth = navLinks.getBoundingClientRect().width;
        if (totalWidth > availableWidth + 1) {
          root.classList.add('nav-collapsed');
        } else if (checkbox.checked) {
          checkbox.checked = false;
          onMenuChange();
        }
      });
    }

    window.addEventListener('resize', updateMenuForViewport, { passive: true });
    updateMenuForViewport();
  }

  function cacheElements() {
    startBtn        = document.getElementById('startBtn');
    testAgainBtn    = document.getElementById('testAgainBtn');
    progressSection = document.getElementById('progressSection');
    progressFill    = document.getElementById('progressFill');
    progressPct     = document.getElementById('progressPct');
    progressStage   = document.getElementById('progressStage');
    phaseSteps      = document.querySelectorAll('[data-phase]');
    statusMsg       = document.getElementById('statusMsg');
    resultsSection  = document.getElementById('resultsSection');
    shareSection    = document.getElementById('shareSection');
    dlValue         = document.getElementById('dlValue');
    ulValue         = document.getElementById('ulValue');
    pingValue       = document.getElementById('pingValue');
    jitterValue     = document.getElementById('jitterValue');
    lossValue       = document.getElementById('lossValue');
    liveNumber      = document.getElementById('liveNumber');
    liveUnit        = document.getElementById('liveUnit');
    liveStage       = document.getElementById('liveStage');
    gaugeArc        = document.getElementById('gaugeArc');
    gaugeValue      = document.getElementById('gaugeValue');
    gaugeUnit       = document.getElementById('gaugeUnitText');
    gaugeLabel      = document.getElementById('gaugeLabelText');
    shareInput      = document.getElementById('shareInput');
    shareCopyBtn    = document.getElementById('shareCopyBtn');
    shareCreateBtn  = document.getElementById('shareCreateBtn');
    noJsFallback    = document.getElementById('noJsFallback');
  }

  function bindEvents() {
    var themeCycle = ['dark', 'light', 'auto'];
    document.querySelectorAll('.theme-toggle-form').forEach(function (form) {
      form.addEventListener('submit', function () {
        var match = document.documentElement.className.match(/theme-(dark|light|auto)/);
        var current = match ? match[1] : 'dark';
        var index = themeCycle.indexOf(current);
        var next = themeCycle[(index + 1) % themeCycle.length];
        document.documentElement.className = 'theme-' + next;
      });
    });
    if (startBtn) {
      startBtn.addEventListener('click', startTest);
    }
    if (testAgainBtn) {
      testAgainBtn.addEventListener('click', resetUI);
    }
    if (shareCopyBtn) {
      shareCopyBtn.addEventListener('click', copyShareLink);
    }
    if (shareCreateBtn) {
      shareCreateBtn.addEventListener('click', createShareLink);
    }
  }

  /* ── Speed test ─────────────────────────────────────────────────── */
  function startTest() {
    if (isRunning) { return; }
    isRunning = true;

    stageResults = { ping: 0, download: 0, upload: 0, jitter: 0, packetLoss: 0 };

    /* UI: show progress, hide results */
    if (startBtn) {
      startBtn.disabled = true;
      startBtn.textContent = t('testing');
    }
    if (progressSection) {
      progressSection.classList.add('is-visible');
    }
    if (resultsSection) {
      resultsSection.classList.remove('is-visible');
    }
    if (shareSection) {
      shareSection.classList.remove('is-visible');
    }

    setStatus(t('connecting_server'));
    setPhase(null);
    updateProgress(0, t('connecting'));

    fetch(apiBase + '/speed-tests', { method: 'POST', credentials: 'same-origin', headers: { 'Accept': 'application/json' } })
      .then(function (response) {
        return response.json().then(function (body) {
          if (!response.ok || !body.ok || !body.data || !body.data.test_id) {
            throw new Error(t('could_not_start'));
          }
          resultID = body.data.test_id;
          testSettings = body.data;
          openProgressSocket(resultID, testSettings);
        });
      })
      .catch(function () { onError(t('could_not_start_retry')); });
  }

  function openProgressSocket(testID, settings) {
    var wsURL = (location.protocol === 'https:' ? 'wss://' : 'ws://') + location.host +
      apiBase + '/speed-tests/' + encodeURIComponent(testID) + '/status';
    try {
      ws = new WebSocket(wsURL);
    } catch (_) {
      onError(t('websocket_failed'));
      return;
    }

    ws.addEventListener('open', function () {
      runBrowserTest(testID, settings);
    });

    ws.addEventListener('message', function (evt) {
      var data;
      try {
        data = JSON.parse(evt.data);
      } catch (_) {
        return;
      }
      handleMessage(data);
    });

    ws.addEventListener('error', function () {
      onError(t('connection_lost'));
    });

    ws.addEventListener('close', function () {
      if (isRunning) {
        /* Closed before "complete" message — treat as error */
        onError(t('connection_closed'));
      }
    });
  }

  async function runBrowserTest(testID, settings) {
    try {
      setPhase('ping');
      setStatus(t('measuring_latency'));
      var pingSamples = [];
      var failedPings = 0;
      for (var i = 0; i < 10; i++) {
        var pingStart = performance.now();
        try {
          var pingResponse = await fetch(apiBase + '/server/healthz?probe=' + i + '-' + Date.now(), {
            cache: 'no-store',
            credentials: 'same-origin',
            headers: { 'Accept': 'application/json', 'Cache-Control': 'no-cache' }
          });
          await pingResponse.arrayBuffer();
          if (!pingResponse.ok) { throw new Error(t('latency_request_failed')); }
          pingSamples.push(performance.now() - pingStart);
        } catch (_) {
          failedPings++;
        }
        handleMessage({ stage: 'ping', progress: (i + 1) / 10, speed: average(pingSamples) });
      }
      if (pingSamples.length === 0) { throw new Error(t('could_not_measure_latency')); }
      var ping = average(pingSamples);
      var jitter = deviation(pingSamples, ping);
      var packetLoss = failedPings * 10;

      var duration = Number(settings.duration_seconds) || 10;
      var threads = Math.max(1, Math.min(Number(settings.threads) || 4, 16));
      var chunkSize = Math.max(65536, Math.min(Number(settings.chunk_size) || 1048576, 16777216));
      var download = await measureTransfer(testID, 'download', duration, threads, chunkSize);
      var upload = await measureTransfer(testID, 'upload', duration, threads, chunkSize);
      if (!ws || ws.readyState !== WebSocket.OPEN) { throw new Error(t('connection_lost')); }
      ws.send(JSON.stringify({
        type: 'result',
        download_mbps: download,
        upload_mbps: upload,
        ping_ms: ping,
        jitter_ms: jitter,
        packet_loss: packetLoss
      }));
    } catch (error) {
      onError(error.message || t('test_failed'));
    }
  }

  async function measureTransfer(testID, stage, durationSeconds, threads, chunkSize) {
    setPhase(stage);
    setStatus(t('measuring_stage_speed', { stage: stageLabel(stage) }));
    var started = performance.now();
    var deadline = started + durationSeconds * 1000;
    var bytesTransferred = 0;
    var requestID = 0;
    var uploadRequests = 0;
    var maxUploadRequests = 7;
    var downloadRequests = 0;
    var maxDownloadRequests = 100;
    var payload = null;
    if (stage === 'upload') {
      var randomChunk = new Uint8Array(65536);
      if (window.crypto && window.crypto.getRandomValues) {
        window.crypto.getRandomValues(randomChunk);
      } else {
        throw new Error(t('secure_test_data'));
      }
      var parts = [];
      for (var part = 0; part < Math.ceil(chunkSize / randomChunk.byteLength); part++) { parts.push(randomChunk); }
      payload = new Blob(parts, { type: 'application/octet-stream' });
    }
    var timer = window.setInterval(function () {
      var elapsed = Math.max((performance.now() - started) / 1000, 0.001);
      var speed = bytesTransferred * 8 / elapsed / 1000000;
      var progress = Math.min((performance.now() - started) / (durationSeconds * 1000), 1);
      handleMessage({ stage: stage, progress: progress, speed: speed });
    }, 200);
    async function worker() {
      while (performance.now() < deadline && isRunning && ws && ws.readyState === WebSocket.OPEN) {
        if (stage === 'upload') {
          if (uploadRequests >= maxUploadRequests) { return; }
          uploadRequests++;
        } else {
          if (downloadRequests >= maxDownloadRequests) { return; }
          downloadRequests++;
        }
        var url = apiBase + '/speed-tests/' + encodeURIComponent(testID);
        var options = { method: 'GET', cache: 'no-store', credentials: 'same-origin', headers: { 'Cache-Control': 'no-cache' } };
        if (stage === 'download') {
          url += '/download?bytes=' + chunkSize + '&request=' + (requestID++);
        } else {
          url += '/uploads';
          options.method = 'POST';
          options.body = payload;
          options.headers['Content-Type'] = 'application/octet-stream';
        }
        try {
          var response = await fetch(url, options);
          if (!response.ok) { throw new Error(t('stage_transfer_failed', { stage: stageLabel(stage) })); }
          if (stage === 'download') {
            var downloaded = await response.arrayBuffer();
            bytesTransferred += downloaded.byteLength;
          } else {
            var accepted = await response.json();
            if (!accepted.ok || !accepted.data) { throw new Error(t('upload_transfer_failed')); }
            bytesTransferred += accepted.data.bytes;
          }
        } catch (_) {
          throw new Error(t('stage_transfer_failed', { stage: stageLabel(stage) }));
        }
      }
    }
    try {
      var workers = [];
      for (var index = 0; index < threads; index++) { workers.push(worker()); }
      await Promise.all(workers);
    } finally {
      window.clearInterval(timer);
    }
    var elapsedSeconds = Math.max((performance.now() - started) / 1000, 0.001);
    return bytesTransferred * 8 / elapsedSeconds / 1000000;
  }

  function average(values) {
    if (!values.length) { return 0; }
    return values.reduce(function (sum, value) { return sum + value; }, 0) / values.length;
  }

  function deviation(values, mean) {
    if (values.length < 2) { return 0; }
    var variance = values.reduce(function (sum, value) {
      return sum + Math.pow(value - mean, 2);
    }, 0) / values.length;
    return Math.sqrt(variance);
  }

  function handleMessage(data) {
    var stage    = data.stage || '';
    var progress = typeof data.progress === 'number' ? data.progress : 0;
    var speed    = typeof data.speed === 'number' ? data.speed : 0;

    if (stage === 'error') {
      onError(data.message || t('test_failed'));
      return;
    }

    if (stage === 'complete') {
      onComplete(data);
      return;
    }

    /* Track per-stage peak speeds */
    if (stage === 'ping' && speed > 0) {
      stageResults.ping = speed;
    }
    if (stage === 'download' && speed > 0) {
      stageResults.download = speed;
    }
    if (stage === 'upload' && speed > 0) {
      stageResults.upload = speed;
    }

    setPhase(stage);

    var stagePct = 0;
    if (stage === 'ping') {
      stagePct = progress * 0.15;
    } else if (stage === 'download') {
      stagePct = 0.15 + progress * 0.45;
    } else if (stage === 'upload') {
      stagePct = 0.60 + progress * 0.40;
    }

    updateProgress(stagePct, stageLabel(stage));
    setStatus(stage === 'ping' ? t('measuring_latency') : t('measuring_stage_speed', { stage: stageLabel(stage) }));

    /* Live speed readout */
    if (stage === 'ping') {
      setLiveSpeed(speed, 'ms', t('ping'));
      updateGauge(Math.min(speed / 200, 1), speed, 'ms', t('ping'));
    } else {
      setLiveSpeed(speed, 'Mbps', stageLabel(stage));
      updateGauge(Math.min(speed / GAUGE_MAX_MBPS, 1), speed, 'Mbps', stageLabel(stage));
    }
  }

  function onComplete(data) {
    isRunning = false;
    if (ws) { ws.close(); ws = null; }

    /* Use WS payload values if server sends them; otherwise use tracked values */
    var dl   = typeof data.download_mbps === 'number' ? data.download_mbps : stageResults.download;
    var ul   = typeof data.upload_mbps   === 'number' ? data.upload_mbps   : stageResults.upload;
    var ping = typeof data.ping_ms       === 'number' ? data.ping_ms       : stageResults.ping;
    var jit  = typeof data.jitter_ms     === 'number' ? data.jitter_ms     : (stageResults.jitter || 0);
    var loss = typeof data.packet_loss   === 'number' ? data.packet_loss   : (stageResults.packetLoss || 0);
    var shareCode = data.share_code || '';
    resultID = data.test_id || '';

    updateProgress(1, t('complete'));
    setPhaseAllDone();
    setStatus(t('test_complete'));

    /* Populate result cards */
    setText(dlValue,     fmt(dl, 2));
    setText(ulValue,     fmt(ul, 2));
    setText(pingValue,   fmt(ping, 1));
    setText(jitterValue, fmt(jit, 1));
    setText(lossValue,   fmt(loss, 1) + '%');

    /* Show results */
    if (resultsSection) {
      resultsSection.classList.add('is-visible');
    }

    /* Share link */
    if (shareSection) {
      shareSection.classList.add('is-visible');
    }
    if (shareCode && shareInput) {
      shareInput.value = location.protocol + '//' + location.host + pagePath('/shares/' + shareCode);
      if (shareCreateBtn) { shareCreateBtn.hidden = true; }
      if (shareCopyBtn) { shareCopyBtn.hidden = false; }
    }

    /* Reset button */
    if (startBtn) {
      startBtn.hidden = true;
    }
    if (testAgainBtn) {
      testAgainBtn.hidden = false;
    }

    /* Final gauge showing download speed */
    updateGauge(Math.min(dl / GAUGE_MAX_MBPS, 1), dl, 'Mbps', t('download'));
    setLiveSpeed(dl, 'Mbps', t('download'));
  }

  function onError(msg) {
    isRunning = false;
    if (ws) { try { ws.close(); } catch (_) {} ws = null; }

    setStatus(msg);
    if (statusMsg) {
      statusMsg.classList.add('is-error');
    }

    if (startBtn) {
      startBtn.disabled = false;
      startBtn.textContent = t('start');
    }
    if (progressSection) {
      progressSection.classList.remove('is-visible');
    }

    showToast(msg, 'error');
  }

  function resetUI() {
    stageResults = { ping: 0, download: 0, upload: 0, jitter: 0, packetLoss: 0 };

    if (resultsSection)  { resultsSection.classList.remove('is-visible'); }
    if (shareSection)    { shareSection.classList.remove('is-visible'); }
    if (progressSection) { progressSection.classList.remove('is-visible'); }
    if (shareInput)      { shareInput.value = ''; }
    if (shareCreateBtn)  { shareCreateBtn.hidden = false; shareCreateBtn.disabled = false; }
    if (shareCopyBtn)    { shareCopyBtn.hidden = true; }
    resultID = '';

    if (startBtn) {
      startBtn.hidden = false;
      startBtn.disabled = false;
      startBtn.textContent = t('start');
    }
    if (testAgainBtn) {
      testAgainBtn.hidden = true;
    }

    setStatus('');
    updateProgress(0, '');
    setPhase(null);
    setLiveSpeed(0, 'Mbps', '');
    updateGauge(0, 0, 'Mbps', t('speed'));
  }

  /* ── UI helpers ─────────────────────────────────────────────────── */

  function stageLabel(stage) {
    var labels = { ping: t('ping'), download: t('download'), upload: t('upload') };
    return labels[stage] || t('speed');
  }

  function updateProgress(fraction, label) {
    var pct = Math.round(Math.min(Math.max(fraction, 0), 1) * 100);
    if (progressFill) {
      if (progressFillAnimation) { progressFillAnimation.cancel(); }
      progressFillAnimation = progressFill.animate(
        [{ transform: 'scaleX(' + (pct / 100) + ')' }],
        { duration: 0, fill: 'forwards' }
      );
    }
    if (progressPct)   { progressPct.textContent = pct + '%'; }
    if (progressStage && label) { progressStage.textContent = label; }
  }

  function setPhase(active) {
    if (!phaseSteps) { return; }
    var phases = ['ping', 'download', 'upload'];
    var activeIdx = phases.indexOf(active);

    phaseSteps.forEach(function (el) {
      var phase = el.dataset.phase;
      var idx   = phases.indexOf(phase);
      el.classList.remove('is-active', 'is-done');
      if (phase === active) {
        el.classList.add('is-active');
      } else if (activeIdx >= 0 && idx < activeIdx) {
        el.classList.add('is-done');
      }
    });
  }

  function setPhaseAllDone() {
    if (!phaseSteps) { return; }
    phaseSteps.forEach(function (el) {
      el.classList.remove('is-active');
      el.classList.add('is-done');
    });
  }

  function setStatus(msg) {
    if (!statusMsg) { return; }
    statusMsg.textContent = msg;
    if (!msg) { statusMsg.classList.remove('is-error'); }
  }

  function setLiveSpeed(speed, unit, stage) {
    if (liveNumber) { liveNumber.textContent = speed > 0 ? fmt(speed, speed < 10 ? 1 : 0) : '--'; }
    if (liveUnit)   { liveUnit.textContent = unit; }
    if (liveStage)  { liveStage.textContent = stage; }
  }

  function updateGauge(fraction, speed, unit, label) {
    if (!gaugeArc) { return; }
    var offset = GAUGE_ARC_LENGTH * (1 - Math.min(Math.max(fraction, 0), 1));
    if (gaugeArcAnimation) { gaugeArcAnimation.cancel(); }
    gaugeArcAnimation = gaugeArc.animate(
      [{ strokeDashoffset: offset + 'px' }],
      { duration: 0, fill: 'forwards' }
    );
    if (gaugeValue) { gaugeValue.textContent = speed > 0 ? fmt(speed, speed < 10 ? 1 : 0) : '--'; }
    if (gaugeUnit)  { gaugeUnit.textContent = unit; }
    if (gaugeLabel) { gaugeLabel.textContent = label; }
  }

  function setText(el, text) {
    if (el) { el.textContent = text; }
  }

  function fmt(n, decimals) {
    if (typeof n !== 'number' || isNaN(n)) { return '--'; }
    return n.toFixed(decimals);
  }

  /* ── Copy share link ─────────────────────────────────────────────── */
  function copyShareLink() {
    if (!shareInput || !shareCopyBtn) { return; }
    var url = shareInput.value;
    if (!url) { return; }

    if (navigator.clipboard && navigator.clipboard.writeText) {
      navigator.clipboard.writeText(url).then(function () {
        showCopied();
      }).catch(function () {
        fallbackCopy(url);
      });
    } else {
      fallbackCopy(url);
    }
  }

  function createShareLink() {
    if (!resultID || !shareCreateBtn) { return; }
    shareCreateBtn.disabled = true;
    fetch(apiBase + '/speed-tests/' + encodeURIComponent(resultID) + '/shares', {
      method: 'POST',
      credentials: 'same-origin',
      headers: { 'Accept': 'application/json' }
    }).then(function (response) {
      return response.json().then(function (body) {
        if (!response.ok || !body.ok || !body.data || !body.data.url) {
          throw new Error(t('unable_to_create_share'));
        }
        shareInput.value = location.protocol + '//' + location.host + pagePath(body.data.url);
        shareCreateBtn.hidden = true;
        shareCopyBtn.hidden = false;
      });
    }).catch(function () {
      setStatus(t('unable_to_create_share'));
      shareCreateBtn.disabled = false;
    });
  }

  function fallbackCopy(text) {
    shareInput.select();
    try {
      document.execCommand('copy');
      showCopied();
    } catch (_) {
      showToast(t('copy_manually'), 'info');
    }
  }

  function showCopied() {
    if (!shareCopyBtn) { return; }
    var orig = shareCopyBtn.textContent;
    shareCopyBtn.textContent = t('copied');
    shareCopyBtn.classList.add('is-copied');
    showToast(t('share_copied'), 'success');
    setTimeout(function () {
      shareCopyBtn.textContent = orig;
      shareCopyBtn.classList.remove('is-copied');
    }, 2000);
  }

  /* ── Toast ───────────────────────────────────────────────────────── */
  var toastQueue = [];
  var toastRecords = Object.create(null);
  var nextToastID = 0;
  var toastLimit = 5;

  function toastDuration(type) {
    var styles = window.getComputedStyle(document.documentElement);
    var key = type === 'warning' ? '--toast-duration-warning' : '--toast-duration';
    var value = parseFloat(styles.getPropertyValue(key));
    if (!Number.isFinite(value) || value < 0) { value = type === 'warning' ? 5 : 3; }
    return type === 'error' ? 0 : value * 1000;
  }

  function showToast(message, type) {
    var container = document.getElementById('toast-container');
    if (!container) { return ''; }
    type = /^(success|info|warning|error)$/.test(type || '') ? type : 'info';
    var id = 'toast-' + (++nextToastID);
    var toast = document.createElement('div');
    toast.className = 'toast toast-' + type;
    toast.dataset.toastId = id;
    toast.setAttribute('role', 'alert');
    toast.setAttribute('aria-live', 'polite');
    var icons = { success: '✓', info: 'ℹ', warning: '⚠', error: '✗' };
    var icon = document.createElement('span');
    icon.className = 'toast-icon';
    icon.setAttribute('aria-hidden', 'true');
    icon.textContent = icons[type];
    var text = document.createElement('span');
    text.className = 'toast-message';
    text.textContent = String(message == null ? '' : message);
    var close = document.createElement('button');
    close.type = 'button';
    close.className = 'toast-close';
    close.setAttribute('aria-label', toastConfig.toastDismiss || 'Dismiss');
    close.textContent = '×';
    close.addEventListener('click', function () { dismissToast(id); });
    var duration = toastDuration(type);
    if (duration === 0) { toast.classList.add('toast-manual'); }
    var progress = document.createElement('span');
    progress.className = 'toast-progress';
    progress.setAttribute('aria-hidden', 'true');
    toast.append(icon, text, close, progress);
    var record = { id: id, node: toast, progress: progress, remaining: duration, duration: duration, progressScale: 1, progressAnimation: null, started: 0, timer: 0, queued: true };
    toastRecords[id] = record;
    toast.addEventListener('mouseenter', function () { pauseToast(record); });
    toast.addEventListener('mouseleave', function () { resumeToast(record); });
    toast.addEventListener('focusin', function () { pauseToast(record); });
    toast.addEventListener('focusout', function (event) {
      if (!toast.contains(event.relatedTarget)) { resumeToast(record); }
    });
    toast.addEventListener('click', function (event) {
      if (!event.target.closest('button,a,input,select,textarea')) { dismissToast(id); }
    });
    toastQueue.unshift(record);
    drainToastQueue(container);
    return id;
  }

  function drainToastQueue(container) {
    while (container.children.length < toastLimit && toastQueue.length) {
      var record = toastQueue.shift();
      if (!record || !toastRecords[record.id]) { continue; }
      record.queued = false;
      container.prepend(record.node);
      resumeToast(record);
    }
  }

  function pauseToast(record) {
    if (!record || record.queued || !record.timer || !record.remaining) { return; }
    window.clearTimeout(record.timer);
    record.timer = 0;
    record.remaining = Math.max(0, record.remaining - (Date.now() - record.started));
    record.progressScale = record.duration > 0 ? record.remaining / record.duration : 0;
    if (record.progressAnimation) {
      record.progressAnimation.cancel();
      record.progressAnimation = null;
    }
  }

  function resumeToast(record) {
    if (!record || record.queued || !record.remaining || record.timer) { return; }
    if (record.progressAnimation) { record.progressAnimation.cancel(); }
    record.progressAnimation = record.progress.animate(
      [
        { transform: 'scaleX(' + record.progressScale + ')' },
        { transform: 'scaleX(0)' },
      ],
      { duration: record.remaining, easing: 'linear', fill: 'forwards' }
    );
    record.started = Date.now();
    record.timer = window.setTimeout(function () { dismissToast(record.id); }, record.remaining);
  }

  function dismissToast(id) {
    var record = toastRecords[id];
    if (!record) { return false; }
    delete toastRecords[id];
    window.clearTimeout(record.timer);
    var index = toastQueue.indexOf(record);
    if (index >= 0) { toastQueue.splice(index, 1); }
    if (record.node.parentNode) {
      record.node.classList.add('toast-removing');
      window.setTimeout(function () {
        if (record.node.parentNode) { record.node.remove(); }
        drainToastQueue(document.getElementById('toast-container'));
      }, 220);
    } else {
      drainToastQueue(document.getElementById('toast-container'));
    }
    return true;
  }

  function dismissAllToasts() {
    Object.keys(toastRecords).forEach(dismissToast);
  }

  document.addEventListener('keydown', function (event) {
    if (event.key !== 'Escape') { return; }
    var container = document.getElementById('toast-container');
    if (container && container.firstElementChild) {
      dismissToast(container.firstElementChild.dataset.toastId);
    }
  });
  window.showToast = showToast;
  window.dismissToast = dismissToast;
  window.dismissAllToasts = dismissAllToasts;

  var pageToast = document.querySelector('[data-toast-message]');
  if (pageToast && toastRegion) {
    showToast(pageToast.dataset.toastMessage, pageToast.dataset.toastType);
    var pageURL = new URL(window.location.href);
    var flashParams = ['saved', 'started', 'address_ready'];
    var hasFlashParam = flashParams.some(function (param) { return pageURL.searchParams.has(param); });
    if (hasFlashParam) {
      flashParams.forEach(function (param) { pageURL.searchParams.delete(param); });
      window.history.replaceState(window.history.state, '', pageURL.pathname + pageURL.search + pageURL.hash);
    }
  }

}());

/* casspeed — Admin panel JS */

(function () {
  'use strict';

  document.addEventListener('DOMContentLoaded', function () {
    initNavToggle();
    initSidebarGroups();
  });

  /* ── Mobile sidebar toggle ──────────────────────────────────────── */
  function initNavToggle() {
    var toggle  = document.getElementById('navToggle');
    var nav     = document.getElementById('adminNav');
    var overlay = document.getElementById('navOverlay');
    if (!toggle || !nav || !overlay) { return; }

    function open() {
      nav.classList.add('is-open');
      overlay.classList.add('is-visible');
      overlay.setAttribute('aria-hidden', 'false');
      toggle.setAttribute('aria-expanded', 'true');
      toggle.setAttribute('aria-label', 'Close navigation');
      /* Move focus into nav */
      var first = nav.querySelector('a, button');
      if (first) { first.focus(); }
    }

    function close() {
      nav.classList.remove('is-open');
      overlay.classList.remove('is-visible');
      overlay.setAttribute('aria-hidden', 'true');
      toggle.setAttribute('aria-expanded', 'false');
      toggle.setAttribute('aria-label', 'Open navigation');
      toggle.focus();
    }

    toggle.addEventListener('click', function () {
      nav.classList.contains('is-open') ? close() : open();
    });

    overlay.addEventListener('click', close);

    document.addEventListener('keydown', function (e) {
      if (e.key === 'Escape' && nav.classList.contains('is-open')) {
        close();
      }
    });
  }

  /* Keep native disclosure groups usable without JavaScript. */
  function initSidebarGroups() {
    var groups = document.querySelectorAll('[data-nav-group][id]');
    var collapse = document.querySelector('[data-collapse-all]');
    if (!groups.length) { return; }
    var storageKey = 'casspeed.admin.navigation.v1';
    var state = {};

    function save() {
      try {
        window.localStorage.setItem(storageKey, JSON.stringify(state));
      } catch (error) {
        /* Storage may be disabled; native disclosure behavior remains available. */
      }
    }

    try {
      var stored = window.localStorage.getItem(storageKey);
      if (stored) { state = JSON.parse(stored) || {}; }
    } catch (error) {
      state = {};
    }

    for (var i = 0; i < groups.length; i++) {
      (function (group) {
        if (Object.prototype.hasOwnProperty.call(state, group.id)) {
          group.open = state[group.id] === true;
        }
        group.addEventListener('toggle', function () {
          state[group.id] = group.open;
          save();
        });
      }(groups[i]));
    }

    if (collapse) {
      collapse.addEventListener('click', function () {
        for (var j = 0; j < groups.length; j++) {
          groups[j].open = false;
          state[groups[j].id] = false;
        }
        save();
      });
    }
  }

}());

/* Optional clipboard enhancement; copy values remain selectable without JavaScript. */
(function () {
  'use strict';
  document.addEventListener('click', function (event) {
    var button = event.target.closest('[data-copy]');
    if (!button) return;
    var value = document.getElementById(button.dataset.copy);
    if (!value) return;
    var text = value.textContent || '';
    var feedback = button.parentElement.querySelector('[aria-live="polite"]');
    var finish = function (success) {
      if (feedback) feedback.textContent = success ? button.dataset.copySuccess : button.dataset.copyFailure;
    };
    if (navigator.clipboard && window.isSecureContext) {
      navigator.clipboard.writeText(text).then(function () { finish(true); }, function () { finish(false); });
      return;
    }
    var range = document.createRange();
    range.selectNodeContents(value);
    var selection = window.getSelection();
    selection.removeAllRanges();
    selection.addRange(range);
    var copied = document.execCommand('copy');
    selection.removeAllRanges();
    finish(copied);
  });
}());

"use strict";

(() => {
  const fromBase64URL = value => {
    const normalized = value.replace(/-/g, "+").replace(/_/g, "/");
    const binary = atob(normalized + "=".repeat((4 - normalized.length % 4) % 4));
    return Uint8Array.from(binary, character => character.charCodeAt(0)).buffer;
  };
  const toBase64URL = value => {
    const bytes = new Uint8Array(value);
    let binary = "";
    bytes.forEach(byte => { binary += String.fromCharCode(byte); });
    return btoa(binary).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/g, "");
  };
  const prepareOptions = options => {
    const publicKey = { ...options };
    publicKey.challenge = fromBase64URL(publicKey.challenge);
    if (publicKey.user) publicKey.user = { ...publicKey.user, id: fromBase64URL(publicKey.user.id) };
    for (const key of ["allowCredentials", "excludeCredentials"]) {
      if (publicKey[key]) publicKey[key] = publicKey[key].map(item => ({ ...item, id: fromBase64URL(item.id) }));
    }
    return publicKey;
  };
  const serialize = credential => {
    const response = {};
    for (const key of ["clientDataJSON", "attestationObject", "authenticatorData", "signature", "userHandle"])
      if (credential.response[key]) response[key] = toBase64URL(credential.response[key]);
    return {
      id: credential.id,
      rawId: toBase64URL(credential.rawId),
      type: credential.type,
      response,
      clientExtensionResults: credential.getClientExtensionResults(),
      authenticatorAttachment: credential.authenticatorAttachment
    };
  };
  const postJSON = async (url, payload) => {
    const headers = { "Content-Type": "application/json", "Accept": "application/json" };
    const response = await fetch(url, { method: "POST", credentials: "same-origin", headers, body: JSON.stringify(payload) });
    const result = await response.json();
    if (!response.ok || !result.ok) throw new Error(result.error || "Passkey request failed");
    return result.data;
  };
  const status = document.getElementById("passkey-status");
  const registration = document.getElementById("passkey-register");
  let recoveryAcknowledgementID = "";
  if (registration) registration.hidden = false;
  if (registration) registration.addEventListener("submit", async event => {
    event.preventDefault();
    if (!window.PublicKeyCredential || !navigator.credentials) { status.textContent = registration.dataset.unsupported || "Passkey registration is unavailable."; setSubmitBusy(registration, false); return; }
    const values = new FormData(registration);
    const password = values.get("current_password");
    try {
      status.textContent = registration.dataset.waiting || "Waiting for your authenticator…";
      const setup = await postJSON(registration.dataset.setup, { action: "setup", current_password: password });
      const credential = await navigator.credentials.create({ publicKey: prepareOptions(setup.publicKey) });
      const result = await postJSON(registration.dataset.register, { action: "register", challenge_id: setup.challenge_id, credential: serialize(credential), current_password: password, name: values.get("name") });
      if (result.requires_saved_confirmation && Array.isArray(result.recovery_keys)) {
        recoveryAcknowledgementID = result.acknowledgement_id || "";
        const section = document.getElementById("passkey-recovery");
        const list = document.getElementById("passkey-recovery-list");
        list.replaceChildren(...result.recovery_keys.map(code => { const item = document.createElement("li"); const value = document.createElement("code"); value.textContent = code; item.append(value); return item; }));
        section.hidden = false;
        status.textContent = registration.dataset.saveKeys || "Save these recovery keys before continuing.";
      } else window.location.reload();
    } catch (_) { status.textContent = registration.dataset.failed || "Passkey registration failed."; setSubmitBusy(registration, false); }
  });
  const saved = document.getElementById("passkey-recovery-saved");
  const activate = document.getElementById("passkey-activate");
  if (saved && activate && registration) {
    saved.addEventListener("change", () => { activate.disabled = !saved.checked; });
    activate.addEventListener("click", async () => {
      if (!saved.checked) return;
      const values = new FormData(registration);
      if (!recoveryAcknowledgementID) { status.textContent = registration.dataset.activationFailed || registration.dataset.failed || "Passkey activation failed."; return; }
      activate.disabled = true;
      const form = document.createElement("form");
      form.method = "post";
      form.action = registration.dataset.ack;
      [["csrf_token", values.get("csrf_token")], ["acknowledgement_id", recoveryAcknowledgementID], ["acknowledged", "true"]].forEach(([name, value]) => {
        const input = document.createElement("input");
        input.type = "hidden";
        input.name = name;
        input.value = value || "";
        form.append(input);
      });
      document.body.append(form);
      form.requestSubmit();
    });
  }
  const login = document.getElementById("passkey-login");
  if (login) login.addEventListener("submit", async event => {
    event.preventDefault();
    if (!window.PublicKeyCredential || !navigator.credentials) { status.textContent = login.dataset.unsupported || "Passkey sign in is unavailable."; setSubmitBusy(login, false); return; }
    try {
      status.textContent = login.dataset.waiting || "Waiting for your authenticator…";
      const values = new FormData(login);
      const csrfToken = values.get("csrf_token");
      const start = await postJSON(login.action, { username: values.get("username"), csrf_token: csrfToken });
      const assertion = await navigator.credentials.get({ publicKey: prepareOptions(start.publicKey) });
      const result = await postJSON(login.dataset.verify, { challenge_id: start.challenge_id, credential: serialize(assertion), browser: true, csrf_token: csrfToken });
      window.location.assign(result.requires_2fa ? "/server/auth/2fa" : "/");
    } catch (_) { status.textContent = login.dataset.failed || "Passkey sign in failed."; setSubmitBusy(login, false); }
  });
})();

(function () {
  'use strict';

  if (!('serviceWorker' in navigator) || !window.isSecureContext) return;

  var toastRegion = document.getElementById('toast-container');
  var basePath = toastRegion ? toastRegion.dataset.basePath || '' : '';
  var registrationURL = basePath + '/sw.js';
  var labels = {};
  try { labels = JSON.parse((document.getElementById('toast-container') || {}).dataset.offlineStrings || '{}'); } catch (_) {}
  var updateAccepted = false;
  var reloading = false;
  var formDirty = false;
  var updateButton = null;

  function isPageSpecificForm(form) {
    if (!form) return false;
    if (form.classList.contains('theme-toggle-form')) return false;
    return !/\/server\/consent(?:\?|$)/.test(form.action || '');
  }

  function isInstalledApp() {
    return window.matchMedia('(display-mode: standalone)').matches || window.navigator.standalone === true;
  }

  function removeServiceWorkers() {
    return navigator.serviceWorker.getRegistrations().then(function (registrations) {
      return Promise.all(registrations.map(function (registration) { return registration.unregister(); }));
    }).then(function () {
      if (!('caches' in window)) return;
      return caches.keys().then(function (names) {
        return Promise.all(names.filter(function (name) { return name.indexOf('casspeed-') === 0; }).map(function (name) { return caches.delete(name); }));
      });
    }).catch(function () {});
  }

  function updateButtonLabel() {
    if (!updateButton) return;
    updateButton.textContent = formDirty
      ? (labels.update_available || 'A new version is available.') + ' — ' + (labels.reload || 'Reload')
      : labels.update_now || 'Update now';
  }

  document.addEventListener('input', function (event) {
    if (isPageSpecificForm(event.target.closest && event.target.closest('form'))) {
      formDirty = true;
      updateButtonLabel();
    }
  });
  document.addEventListener('change', function (event) {
    if (isPageSpecificForm(event.target.closest && event.target.closest('form'))) {
      formDirty = true;
      updateButtonLabel();
    }
  });

  function reloadOnce() {
    if (reloading) return;
    reloading = true;
    window.location.reload();
  }

  function showUpdateNotification(registration) {
    if (!isInstalledApp()) {
      if (registration.waiting) registration.waiting.postMessage({ type: 'SKIP_WAITING' });
      return;
    }
    if (document.querySelector('[data-pwa-update]')) return;
    var banner = document.createElement('div');
    banner.className = 'site-banner site-banner-info';
    banner.dataset.pwaUpdate = 'true';
    var label = document.createElement('span');
    label.textContent = labels.update_available || 'A new version is available.';
    var update = document.createElement('button');
    update.className = 'btn btn-primary btn-sm';
    update.type = 'button';
    updateButton = update;
    updateButtonLabel();
    update.addEventListener('click', function () {
      updateAccepted = true;
      if (registration.waiting) {
        registration.waiting.postMessage({ type: 'SKIP_WAITING' });
        window.setTimeout(reloadOnce, 5000);
      } else {
        reloadOnce();
      }
    });
    var later = document.createElement('button');
    later.className = 'btn btn-secondary btn-sm';
    later.type = 'button';
    later.textContent = labels.later || 'Later';
    later.addEventListener('click', function () { banner.remove(); });
    banner.append(label, update, later);
    var slot = document.getElementById('site-banner-slot') || document.body;
    slot.prepend(banner);
  }

  function activateWaitingWorker(registration) {
    if (!registration.waiting || !navigator.serviceWorker.controller) return;
    updateAccepted = true;
    registration.waiting.postMessage({ type: 'SKIP_WAITING' });
    window.setTimeout(reloadOnce, 5000);
  }

  navigator.serviceWorker.addEventListener('controllerchange', function () {
    if (updateAccepted) reloadOnce();
    else postOfflineVariant(navigator.serviceWorker.controller);
  });

  function postOfflineVariant(worker) {
    var node = document.querySelector('meta[name="offline-variant"]');
    var variant = node && node.content;
    if (worker && /^[a-f0-9]{24}$/.test(variant || '')) {
      worker.postMessage({ type: 'OFFLINE_VARIANT', variant: variant });
    } else if (worker) {
      worker.postMessage({ type: 'CLEAR_OFFLINE_VARIANT' });
    }
  }

  function storeOfflineStrings() {
    var node = document.getElementById('toast-container');
    if (!node || !node.dataset.offlineStrings || !('caches' in window)) return;
    try {
      var strings = JSON.parse(node.dataset.offlineStrings || '{}');
      caches.open('casspeed-offline-strings').then(function (cache) {
        return cache.put('/offline-strings.json', new Response(JSON.stringify(strings), {
          headers: { 'Content-Type': 'application/json' }
        }));
      }).catch(function () {});
    } catch (_) {}
  }

  window.addEventListener('load', function () {
    if (!isInstalledApp() && !document.querySelector('meta[name="service-worker"][content="required"]')) {
      removeServiceWorkers();
      return;
    }
    storeOfflineStrings();
    postOfflineVariant(navigator.serviceWorker.controller);
    navigator.serviceWorker.register(registrationURL, { scope: (basePath || '') + '/', updateViaCache: 'none' }).then(function (registration) {
      postOfflineVariant(registration.active);
      activateWaitingWorker(registration);
      function checkForUpdate() { registration.update().catch(function () {}); }
      checkForUpdate();
      document.addEventListener('visibilitychange', function () {
        if (document.visibilityState === 'visible') checkForUpdate();
      });
      window.addEventListener('online', checkForUpdate);
      registration.addEventListener('updatefound', function () {
        var worker = registration.installing;
        if (!worker) return;
        worker.addEventListener('statechange', function () {
          if (worker.state === 'installed' && navigator.serviceWorker.controller) showUpdateNotification(registration);
        });
      });
      window.setInterval(checkForUpdate, 60 * 60 * 1000);
    }).catch(function () {});
  });
}());

(function () {
  "use strict";

  var root = document.documentElement;
  var toastRegion = document.getElementById("toast-container");
  var toastLabels = toastRegion ? toastRegion.dataset : {};
  var basePath = toastLabels.basePath || "";
  var apiBase = toastLabels.apiBase || basePath + "/api/v1";
  var socketURL = new URL(window.location.href);
  socketURL.pathname = (basePath || "") + "/users/notifications/ws";
  socketURL.protocol = window.location.protocol === "https:" ? "wss:" : "ws:";

  var retryDelay = 1000;
  var maximumRetryDelay = 30000;
  var requestTimeout = 30000;
  var stopped = false;
  var activeSocket = null;
  var retryAfterDelay = 0;
  var pollRetryDelay = 1000;
  var retryTimer = 0;
  var refreshTimer = 0;
  var socketConnected = false;
  var banner = null;
  function showReconnectBanner() {
    var slot = document.getElementById("site-banner-slot");
    if (!slot || banner) return;
    banner = document.createElement("div");
    banner.className = "site-banner site-banner--warning";
    banner.setAttribute("role", "status");
    banner.textContent = toastLabels.reconnecting || "";
    slot.appendChild(banner);
  }

  function hideReconnectBanner() {
    if (banner) banner.remove();
    banner = null;
  }

  function retryAfterMilliseconds(value) {
    if (!value) return 0;
    var seconds = Number(value);
    if (Number.isFinite(seconds) && seconds >= 0) return Math.min(seconds * 1000, maximumRetryDelay);
    var date = Date.parse(value);
    return Number.isFinite(date) ? Math.max(0, Math.min(date - Date.now(), maximumRetryDelay)) : 0;
  }

  function nextPollRetryDelay() {
    var backoff = pollRetryDelay;
    pollRetryDelay = Math.min(pollRetryDelay * 2, maximumRetryDelay);
    var jittered = backoff * (0.8 + Math.random() * 0.4);
    return Math.min(maximumRetryDelay, Math.max(retryAfterDelay, jittered));
  }

  function updateUnread(count) {
    var badge = document.querySelector(".notification-bell .badge");
    var summary = document.querySelector(".notification-bell summary");
    if (!summary) return;
    if (!Number.isFinite(count) || count < 0) return;
    if (count === 0) {
      if (badge) badge.remove();
      return;
    }
    if (!badge) {
      badge = document.createElement("span");
      badge.className = "badge";
      summary.appendChild(badge);
    }
    badge.textContent = count > 9 ? "9+" : String(count);
    badge.setAttribute("aria-label", (toastLabels.notificationUnread || "{count}").replace("{count}", String(count)));
  }

  function pagePath(path) {
    if (!path || path.indexOf("//") === 0 || /^[a-z][a-z0-9+.-]*:/i.test(path)) return path;
    if (basePath && (path === basePath || path.indexOf(basePath + "/") === 0)) return path;
    return path.charAt(0) === "/" ? basePath + path : basePath + "/" + path;
  }

  function refreshUnread() {
    var controller = window.AbortController ? new AbortController() : null;
    var timeout = controller ? window.setTimeout(function () { controller.abort(); }, requestTimeout) : null;
    fetch(pagePath("/users/notifications?limit=5"), {
      credentials: "same-origin",
      headers: { Accept: "application/json" },
      signal: controller ? controller.signal : undefined
    })
      .then(function (response) {
        if (!response.ok) {
          retryAfterDelay = retryAfterMilliseconds(response.headers.get("Retry-After"));
          showReconnectBanner();
          throw new Error("notification request failed");
        }
        return response.json();
      })
      .then(function (body) {
        if (body && body.ok && body.data) {
          pollRetryDelay = 1000;
          retryAfterDelay = 0;
          hideReconnectBanner();
          updateUnread(body.data.unread_count);
          updateNotificationList(body.data.items || []);
        }
        if (!socketConnected && !stopped) {
          window.clearTimeout(refreshTimer);
          refreshTimer = window.setTimeout(refreshUnread, nextPollRetryDelay());
        }
      })
      .catch(function () {
        showReconnectBanner();
        if (!stopped) refreshTimer = window.setTimeout(refreshUnread, nextPollRetryDelay());
      })
      .then(function () { if (timeout !== null) window.clearTimeout(timeout); });
  }

  function updateNotificationList(items) {
    var list = document.querySelector(".notification-dropdown .notification-list");
    if (!list) return;
    var csrfInput = document.querySelector('.notification-dropdown input[name="csrf_token"]');
    var csrfToken = csrfInput ? csrfInput.value : "";
    list.replaceChildren();
    if (!items.length) {
      var empty = document.createElement("p");
      empty.textContent = list.getAttribute("data-empty-label") || toastLabels.notificationEmpty || "";
      list.appendChild(empty);
      return;
    }
    items.forEach(function (item) {
      var entry = document.createElement("form");
      var csrf = document.createElement("input");
      var next = document.createElement("input");
      var button = document.createElement("button");
      var icon = document.createElement("span");
      var title = document.createElement("span");
      var message = document.createElement("span");
      var created = document.createElement("time");
      entry.method = "post";
      entry.className = "notification-item" + (item.read ? "" : " unread");
      var link = item.link && item.link.charAt(0) === "/" ? item.link : "/users/notifications";
      entry.action = pagePath("/users/notifications/" + encodeURIComponent(item.id) + "/read");
      csrf.type = "hidden";
      csrf.name = "csrf_token";
      csrf.value = csrfToken;
      next.type = "hidden";
      next.name = "next";
      next.value = link;
      button.type = "submit";
      button.dataset.loadingText = toastLabels.loadingText || "";
      icon.className = "notification-icon";
      icon.setAttribute("aria-hidden", "true");
      icon.textContent = item.type === "success" ? "✓" : item.type === "warning" ? "⚠" : item.type === "error" ? "✕" : item.type === "security" ? "🔒" : "ℹ";
      title.className = "notification-title";
      title.textContent = item.title || "";
      message.className = "notification-message";
      message.textContent = item.message || "";
      created.className = "notification-time";
      created.dateTime = item.created_at || "";
      created.textContent = relativeTime(item.created_at);
      button.append(icon, title, message, created);
      entry.append(csrf, next, button);
      list.appendChild(entry);
    });
  }

  function relativeTime(value) {
    var timestamp = Date.parse(value);
    if (!Number.isFinite(timestamp)) return "";
    var seconds = Math.round((timestamp - Date.now()) / 1000);
    var unit = "second";
    var amount = seconds;
    if (Math.abs(seconds) >= 60) {
      unit = "minute";
      amount = Math.round(seconds / 60);
    }
    if (Math.abs(amount) >= 60) {
      unit = "hour";
      amount = Math.round(amount / 60);
    }
    if (Math.abs(amount) >= 24 && unit === "hour") {
      unit = "day";
      amount = Math.round(amount / 24);
    }
    try {
      return new Intl.RelativeTimeFormat(document.documentElement.lang || "en", { numeric: "auto" }).format(amount, unit);
    } catch (_) {
      return "";
    }
  }

  function showNotificationToast(notification) {
    if (typeof window.showToast !== "function") return;
    var message = [notification.title, notification.message].filter(Boolean).join(" — ");
    var type = notification.type === "error" ? "error" : notification.type === "warning" || notification.type === "security" ? "warning" : notification.type === "success" ? "success" : "info";
    window.showToast(message || toastLabels.notificationTitle || "", type);
  }

  function connect() {
    if (stopped) return;
    if (!window.WebSocket) {
      refreshUnread();
      return;
    }
    var socket = new WebSocket(socketURL.toString());
    activeSocket = socket;
    var openedAt = 0;
    socket.addEventListener("open", function () {
      openedAt = Date.now();
      retryDelay = 1000;
      retryAfterDelay = 0;
      socketConnected = true;
      window.clearTimeout(refreshTimer);
      hideReconnectBanner();
      refreshUnread();
    });
    socket.addEventListener("message", function (message) {
      var event;
      try { event = JSON.parse(message.data); } catch (_) { return; }
      if (event.type === "unread_count") {
        updateUnread(event.count);
      } else if (event.type === "notification") {
        refreshUnread();
        var notification = { id: event.id, type: event.level, title: event.title, message: event.body, created_at: event.created_at };
        showNotificationToast(notification);
        window.dispatchEvent(new CustomEvent("user-notification", { detail: notification }));
      } else if (event.type === "ping") {
        socket.send(JSON.stringify({ type: "pong" }));
      }
    });
    socket.addEventListener("close", function () {
      if (stopped) return;
      socketConnected = false;
      showReconnectBanner();
      refreshUnread();
      if (openedAt && Date.now() - openedAt >= 30000) retryDelay = 1000;
      var delay = Math.max(retryAfterDelay, Math.min(maximumRetryDelay, retryDelay) * (0.8 + Math.random() * 0.4));
      retryDelay = Math.min(retryDelay * 2, maximumRetryDelay);
      window.clearTimeout(retryTimer);
      retryTimer = window.setTimeout(connect, delay);
    });
    socket.addEventListener("error", function () { socket.close(); });
  }

  if (document.querySelector(".notification-bell")) connect();
  window.addEventListener("beforeunload", function () {
    stopped = true;
    window.clearTimeout(retryTimer);
    window.clearTimeout(refreshTimer);
    if (activeSocket) activeSocket.close();
  }, { once: true });
})();

(function () {
  const toastRegion = document.getElementById("toast-container");
  if (!toastRegion) return;
  const root = toastRegion.dataset.adminRoot;
  const username = encodeURIComponent(toastRegion.dataset.adminUsername || "");
  const unreadURL = root + username + "/notifications/unread-count";
  const link = document.querySelector(".admin-notification-link");
  if (!root || !username || !link) return;

  let retry = 1000;
  let retryAfter = 0;
  let pollRetry = 1000;
  let retryTimer = 0;
  let refreshTimer = 0;
  let socketConnected = false;
  let banner = null;
  let stopped = false;
  function setConnectionBanner(visible) {
    const slot = document.getElementById("site-banner-slot");
    if (!slot) return;
    if (visible && !banner) {
      banner = document.createElement("div");
      banner.className = "site-banner site-banner--warning";
      banner.setAttribute("role", "status");
      var toastRegion = document.getElementById("toast-container");
      banner.textContent = (toastRegion && toastRegion.dataset.reconnecting) || "";
      slot.appendChild(banner);
    } else if (!visible && banner) {
      banner.remove();
      banner = null;
    }
  }
  function retryAfterMilliseconds(value) {
    const seconds = Number(value);
    if (value && Number.isFinite(seconds) && seconds >= 0) return Math.min(30000, seconds * 1000);
    const date = Date.parse(value || "");
    return Number.isFinite(date) ? Math.max(0, Math.min(30000, date - Date.now())) : 0;
  }
  function nextPollRetryDelay() {
    const backoff = pollRetry;
    pollRetry = Math.min(pollRetry * 2, 30000);
    const jittered = backoff * (0.8 + Math.random() * 0.4);
    return Math.min(30000, Math.max(retryAfter, jittered));
  }
  function refresh() {
    const controller = new AbortController();
    const timeout = window.setTimeout(() => controller.abort(), 30000);
    fetch(unreadURL, {
      credentials: "same-origin",
      signal: controller.signal,
    })
      .then((response) => {
        if (!response.ok) {
          retryAfter = retryAfterMilliseconds(response.headers.get("Retry-After"));
          throw new Error("notification request failed");
        }
        return response.json();
      })
      .then((result) => {
        if (result && result.data) {
          pollRetry = 1000;
          retryAfter = 0;
          const count = Number(result.data.unread_count) || 0;
          let badge = link.querySelector(".admin-notification-badge");
          if (count > 0) {
            if (!badge) {
              badge = document.createElement("span");
              badge.className = "admin-notification-badge";
              badge.setAttribute("aria-hidden", "true");
              link.insertBefore(badge, link.lastElementChild);
            }
            badge.textContent = String(count);
          } else if (badge) {
            badge.remove();
          }
        }
        if (!socketConnected && !stopped) {
          window.clearTimeout(refreshTimer);
          refreshTimer = window.setTimeout(refresh, nextPollRetryDelay());
        }
      })
      .catch(() => {
        setConnectionBanner(true);
        if (!stopped) refreshTimer = window.setTimeout(refresh, nextPollRetryDelay());
      })
      .finally(() => window.clearTimeout(timeout));
  }

  function connect() {
    if (stopped) return;
    if (!window.WebSocket) {
      refresh();
      return;
    }
    const scheme = location.protocol === "https:" ? "wss:" : "ws:";
    const socket = new WebSocket(
      scheme + "//" + location.host + root + username + "/notifications/ws",
    );
    socket.onopen = () => {
      retry = 1000;
      retryAfter = 0;
      socketConnected = true;
      window.clearTimeout(refreshTimer);
      setConnectionBanner(false);
      refresh();
    };
    socket.onmessage = (event) => {
      let message;
      try {
        message = JSON.parse(event.data);
      } catch {
        return;
      }
      if (message.type === "unread_count") {
        refresh();
      }
      if (message.type === "notification") {
        const data = { id: message.id, type: message.level, title: message.title, message: message.body, created_at: message.created_at };
        const text = [data.title, data.message].filter(Boolean).join(" — ");
        const type = data.type === "error" ? "error" : data.type === "warning" || data.type === "security" ? "warning" : data.type === "success" ? "success" : "info";
        if (typeof window.showToast === "function") window.showToast(text, type);
        window.dispatchEvent(
          new CustomEvent("admin-notification", { detail: data }),
        );
        refresh();
      } else if (message.type === "ping") {
        socket.send(JSON.stringify({ type: "pong" }));
      }
    };
    socket.onclose = () => {
      if (stopped) return;
      socketConnected = false;
      setConnectionBanner(true);
      refresh();
      const delay = Math.max(retryAfter, Math.min(30000, retry) * (0.8 + Math.random() * 0.4));
      retry = Math.min(30000, retry * 2);
      window.clearTimeout(retryTimer);
      retryTimer = window.setTimeout(connect, delay);
    };
    socket.onerror = () => socket.close();
  }

  connect();
  window.addEventListener("beforeunload", () => {
    stopped = true;
    window.clearTimeout(retryTimer);
    window.clearTimeout(refreshTimer);
  }, { once: true });
})();

function setSubmitBusy(form, busy) {
  Array.from(form.elements).filter((element) => element.type === "submit").forEach((button) => {
    if (busy) {
      button.dataset.idleText ??= button instanceof HTMLInputElement ? button.value : button.textContent;
      button.style.setProperty("--btn-hold-width", `${button.offsetWidth}px`);
      button.setAttribute("aria-busy", "true");
      button.setAttribute("aria-disabled", "true");
      if (button.dataset.loadingText) {
        if (button instanceof HTMLInputElement) button.value = button.dataset.loadingText;
        else button.textContent = button.dataset.loadingText;
      }
    } else {
      button.removeAttribute("aria-busy");
      button.removeAttribute("aria-disabled");
      if (button.dataset.idleText) {
        if (button instanceof HTMLInputElement) button.value = button.dataset.idleText;
        else button.textContent = button.dataset.idleText;
      }
      button.style.removeProperty("--btn-hold-width");
    }
  });
  if (busy) form.dataset.submitting = "true";
  else delete form.dataset.submitting;
}

document.addEventListener("submit", (event) => {
  const form = event.target;
  if (!(form instanceof HTMLFormElement) || form.method === "dialog") return;
  if (form.dataset.submitting) {
    event.preventDefault();
    event.stopImmediatePropagation();
    return;
  }
  setSubmitBusy(form, true);
}, true);

window.addEventListener("pageshow", (event) => {
  if (event.persisted) document.querySelectorAll("form[data-submitting]").forEach((form) => setSubmitBusy(form, false));
});

document.addEventListener("submit", (event) => {
  const form = event.target;
  if (!(form instanceof HTMLFormElement) || !form.matches(".site-banner-dismiss")) return;
  event.preventDefault();
  setSubmitBusy(form, true);
  fetch(form.action, {
    method: "POST",
    body: new URLSearchParams(new FormData(form)),
    credentials: "same-origin",
    headers: { "Content-Type": "application/x-www-form-urlencoded;charset=UTF-8" },
  }).then((response) => {
    if (!response.ok) throw new Error("Announcement dismissal failed");
    form.closest("[data-announcement-id]")?.remove();
  }).catch(() => {
    setSubmitBusy(form, false);
    form.submit();
  });
});

(function loadPageDependencies() {
  var region = document.getElementById('toast-container');
  if (!region) return;

  function readScriptList(value) {
    try {
      var list = JSON.parse(value || '[]');
      return Array.isArray(list) ? list.filter(function (src) { return typeof src === 'string' && src; }) : [];
    } catch (_) {
      return [];
    }
  }

  function appendScript(source, next) {
    var src = source.getAttribute('src');
    if (!src) { next(); return; }
    var url;
    try { url = new URL(src, window.location.href); } catch (_) { next(); return; }
    if (url.protocol !== 'https:' && url.protocol !== 'http:') { next(); return; }
    var script = document.createElement('script');
    Array.prototype.forEach.call(source.attributes, function (attribute) {
      if (attribute.name !== 'src') script.setAttribute(attribute.name, attribute.value);
    });
    script.src = url.href;
    script.async = false;
    script.onload = next;
    script.onerror = next;
    document.head.appendChild(script);
  }

  function loadSources(sources, next) {
    var index = 0;
    function loadNext() {
      if (index >= sources.length) { if (next) next(); return; }
      appendScript(sources[index++], loadNext);
    }
    loadNext();
  }

  function loadTracking(next) {
    var markup = region.dataset.trackingMarkup;
    if (!markup) { next(); return; }
    var parsed = new DOMParser().parseFromString(markup, 'text/html');
    loadSources(Array.prototype.slice.call(parsed.querySelectorAll('script[src]')), next);
  }

  loadTracking(function () {
    loadSources(readScriptList(region.dataset.pageScripts).map(function (src) {
      var script = document.createElement('script');
      script.src = src;
      return script;
    }));
  });
})();

(function installHelpPageAction() {
  'use strict';
  var button = document.querySelector('[data-install-action]');
  if (!button) return;

  var installPrompt = null;
  window.addEventListener('beforeinstallprompt', function (event) {
    event.preventDefault();
    installPrompt = event;
    button.hidden = false;
  });

  button.addEventListener('click', function () {
    if (!installPrompt) return;
    installPrompt.prompt();
    installPrompt = null;
    button.hidden = true;
  });

  window.addEventListener('appinstalled', function () {
    installPrompt = null;
    button.hidden = true;
  });
})();
