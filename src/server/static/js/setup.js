(function () {
  'use strict';

  var script = document.currentScript;
  var form = document.getElementById('setup-step-form');
  var feedback = document.getElementById('setup-feedback');
  if (!script || !form || !feedback) { return; }

  var api = script.dataset.api;
  var setupToken = script.dataset.token;
  var finish = script.dataset.finish;
  var currentStep = Number(script.dataset.step || '1');
  var apiToken = document.getElementById('api-token');
  var totpReady = false;
  var totpStarted = false;

  function showFeedback(message) {
    feedback.textContent = message;
    feedback.hidden = false;
  }

  function hideFeedback() {
    feedback.textContent = '';
    feedback.hidden = true;
  }

  async function post(path, body) {
    var controller = new AbortController();
    var timeout = window.setTimeout(function () { controller.abort(); }, 30000);
    try {
      var response = await fetch(path, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json', 'Authorization': 'Bearer ' + setupToken },
        body: JSON.stringify(body || {}),
        signal: controller.signal
      });
      var data = await response.json();
      if (!response.ok || data.ok === false) {
        throw new Error(script.dataset.requestFailed);
      }
      return data;
    } finally {
      window.clearTimeout(timeout);
    }
  }

  function showStep(step) {
    for (var i = 1; i <= 6; i++) {
      var panel = document.getElementById('step-' + i);
      var indicator = document.getElementById('step-indicator-' + i);
      if (!panel || !indicator) { continue; }
      panel.classList.toggle('hidden', i !== step);
      indicator.classList.toggle('active', i === step);
      indicator.classList.toggle('completed', i < step);
      if (i === step) { indicator.setAttribute('aria-current', 'step'); }
      else { indicator.removeAttribute('aria-current'); }
    }
    currentStep = step;
    hideFeedback();
    var heading = document.querySelector('#step-' + step + ' h2');
    if (heading) { heading.setAttribute('tabindex', '-1'); heading.focus(); }
  }

  async function nextStep(step) {
    try {
      if (step === 1) {
        var password = document.getElementById('admin_password').value;
        if (password !== document.getElementById('admin_password_confirm').value) {
          throw new Error(script.dataset.passwordMismatch);
        }
        await post(api + '/account', {
          admin_username: document.getElementById('admin_username').value,
          admin_email: document.getElementById('admin_email').value,
          admin_password: password
        });
        var tokenResult = await post(api + '/token');
        if (apiToken) { apiToken.textContent = tokenResult.api_token; }
      }
      if (step === 2) {
        if (!document.getElementById('token-saved').checked) {
          var replacement = await post(api + '/token');
          if (apiToken) { apiToken.textContent = replacement.api_token; }
          throw new Error(script.dataset.tokenSaveRequired);
        }
      }
      if (step === 3) {
        await post(api + '/config', {
          app_name: document.getElementById('app_name').value,
          domain: document.getElementById('domain').value,
          mode: document.getElementById('mode').value,
          timezone: document.getElementById('timezone').value
        });
      }
      if (step === 4 && document.getElementById('enable_2fa').checked) {
        if (!totpStarted) {
          var setup = await post(api + '/totp/setup');
          document.getElementById('totp-secret').textContent = setup.data.secret;
          document.getElementById('totp-qr').src = 'data:image/png;base64,' + setup.data.qr_code;
          document.getElementById('totp-panel').classList.remove('hidden');
          totpStarted = true;
          showFeedback(script.dataset.totpCodePrompt);
          document.getElementById('totp-code').focus();
          return;
        }
        if (!totpReady) {
          var recoveryPanel = document.getElementById('recovery-panel');
          if (recoveryPanel.classList.contains('hidden')) {
            var code = document.getElementById('totp-code').value;
            if (!code) { throw new Error(script.dataset.totpCodeRequired); }
            var enabled = await post(api + '/totp/verify', { code: code });
            document.getElementById('recovery-keys').textContent = enabled.data.recovery_keys.join('\n');
            recoveryPanel.classList.remove('hidden');
            showFeedback(script.dataset.recoverySavePrompt);
            document.getElementById('recovery-saved').focus();
            return;
          }
          if (!document.getElementById('recovery-saved').checked) {
            throw new Error(script.dataset.recoverySaveRequired);
          }
          await post(api + '/totp/recovery-keys/ack', {
            acknowledgement_id: form.querySelector('[name="acknowledgement_id"]')?.value || '',
            acknowledged: true
          });
          totpReady = true;
        }
      }
      if (step === 4) {
        await post(api + '/security', {
          backup_encryption_password: document.getElementById('backup_password').value,
          enable_2fa: document.getElementById('enable_2fa').checked
        });
      }
      if (step === 5) {
        await post(api + '/services', {
          enable_ssl: document.getElementById('enable-ssl').checked,
          enable_users: document.getElementById('enable-users').checked
        });
      }
      showStep(step + 1);
    } catch (error) {
      showFeedback(script.dataset.requestFailed);
    }
  }

  async function completeSetup() {
    try {
      await post(api + '/complete');
      window.location.assign(finish);
    } catch (error) {
      showFeedback(script.dataset.requestFailed);
    }
  }

  form.addEventListener('submit', async function (event) {
    event.preventDefault();
    if (form.getAttribute('aria-busy') === 'true') { return; }
    var submitter = event.submitter;
    if (submitter) { submitter.disabled = true; }
    form.setAttribute('aria-busy', 'true');
    showFeedback(script.dataset.saving);
    try {
      if (currentStep === 6) { await completeSetup(); }
      else { await nextStep(currentStep); }
    } finally {
      if (submitter) { submitter.disabled = false; }
      form.removeAttribute('aria-busy');
    }
  });

  document.querySelectorAll('[data-setup-prev]').forEach(function (button) {
    button.addEventListener('click', function () {
      showStep(Math.max(1, Number(button.dataset.setupPrev) - 1));
    });
  });

  document.querySelectorAll('[data-setup-copy]').forEach(function (button) {
    button.addEventListener('click', function () {
      var value = document.getElementById('api-token');
      if (!value) { return; }
      if (navigator.clipboard && navigator.clipboard.writeText) {
        navigator.clipboard.writeText(value.textContent).catch(function () {
          showFeedback(script.dataset.copyManually);
        });
      } else {
        showFeedback(script.dataset.copyManually);
      }
    });
  });

  post(api + '/verify').catch(function () {});
}());
