/* Initialize the locally hosted Swagger UI bundle. */
(function () {
  'use strict';

  var container = document.getElementById('swagger-ui');
  if (!container || !window.SwaggerUIBundle || !window.SwaggerUIStandalonePreset) {
    return;
  }

  function improveAccessibility() {
    container.querySelectorAll('form:not([action])').forEach(function (form) {
      if (form.method.toLowerCase() === 'get') {
        form.setAttribute('action', window.location.pathname);
      }
    });

    var urlInput = container.querySelector('#download-url-input');
    if (urlInput && !urlInput.hasAttribute('aria-label')) {
      urlInput.setAttribute('aria-label', container.dataset.urlLabel || 'OpenAPI specification URL');
    }

    var serverSelect = container.querySelector('#servers');
    if (serverSelect && !serverSelect.hasAttribute('aria-label')) {
      serverSelect.setAttribute('aria-label', container.dataset.serverLabel || 'API server');
    }

    container.querySelectorAll('.opblock-summary-control a[href]').forEach(function (link) {
      link.removeAttribute('href');
      link.setAttribute('role', 'presentation');
      link.setAttribute('tabindex', '-1');
    });

    container.querySelectorAll('a[href*="validator.swagger.io"]').forEach(function (link) {
      var footer = link.closest('.float-right');
      if (footer) {
        footer.remove();
      } else {
        link.remove();
      }
    });

    container.querySelectorAll('input, select, textarea').forEach(function (control, index) {
      if (!control.hasAttribute('aria-label') && !control.labels.length) {
        control.setAttribute('aria-label', (control.tagName === 'SELECT' ? container.dataset.serverLabel : container.dataset.controlLabel) || 'API reference control ' + (index + 1));
      }
    });

    container.querySelectorAll('button').forEach(function (button) {
      if (!button.hasAttribute('aria-label') && !button.innerText.trim()) {
        var title = button.getAttribute('title');
        if (title) {
          button.setAttribute('aria-label', title);
        }
      }
    });

    container.querySelectorAll('button, input[type="submit"]').forEach(function (submitter) {
      if (submitter.type === 'submit' && !submitter.dataset.loadingText) {
        submitter.dataset.loadingText = container.dataset.loadingLabel || 'Loading…';
      }
    });
  }

  var observer = new MutationObserver(improveAccessibility);
  observer.observe(container, { childList: true, subtree: true });

  window.SwaggerUIBundle({
    url: container.dataset.specUrl,
    dom_id: '#swagger-ui',
    deepLinking: true,
    presets: [window.SwaggerUIBundle.presets.apis, window.SwaggerUIStandalonePreset],
    layout: 'StandaloneLayout',
    persistAuthorization: false,
    validatorUrl: null
  });
  window.requestAnimationFrame(improveAccessibility);
}());
