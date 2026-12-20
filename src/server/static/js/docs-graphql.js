(function () {
  'use strict';

  var mount = document.getElementById('graphiql');
  if (!mount || !window.React || !window.ReactDOM || !window.GraphiQL) {
    return;
  }

  var endpoint = new URL(mount.dataset.endpoint || '/api/v1/server/graphql', window.location.origin);
  var editorLabel = mount.dataset.editorLabel || mount.getAttribute('aria-label') || 'GraphQL explorer';

  function setAttributeIfMissing(element, name, value) {
    if (value && !element.hasAttribute(name)) {
      element.setAttribute(name, value);
    }
  }

  function describeEditors() {
    var editors = mount.querySelectorAll('.CodeMirror');
    editors.forEach(function (editor, index) {
      var parent = editor.closest('.graphiql-query-editor, .graphiql-variables-editor, .graphiql-header-editor, .graphiql-response');
      var kind = parent && parent.classList.contains('graphiql-query-editor') ? 'query' :
        parent && parent.classList.contains('graphiql-variables-editor') ? 'variables' :
        parent && parent.classList.contains('graphiql-header-editor') ? 'headers' :
        parent && parent.classList.contains('graphiql-response') ? 'results' : 'editor ' + (index + 1);
      var label = editorLabel + ' ' + kind;
      setAttributeIfMissing(editor, 'role', 'group');
      setAttributeIfMissing(editor, 'aria-label', label);
      var input = editor.querySelector('textarea');
      if (input) {
        setAttributeIfMissing(input, 'aria-label', label);
        input.setAttribute('aria-multiline', 'true');
      }
      var scrollRegion = editor.querySelector('.CodeMirror-scroll');
      if (scrollRegion) {
        if (!scrollRegion.hasAttribute('tabindex') || scrollRegion.tabIndex < 0) {
          scrollRegion.setAttribute('tabindex', '0');
        }
        setAttributeIfMissing(scrollRegion, 'role', 'region');
        setAttributeIfMissing(scrollRegion, 'aria-label', label);
      }
    });

    mount.querySelectorAll('textarea').forEach(function (input, index) {
      if (!input.hasAttribute('aria-label')) {
        var label = input.readOnly ? editorLabel + ' results' : editorLabel + ' editor ' + (index + 1);
        input.setAttribute('aria-label', label);
      }
    });
  }

  function describeControls() {
    mount.querySelectorAll('input,select').forEach(function (control, index) {
      var label = control.getAttribute('aria-label') || control.getAttribute('title') || control.getAttribute('placeholder');
      if (!label) {
        label = editorLabel + ' control ' + (index + 1);
      }
      setAttributeIfMissing(control, 'aria-label', label);
    });

    mount.querySelectorAll('button').forEach(function (button) {
      var label = button.getAttribute('aria-label') || button.getAttribute('title') || button.dataset.name;
      if (!label && !button.textContent.trim()) {
        label = button.className.replace(/graphiql|un-styled|toolbar|button/g, ' ').replace(/[-_]+/g, ' ').trim();
        if (label) {
          label = editorLabel + ': ' + label;
        }
      }
      setAttributeIfMissing(button, 'aria-label', label);
    });

    mount.querySelectorAll('li[aria-selected],li[role="tab"]').forEach(function (item) {
      var control = item.querySelector('button, a, [tabindex]');
      if (control) {
        var selected = item.getAttribute('aria-selected') === 'true' || item.classList.contains('graphiql-tab-active');
        item.removeAttribute('aria-selected');
        item.setAttribute('role', 'presentation');
        control.setAttribute('role', 'tab');
        control.setAttribute('aria-selected', selected ? 'true' : 'false');
      }
    });
  }

  function updateAccessibility() {
    describeEditors();
    describeControls();
    mount.setAttribute('aria-busy', mount.querySelector('.graphiql-container > *') ? 'false' : 'true');
  }

  var observer = new MutationObserver(updateAccessibility);
  observer.observe(mount, { childList: true, subtree: true });

  var fetcher = function (params) {
    return fetch(endpoint.href, {
      method: 'POST',
      credentials: 'same-origin',
      headers: { 'Content-Type': 'application/json', Accept: 'application/json' },
      body: JSON.stringify(params)
    }).then(function (response) {
      return response.json();
    });
  };

  var app = React.createElement(GraphiQL, { fetcher: fetcher, defaultQuery: '{health{status}}' });
  ReactDOM.createRoot(mount).render(app);
  window.requestAnimationFrame(updateAccessibility);
})();
