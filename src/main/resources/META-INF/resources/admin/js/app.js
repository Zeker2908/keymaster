(function () {
  'use strict';

  function i18n(key, fallback) {
    var value = document.body ? document.body.getAttribute('data-i18n-' + key) : null;
    return value || fallback || '';
  }

  function emitToast(type, message) {
    if (!message) {
      return;
    }
    window.dispatchEvent(new CustomEvent('km-toast', {
      detail: { type: type || 'info', message: String(message) }
    }));
  }

  function modalFrom(element) {
    return element ? element.closest('[data-modal]') : null;
  }

  function formFrom(element) {
    if (!(element instanceof Element)) {
      return null;
    }
    return element.tagName === 'FORM' ? element : element.closest('form');
  }

  function clearFormError(form) {
    if (!form) {
      return;
    }
    var box = form.querySelector('[data-form-error]');
    if (box) {
      box.textContent = '';
      box.classList.add('hidden');
    }
  }

  function showFormError(element, message) {
    var form = formFrom(element);
    if (!form) {
      return;
    }
    var box = form.querySelector('[data-form-error]');
    if (!box) {
      if (!form.closest('.modal-panel')) {
        return;
      }
      box = document.createElement('div');
      box.className = 'alert alert-error';
      box.setAttribute('data-form-error', '');
      box.setAttribute('role', 'alert');
      var body = form.querySelector('.modal-body') || form;
      body.insertBefore(box, body.firstChild);
    }
    box.textContent = message;
    box.classList.remove('hidden');
  }

  function errorMessageFromXhr(xhr) {
    var requestFailed = i18n('request-failed', 'Request failed');
    if (!xhr) {
      return requestFailed;
    }
    try {
      var parsed = JSON.parse(xhr.responseText);
      if (parsed && parsed.message) {
        return String(parsed.message);
      }
    } catch (ignored) {
      // Non-JSON error response; fall through to a generic message.
    }
    if (xhr.status === 403) {
      return i18n('request-rejected', 'Request was rejected');
    }
    if (xhr.status === 413) {
      return i18n('request-too-large', 'Request body is too large');
    }
    if (xhr.status === 429) {
      return i18n('too-many-requests', 'Too many requests. Please try again later.');
    }
    return requestFailed + (xhr.status ? ' (HTTP ' + xhr.status + ')' : '');
  }

  function visibleModals() {
    return Array.prototype.filter.call(
      document.querySelectorAll('[data-modal]'),
      function (modal) { return !modal.classList.contains('hidden'); }
    );
  }

  function syncBodyLock() {
    document.body.classList.toggle('modal-open', visibleModals().length > 0);
  }

  function openModal(name) {
    var selector = '[data-modal="' + String(name).replace(/["\\]/g, '\\$&') + '"]';
    var modal = document.querySelector(selector);
    if (!modal) {
      return;
    }
    modal.classList.remove('hidden');
    modal.setAttribute('aria-hidden', 'false');
    var focusable = modal.querySelector('input:not([type="hidden"]):not([disabled]), select:not([disabled]), textarea:not([disabled]), button:not([disabled])');
    if (focusable) {
      focusable.focus({ preventScroll: true });
    }
    syncBodyLock();
  }

  function closeModal(modal) {
    if (!modal) {
      return;
    }
    var form = modal.querySelector('form');
    if (form) {
      clearFormError(form);
    }
    var remove = modal.hasAttribute('data-modal-remove');
    var refresh = modal.hasAttribute('data-modal-refresh');
    if (remove) {
      modal.remove();
    } else {
      modal.classList.add('hidden');
      modal.setAttribute('aria-hidden', 'true');
    }
    syncBodyLock();
    if (refresh) {
      window.location.reload();
    }
  }

  function initIcons() {
    if (window.lucide && typeof window.lucide.createIcons === 'function') {
      window.lucide.createIcons();
    }
  }

  document.addEventListener('alpine:init', function () {
    if (!window.Alpine) {
      return;
    }
    window.Alpine.data('userMenu', function () {
      return {
        open: false,
        toggle: function () { this.open = !this.open; },
        close: function () { this.open = false; }
      };
    });
    window.Alpine.data('toastCenter', function () {
      return {
        toasts: [],
        nextId: 1,
        init: function () {
          var self = this;
          window.addEventListener('km-toast', function (event) {
            var detail = event.detail || {};
            var id = self.nextId++;
            var type = detail.type || 'info';
            var toastClass = type === 'success'
              ? 'toast toast-success'
              : (type === 'error' ? 'toast toast-error' : 'toast toast-info');
            var toast = {
              id: id,
              type: type,
              message: detail.message || '',
              toastClass: toastClass,
              dismiss: function () {
                self.dismiss(id);
              }
            };
            self.toasts.push(toast);
            window.setTimeout(function () {
              self.dismiss(id);
            }, type === 'error' ? 8000 : 4500);
          });
        },
        dismiss: function (id) {
          this.toasts = this.toasts.filter(function (toast) { return toast.id !== id; });
        }
      };
    });
  });

  document.addEventListener('click', function (event) {
    var target = event.target;
    if (!(target instanceof Element)) {
      return;
    }

    var opener = target.closest('[data-modal-open]');
    if (opener) {
      event.preventDefault();
      openModal(opener.getAttribute('data-modal-open'));
      return;
    }

    var closer = target.closest('[data-modal-close]');
    if (closer) {
      event.preventDefault();
      closeModal(modalFrom(closer));
      return;
    }

    if (target.matches('[data-modal]')) {
      closeModal(target);
      return;
    }

    var copy = target.closest('[data-copy]');
    if (copy) {
      event.preventDefault();
      var value = copy.getAttribute('data-copy') || '';
      if (navigator.clipboard && navigator.clipboard.writeText) {
        navigator.clipboard.writeText(value).then(function () {
          emitToast('success', i18n('copied', 'Copied to clipboard'));
        }, function () {
          emitToast('error', i18n('clipboard-unavailable', 'Clipboard is not available'));
        });
      } else {
        emitToast('error', i18n('clipboard-unavailable', 'Clipboard is not available'));
      }
    }
  });

  document.addEventListener('keydown', function (event) {
    if (event.key !== 'Escape') {
      return;
    }
    var open = visibleModals();
    if (open.length > 0) {
      closeModal(open[open.length - 1]);
    }
  });

  document.addEventListener('DOMContentLoaded', function () {
    initIcons();
    var type = document.body.getAttribute('data-flash-type');
    var message = document.body.getAttribute('data-flash-message');
    if (type && message) {
      window.setTimeout(function () { emitToast(type, message); }, 60);
    }
  });

  document.addEventListener('toast', function (event) {
    var detail = event.detail || {};
    emitToast(detail.type, detail.message);
  });

  document.addEventListener('htmx:beforeRequest', function (event) {
    var elt = event.detail && event.detail.elt;
    clearFormError(formFrom(elt));
  });

  document.addEventListener('htmx:responseError', function (event) {
    var xhr = event.detail && event.detail.xhr;
    var message = errorMessageFromXhr(xhr);
    var elt = event.detail && (event.detail.elt || event.detail.target);
    showFormError(elt, message);
    emitToast('error', message);
  });

  document.addEventListener('htmx:sendError', function () {
    emitToast('error', i18n('network-error', 'Network error — the request could not be sent'));
  });

  document.addEventListener('htmx:timeout', function () {
    emitToast('error', i18n('timeout', 'Request timed out'));
  });

  document.addEventListener('htmx:swapError', function () {
    emitToast('error', i18n('swap-error', 'Could not update the page'));
  });

  document.addEventListener('htmx:afterSwap', function (event) {
    var target = event.detail && event.detail.target;
    var modalRoot = document.getElementById('modal-root');
    if (target && modalRoot && (target === modalRoot || target.closest('#modal-root'))) {
      Array.prototype.forEach.call(document.querySelectorAll('[data-modal]'), function (modal) {
        if (!modalRoot.contains(modal)) {
          modal.classList.add('hidden');
          modal.setAttribute('aria-hidden', 'true');
        }
      });
      syncBodyLock();
    }
    initIcons();
  });

  document.addEventListener('htmx:afterSettle', initIcons);
})();
