(() => {
  const state = {
    unlocked: false,
    hasAccount: false,
    userId: null,
    username: '',
    autoLockMinutes: 5,
    credentials: [],
    categories: [],
    selectedCategory: 'All',
    searchQuery: '',
    activeRevealItem: null,
    lockoutTimerId: null,
    inactivityTimerId: null,
    clipboardClearTimerId: null
  };

  const $ = (id) => document.getElementById(id);

  // -------------------- API Helper --------------------
  async function api(url, options = {}) {
    const res = await fetch(url, {
      headers: { 'Content-Type': 'application/json', ...(options.headers || {}) },
      ...options
    });
    const data = await res.json().catch(() => ({}));
    if (!res.ok) {
      const err = new Error(data.error || `Request failed (${res.status})`);
      err.status = res.status;
      err.data = data;
      throw err;
    }
    return data;
  }

  // -------------------- Toasts & Theme --------------------
  function toast(message, type = 'info') {
    const el = document.createElement('div');
    el.className = `toast ${type}`;
    el.textContent = message;
    $('toast-container').appendChild(el);
    setTimeout(() => el.remove(), 3400);
  }

  function initTheme() {
    const saved = localStorage.getItem('vaultguard_theme') || 'dark';
    document.documentElement.setAttribute('data-theme', saved);
    const toggle = () => {
      const next = document.documentElement.getAttribute('data-theme') === 'dark' ? 'light' : 'dark';
      document.documentElement.setAttribute('data-theme', next);
      localStorage.setItem('vaultguard_theme', next);
    };
    $('auth-theme-toggle').addEventListener('click', toggle);
    $('app-theme-toggle').addEventListener('click', toggle);
  }

  // -------------------- Views & Modals --------------------
  function showAuthView(viewId) {
    $('auth-shell').classList.remove('hidden');
    $('app-shell').classList.add('hidden');
    ['view-signup', 'view-login', 'view-otp', 'view-recover'].forEach((id) => {
      $(id).classList.toggle('hidden', id !== viewId);
    });
    clearAlerts();
  }

  function showDashboard() {
    $('auth-shell').classList.add('hidden');
    $('app-shell').classList.remove('hidden');
    $('user-display').textContent = state.username || 'User';
    $('user-avatar').textContent = (state.username || 'U').charAt(0).toUpperCase();
    resetInactivityTimer();
  }

  function clearAlerts() {
    document.querySelectorAll('.alert-error').forEach((el) => {
      el.textContent = '';
      el.classList.add('hidden');
    });
  }

  function showError(id, msg) {
    const el = $(id);
    el.textContent = msg;
    el.classList.remove('hidden');
  }

  function openModal(id) { $(id).classList.remove('hidden'); }
  function closeModal(id) { $(id).classList.add('hidden'); }

  // -------------------- Password Strength --------------------
  function evaluateStrength(pw) {
    const reqs = {
      len: pw.length >= 12,
      upper: /[A-Z]/.test(pw),
      lower: /[a-z]/.test(pw),
      digit: /[0-9]/.test(pw),
      symbol: /[^A-Za-z0-9]/.test(pw)
    };
    const score = Object.values(reqs).filter(Boolean).length;
    return { reqs, score };
  }

  function bindStrengthMeter() {
    const input = $('su-password');
    const bar = $('su-strength-bar');
    const text = $('su-strength-text');
    const list = $('su-reqs');

    input.addEventListener('input', () => {
      const { reqs, score } = evaluateStrength(input.value);
      list.querySelectorAll('li').forEach((li) => {
        li.classList.toggle('met', Boolean(reqs[li.dataset.req]));
      });
      const pct = (score / 5) * 100;
      bar.style.width = `${pct}%`;
      const colors = ['#ef4444', '#ef4444', '#f59e0b', '#eab308', '#22c55e', '#10b981'];
      const labels = ['Enter a strong master password', 'Very weak', 'Weak', 'Fair', 'Strong', 'Excellent'];
      bar.style.background = colors[score];
      text.textContent = input.value ? labels[score] : labels[0];
    });
  }

  // -------------------- Lockout & Auto-Lock --------------------
  function startLockoutCountdown(seconds) {
    if (state.lockoutTimerId) clearInterval(state.lockoutTimerId);
    let remaining = Math.max(1, Number(seconds) || 0);
    const banner = $('login-lockout-banner');
    const timerEl = $('login-lockout-timer');
    const submitBtn = $('li-submit');

    const render = () => {
      if (remaining <= 0) {
        clearInterval(state.lockoutTimerId);
        state.lockoutTimerId = null;
        banner.classList.add('hidden');
        submitBtn.disabled = false;
        return;
      }
      const mins = Math.floor(remaining / 60);
      const secs = remaining % 60;
      timerEl.textContent = mins > 0 ? `Try again in ${mins}m ${secs}s` : `Try again in ${secs}s`;
      banner.classList.remove('hidden');
      submitBtn.disabled = true;
      remaining -= 1;
    };
    render();
    state.lockoutTimerId = setInterval(render, 1000);
  }

  function resetInactivityTimer() {
    if (state.inactivityTimerId) clearTimeout(state.inactivityTimerId);
    if (!state.unlocked) return;
    const ms = Math.max(1, state.autoLockMinutes || 5) * 60 * 1000;
    state.inactivityTimerId = setTimeout(async () => {
      await lockVault('Vault auto-locked due to inactivity.');
    }, ms);
  }

  async function lockVault(reason = 'Vault locked.') {
    try { await api('/api/logout', { method: 'POST' }); } catch (_) {}
    state.unlocked = false;
    state.credentials = [];
    if (state.inactivityTimerId) clearTimeout(state.inactivityTimerId);
    showAuthView('view-login');
    toast(reason, 'info');
  }

  // -------------------- Bootstrap --------------------
  async function refreshStatus() {
    const status = await api('/api/status');
    state.hasAccount = status.hasAccount;
    state.unlocked = status.unlocked;
    if (status.unlocked) {
      state.userId = status.userId;
      state.username = status.username;
      state.autoLockMinutes = status.autoLockMinutes || 5;
      $('stat-autolock').textContent = `${state.autoLockMinutes} min`;
      $('stat-otp').textContent = status.otpEnabled ? 'On' : 'Off';
      showDashboard();
      await loadCredentials();
      await loadSettings();
    } else {
      showAuthView(status.hasAccount ? 'view-login' : 'view-signup');
    }
  }

  // -------------------- Auth Handlers --------------------
  function bindAuthHandlers() {
    $('form-signup').addEventListener('submit', async (e) => {
      e.preventDefault();
      clearAlerts();
      try {
        const res = await api('/api/signup', {
          method: 'POST',
          body: JSON.stringify({
            username: $('su-username').value.trim(),
            email: $('su-email').value.trim(),
            phone: $('su-phone').value.trim(),
            masterPassword: $('su-password').value,
            confirmPassword: $('su-confirm').value
          })
        });
        $('recovery-code-display').textContent = res.recoveryCode;
        $('chk-recovery-saved').checked = false;
        $('btn-recovery-done').disabled = true;
        openModal('modal-recovery');
      } catch (err) {
        showError('su-error', err.message);
      }
    });

    $('chk-recovery-saved').addEventListener('change', (e) => {
      $('btn-recovery-done').disabled = !e.target.checked;
    });

    $('btn-copy-recovery').addEventListener('click', () => {
      navigator.clipboard.writeText($('recovery-code-display').textContent);
      toast('Recovery code copied to clipboard.', 'success');
    });

    $('btn-recovery-done').addEventListener('click', () => {
      closeModal('modal-recovery');
      showAuthView('view-login');
      toast('Vault created! Sign in with your master password.', 'success');
    });

    $('form-login').addEventListener('submit', async (e) => {
      e.preventDefault();
      clearAlerts();
      try {
        const res = await api('/api/login', {
          method: 'POST',
          body: JSON.stringify({
            username: $('li-username').value.trim(),
            masterPassword: $('li-password').value
          })
        });
        $('li-password').value = '';
        if (res.status === 'OTP_REQUIRED') {
          state.userId = res.userId;
          showAuthView('view-otp');
          $('otp-code').focus();
          toast('Verification code issued (check server console in dev mode).', 'info');
        } else {
          await refreshStatus();
          toast('Vault unlocked.', 'success');
        }
      } catch (err) {
        if (err.status === 423 && err.data && err.data.lockedSeconds) {
          startLockoutCountdown(err.data.lockedSeconds);
        }
        showError('li-error', err.message);
      }
    });

    $('form-otp').addEventListener('submit', async (e) => {
      e.preventDefault();
      clearAlerts();
      try {
        await api('/api/otp/verify', {
          method: 'POST',
          body: JSON.stringify({ userId: state.userId, code: $('otp-code').value.trim() })
        });
        $('otp-code').value = '';
        await refreshStatus();
        toast('Vault unlocked.', 'success');
      } catch (err) {
        showError('otp-error', err.message);
      }
    });

    $('btn-resend-otp').addEventListener('click', async () => {
      try {
        const res = await api('/api/otp/resend', {
          method: 'POST',
          body: JSON.stringify({ userId: state.userId })
        });
        toast(res.message, 'info');
      } catch (err) {
        showError('otp-error', err.message);
      }
    });

    $('btn-otp-back').addEventListener('click', () => showAuthView('view-login'));
    $('btn-goto-recover').addEventListener('click', () => showAuthView('view-recover'));
    $('btn-recover-back').addEventListener('click', () => showAuthView('view-login'));

    $('form-recover').addEventListener('submit', async (e) => {
      e.preventDefault();
      clearAlerts();
      try {
        const res = await api('/api/recover', {
          method: 'POST',
          body: JSON.stringify({
            username: $('rec-username').value.trim(),
            recoveryCode: $('rec-code').value.trim(),
            newMasterPassword: $('rec-new').value,
            confirmPassword: $('rec-confirm').value
          })
        });
        $('form-recover').reset();
        showAuthView('view-login');
        toast(res.message, 'success');
      } catch (err) {
        showError('rec-error', err.message);
      }
    });

    $('btn-open-wipe').addEventListener('click', () => {
      $('wipe-confirm-input').value = '';
      clearAlerts();
      openModal('modal-wipe');
    });

    $('btn-confirm-wipe').addEventListener('click', async () => {
      clearAlerts();
      try {
        await api('/api/wipe', {
          method: 'POST',
          body: JSON.stringify({ confirmText: $('wipe-confirm-input').value.trim() })
        });
        closeModal('modal-wipe');
        toast('Vault wiped. You can create a new account.', 'info');
        await refreshStatus();
      } catch (err) {
        showError('wipe-error', err.message);
      }
    });
  }

  // -------------------- Vault & Credentials --------------------
  async function loadCredentials() {
    const params = new URLSearchParams();
    if (state.searchQuery) params.set('q', state.searchQuery);
    if (state.selectedCategory && state.selectedCategory !== 'All') {
      params.set('category', state.selectedCategory);
    }
    const data = await api(`/api/credentials?${params.toString()}`);
    state.credentials = data.items || [];
    state.categories = data.categories || [];

    $('stat-total').textContent = data.totalCount ?? state.credentials.length;
    $('nav-count').textContent = data.totalCount ?? state.credentials.length;
    $('stat-categories').textContent = state.categories.length;

    renderCategories();
    renderCredentials();
  }

  function renderCategories() {
    const container = $('category-pills');
    const cats = ['All', ...state.categories];
    container.innerHTML = '';
    cats.forEach((cat) => {
      const btn = document.createElement('button');
      btn.type = 'button';
      btn.className = `cat-pill ${state.selectedCategory === cat ? 'active' : ''}`;
      btn.textContent = cat;
      btn.addEventListener('click', () => {
        state.selectedCategory = cat;
        loadCredentials();
      });
      container.appendChild(btn);
    });
  }

  function renderCredentials() {
    const grid = $('credentials-grid');
    const empty = $('empty-state');
    grid.innerHTML = '';

    if (state.credentials.length === 0) {
      empty.classList.remove('hidden');
      return;
    }
    empty.classList.add('hidden');

    state.credentials.forEach((c) => {
      const card = document.createElement('article');
      card.className = 'cred-card';

      const initial = (c.websiteName || '?').charAt(0).toUpperCase();
      card.innerHTML = `
        <div class="cred-head">
          <div class="cred-icon">${escapeHtml(initial)}</div>
          <div>
            <div class="cred-title">${escapeHtml(c.websiteName)}</div>
            <span class="cred-url">${escapeHtml(c.websiteUrl || 'No URL')}</span>
          </div>
          <span class="pill" style="margin-left:auto">${escapeHtml(c.category || 'General')}</span>
        </div>
        <div class="cred-body">
          <div class="cred-user-row">
            <span class="mono">${escapeHtml(c.accountUsername || '—')}</span>
            <button class="link-btn btn-copy-user" type="button">Copy</button>
          </div>
        </div>
        <div class="cred-actions">
          <button class="btn btn-secondary btn-view" type="button">View</button>
          <button class="btn btn-secondary btn-edit" type="button">Edit</button>
          <button class="btn btn-danger-outline btn-del" type="button">Delete</button>
        </div>
      `;

      card.querySelector('.btn-copy-user').addEventListener('click', () => {
        if (!c.accountUsername) return;
        navigator.clipboard.writeText(c.accountUsername);
        toast('Username copied.', 'success');
      });
      card.querySelector('.btn-view').addEventListener('click', () => openRevealModal(c));
      card.querySelector('.btn-edit').addEventListener('click', () => openCredentialModal(c));
      card.querySelector('.btn-del').addEventListener('click', () => deleteCredential(c));

      grid.appendChild(card);
    });
  }

  function openCredentialModal(item = null) {
    clearAlerts();
    $('form-credential').reset();
    $('cred-id').value = item ? item.id : '';
    $('cred-modal-title').textContent = item ? 'Edit Credential' : 'Add Credential';
    $('cred-pw-hint').textContent = item ? '(leave blank to keep existing)' : '*';
    $('cred-password').required = !item;

    if (item) {
      $('cred-name').value = item.websiteName || '';
      $('cred-category').value = item.category || 'General';
      $('cred-url').value = item.websiteUrl || '';
      $('cred-username').value = item.accountUsername || '';
      $('cred-notes').value = item.notes || '';
    }
    openModal('modal-credential');
  }

  function openRevealModal(item) {
    state.activeRevealItem = item;
    clearAlerts();
    $('rev-title').textContent = item.websiteName;
    const urlEl = $('rev-url');
    urlEl.textContent = item.websiteUrl || '—';
    urlEl.href = item.websiteUrl && item.websiteUrl.startsWith('http') ? item.websiteUrl : '#';
    $('rev-username').textContent = item.accountUsername || '—';
    $('rev-category').textContent = item.category || 'General';
    $('rev-notes').textContent = item.notes || '—';

    $('rev-master').value = '';
    $('rev-password-text').textContent = '';
    $('rev-unlock-box').classList.remove('hidden');
    $('rev-secret-box').classList.add('hidden');
    openModal('modal-reveal');
  }

  async function deleteCredential(item) {
    if (!confirm(`Delete "${item.websiteName}"? This cannot be undone.`)) return;
    try {
      await api(`/api/credentials/${item.id}`, { method: 'DELETE' });
      toast('Credential deleted.', 'success');
      await loadCredentials();
    } catch (err) {
      toast(err.message, 'error');
    }
  }

  // -------------------- Dashboard Handlers --------------------
  function bindDashboardHandlers() {
    document.querySelectorAll('.nav-item').forEach((btn) => {
      btn.addEventListener('click', () => {
        const target = btn.dataset.tab;
        document.querySelectorAll('.nav-item').forEach((b) => b.classList.toggle('active', b === btn));
        document.querySelectorAll('.tab-panel').forEach((p) => {
          p.classList.toggle('hidden', p.id !== `tab-${target}`);
        });
        if (target === 'generator' && $('gen-output').textContent === 'Click Generate') {
          generateStandalonePassword();
        }
      });
    });

    $('btn-lock-vault').addEventListener('click', () => lockVault('Vault locked.'));
    $('btn-add-credential').addEventListener('click', () => openCredentialModal(null));
    $('btn-empty-add').addEventListener('click', () => openCredentialModal(null));

    let searchDebounce;
    $('search-input').addEventListener('input', (e) => {
      clearTimeout(searchDebounce);
      searchDebounce = setTimeout(() => {
        state.searchQuery = e.target.value.trim();
        loadCredentials();
      }, 150);
    });

    $('form-credential').addEventListener('submit', async (e) => {
      e.preventDefault();
      clearAlerts();
      const id = $('cred-id').value;
      const payload = {
        websiteName: $('cred-name').value.trim(),
        category: $('cred-category').value.trim() || 'General',
        websiteUrl: $('cred-url').value.trim(),
        accountUsername: $('cred-username').value.trim(),
        password: $('cred-password').value,
        notes: $('cred-notes').value.trim()
      };
      try {
        if (id) {
          await api(`/api/credentials/${id}`, { method: 'PUT', body: JSON.stringify(payload) });
          toast('Credential updated.', 'success');
        } else {
          await api('/api/credentials', { method: 'POST', body: JSON.stringify(payload) });
          toast('Credential encrypted & saved.', 'success');
        }
        closeModal('modal-credential');
        await loadCredentials();
      } catch (err) {
        showError('cred-error', err.message);
      }
    });

    $('btn-cred-gen').addEventListener('click', async () => {
      const data = await api('/api/generate-password?length=20');
      $('cred-password').value = data.password;
      $('cred-password').type = 'text';
      toast('Strong password generated.', 'info');
    });

    $('btn-rev-unlock').addEventListener('click', async () => {
      clearAlerts();
      if (!state.activeRevealItem) return;
      try {
        const res = await api(`/api/credentials/${state.activeRevealItem.id}/reveal`, {
          method: 'POST',
          body: JSON.stringify({ masterPassword: $('rev-master').value })
        });
        $('rev-master').value = '';
        $('rev-password-text').textContent = res.password;
        $('rev-unlock-box').classList.add('hidden');
        $('rev-secret-box').classList.remove('hidden');
      } catch (err) {
        showError('rev-error', err.message);
      }
    });

    $('btn-rev-copy').addEventListener('click', () => {
      const secret = $('rev-password-text').textContent;
      if (!secret) return;
      navigator.clipboard.writeText(secret);
      toast('Copied! Clipboard will auto-clear in 20 seconds.', 'success');
      if (state.clipboardClearTimerId) clearTimeout(state.clipboardClearTimerId);
      state.clipboardClearTimerId = setTimeout(() => {
        navigator.clipboard.writeText('').catch(() => {});
        toast('Clipboard cleared for security.', 'info');
      }, 20000);
    });

    // Generator
    $('gen-length').addEventListener('input', (e) => {
      $('gen-length-val').textContent = e.target.value;
      generateStandalonePassword();
    });
    $('btn-gen-refresh').addEventListener('click', generateStandalonePassword);
    $('btn-gen-copy').addEventListener('click', () => {
      const txt = $('gen-output').textContent;
      navigator.clipboard.writeText(txt);
      toast('Generated password copied.', 'success');
    });

    // Settings
    $('form-settings').addEventListener('submit', async (e) => {
      e.preventDefault();
      try {
        await api('/api/settings', {
          method: 'PUT',
          body: JSON.stringify({
            otpEnabled: $('set-otp').checked,
            autoLockMinutes: Number($('set-autolock').value),
            lockoutLongHours: Number($('set-lockout').value),
            otpExpiryMinutes: Number($('set-otp-expiry').value)
          })
        });
        state.autoLockMinutes = Number($('set-autolock').value) || 5;
        $('stat-autolock').textContent = `${state.autoLockMinutes} min`;
        $('stat-otp').textContent = $('set-otp').checked ? 'On' : 'Off';
        resetInactivityTimer();
        toast('Security settings saved.', 'success');
      } catch (err) {
        toast(err.message, 'error');
      }
    });

    $('form-change-pw').addEventListener('submit', async (e) => {
      e.preventDefault();
      clearAlerts();
      try {
        const res = await api('/api/change-password', {
          method: 'POST',
          body: JSON.stringify({
            currentPassword: $('cp-current').value,
            newPassword: $('cp-new').value,
            confirmPassword: $('cp-confirm').value
          })
        });
        $('form-change-pw').reset();
        toast(res.message, 'success');
      } catch (err) {
        showError('cp-error', err.message);
      }
    });
  }

  async function generateStandalonePassword() {
    const len = $('gen-length').value || 20;
    const data = await api(`/api/generate-password?length=${len}`);
    $('gen-output').textContent = data.password;
    const { score } = evaluateStrength(data.password);
    $('gen-strength-bar').style.width = `${(score / 5) * 100}%`;
    $('gen-strength-bar').style.background = score >= 4 ? '#10b981' : '#f59e0b';
    $('gen-strength-label').textContent = `${len} characters • High-entropy SecureRandom`;
  }

  async function loadSettings() {
    const s = await api('/api/settings');
    $('set-otp').checked = Boolean(s.otpEnabled);
    $('set-autolock').value = s.autoLockMinutes || 5;
    $('set-lockout').value = String(s.lockoutLongHours === 24 ? 24 : 12);
    $('set-otp-expiry').value = s.otpExpiryMinutes || 5;
  }

  // -------------------- Common UI Wiring --------------------
  function bindGlobalHelpers() {
    document.querySelectorAll('.toggle-vis').forEach((btn) => {
      btn.addEventListener('click', () => {
        const input = $(btn.dataset.target);
        const show = input.type === 'password';
        input.type = show ? 'text' : 'password';
        btn.textContent = show ? 'Hide' : 'Show';
      });
    });

    document.querySelectorAll('.modal-close').forEach((btn) => {
      btn.addEventListener('click', () => closeModal(btn.dataset.close));
    });

    ['mousemove', 'keydown', 'click'].forEach((evt) => {
      document.addEventListener(evt, resetInactivityTimer, { passive: true });
    });
  }

  function escapeHtml(str) {
    return String(str || '')
      .replaceAll('&', '&amp;')
      .replaceAll('<', '&lt;')
      .replaceAll('>', '&gt;')
      .replaceAll('"', '&quot;')
      .replaceAll("'", '&#39;');
  }

  // -------------------- Init --------------------
  document.addEventListener('DOMContentLoaded', async () => {
    initTheme();
    bindGlobalHelpers();
    bindStrengthMeter();
    bindAuthHandlers();
    bindDashboardHandlers();
    try {
      await refreshStatus();
    } catch (err) {
      toast('Unable to connect to VaultGuard server.', 'error');
    }
  });
})();
