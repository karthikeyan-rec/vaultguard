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
    clipboardClearTimerId: null,
    useLocalVault: false,
    localVaultKey: null
  };

  const $ = (id) => document.getElementById(id);

  // -------------------- Browser Web Crypto Vault (Static/Vercel Fallback) --------------------
  const LOCAL_KEY = 'vaultguard_static_vault_v1';

  const b64 = {
    enc: (buf) => btoa(String.fromCharCode(...new Uint8Array(buf))),
    dec: (str) => Uint8Array.from(atob(str), (c) => c.charCodeAt(0))
  };

  async function deriveAesKey(secret, saltBytes, iterations = 150000) {
    const baseKey = await crypto.subtle.importKey(
      'raw',
      new TextEncoder().encode(secret),
      'PBKDF2',
      false,
      ['deriveKey']
    );
    return crypto.subtle.deriveKey(
      { name: 'PBKDF2', salt: saltBytes, iterations, hash: 'SHA-256' },
      baseKey,
      { name: 'AES-GCM', length: 256 },
      false,
      ['encrypt', 'decrypt']
    );
  }

  async function sha256B64(text) {
    const hash = await crypto.subtle.digest('SHA-256', new TextEncoder().encode(text));
    return b64.enc(hash);
  }

  async function aesEncrypt(key, plaintext) {
    const iv = crypto.getRandomValues(new Uint8Array(12));
    const ct = await crypto.subtle.encrypt(
      { name: 'AES-GCM', iv },
      key,
      new TextEncoder().encode(plaintext)
    );
    return { iv: b64.enc(iv), ct: b64.enc(ct) };
  }

  async function aesDecrypt(key, payload) {
    const pt = await crypto.subtle.decrypt(
      { name: 'AES-GCM', iv: b64.dec(payload.iv) },
      key,
      b64.dec(payload.ct)
    );
    return new TextDecoder().decode(pt);
  }

  function loadLocalDb() {
    try {
      return JSON.parse(localStorage.getItem(LOCAL_KEY) || 'null');
    } catch {
      return null;
    }
  }

  function saveLocalDb(db) {
    localStorage.setItem(LOCAL_KEY, JSON.stringify(db));
  }

  function generateStrongPassword(length = 18) {
    const chars = 'ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnpqrstuvwxyz23456789!@#$%^&*';
    const rnd = crypto.getRandomValues(new Uint32Array(length));
    let out = '';
    for (let i = 0; i < length; i++) out += chars[rnd[i] % chars.length];
    return out;
  }

  function makeLocalError(status, message, extra = {}) {
    const err = new Error(message);
    err.status = status;
    err.data = { error: message, ...extra };
    return err;
  }

  async function localApi(url, options = {}) {
    const method = (options.method || 'GET').toUpperCase();
    const body = options.body ? JSON.parse(options.body) : {};
    const [path, rawQuery] = url.split('?');
    const db = loadLocalDb();

    if (path === '/api/status' && method === 'GET') {
      const unlocked = Boolean(state.localVaultKey && db);
      return {
        hasAccount: Boolean(db && db.user),
        unlocked,
        userId: unlocked ? 1 : undefined,
        username: unlocked ? db.user.username : undefined,
        autoLockMinutes: db?.settings?.autoLockMinutes ?? 5,
        otpEnabled: Boolean(db?.settings?.otpEnabled),
        lockoutLongHours: db?.settings?.lockoutLongHours ?? 12
      };
    }

    if (path === '/api/generate-password' && method === 'GET') {
      const params = new URLSearchParams(rawQuery || '');
      const len = Math.max(8, Math.min(64, Number(params.get('length') || 18)));
      return { password: generateStrongPassword(len) };
    }

    if (path === '/api/signup' && method === 'POST') {
      if (db && db.user) throw makeLocalError(400, 'An account already exists for this browser vault.');
      const pw = body.masterPassword || '';
      if (pw.length < 12 || !/[A-Z]/.test(pw) || !/[a-z]/.test(pw) || !/[0-9]/.test(pw) || !/[^A-Za-z0-9]/.test(pw)) {
        throw makeLocalError(400, 'Master password must be 12+ chars with upper, lower, number, and symbol.');
      }
      if (pw !== body.confirmPassword) throw makeLocalError(400, 'Passwords do not match.');
      if (!body.username || !body.username.trim()) throw makeLocalError(400, 'Username is required.');

      const rawVaultKey = b64.enc(crypto.getRandomValues(new Uint8Array(32)));
      const masterSalt = crypto.getRandomValues(new Uint8Array(16));
      const masterKek = await deriveAesKey(pw, masterSalt);
      const wrappedVaultKey = await aesEncrypt(masterKek, rawVaultKey);

      const recoveryCode = [1, 2, 3, 4].map(() => generateStrongPassword(4).toUpperCase()).join('-');
      const recSalt = crypto.getRandomValues(new Uint8Array(16));
      const recKek = await deriveAesKey(recoveryCode, recSalt);
      const recoveryWrappedKey = await aesEncrypt(recKek, rawVaultKey);

      const pwHash = await sha256B64(b64.enc(masterSalt) + ':' + pw);
      saveLocalDb({
        user: {
          username: body.username.trim(),
          email: body.email || '',
          phone: body.phone || '',
          salt: b64.enc(masterSalt),
          pwHash,
          wrappedVaultKey,
          recSalt: b64.enc(recSalt),
          recoveryWrappedKey
        },
        settings: { otpEnabled: false, autoLockMinutes: 5, lockoutLongHours: 12, otpExpiryMinutes: 5 },
        security: { failedAttempts: 0, lockUntil: 0 },
        credentials: [],
        nextId: 1
      });
      return { recoveryCode };
    }

    if (path === '/api/login' && method === 'POST') {
      if (!db || !db.user) throw makeLocalError(401, 'Invalid username or password.');
      const now = Date.now();
      if (db.security.lockUntil && db.security.lockUntil > now) {
        const secs = Math.ceil((db.security.lockUntil - now) / 1000);
        throw makeLocalError(423, 'Account temporarily locked.', { lockedSeconds: secs });
      }
      const pwHash = await sha256B64(db.user.salt + ':' + (body.masterPassword || ''));
      if (body.username?.trim() !== db.user.username || pwHash !== db.user.pwHash) {
        db.security.failedAttempts = (db.security.failedAttempts || 0) + 1;
        if (db.security.failedAttempts >= 3) {
          db.security.lockUntil = now + 45000;
          db.security.failedAttempts = 0;
          saveLocalDb(db);
          throw makeLocalError(423, 'Too many failed attempts. Locked for 45 seconds.', { lockedSeconds: 45 });
        }
        saveLocalDb(db);
        throw makeLocalError(401, 'Invalid username or password.');
      }
      const masterKek = await deriveAesKey(body.masterPassword, b64.dec(db.user.salt));
      const rawVaultKey = await aesDecrypt(masterKek, db.user.wrappedVaultKey);
      state.localVaultKey = await crypto.subtle.importKey(
        'raw',
        b64.dec(rawVaultKey),
        { name: 'AES-GCM' },
        false,
        ['encrypt', 'decrypt']
      );
      db.security.failedAttempts = 0;
      db.security.lockUntil = 0;
      saveLocalDb(db);
      return { status: 'SUCCESS', userId: 1, username: db.user.username };
    }

    if (path === '/api/logout' && method === 'POST') {
      state.localVaultKey = null;
      return { ok: true };
    }

    if (path === '/api/recover' && method === 'POST') {
      if (!db || !db.user || body.username?.trim() !== db.user.username) {
        throw makeLocalError(400, 'Invalid recovery code.');
      }
      const pw = body.newMasterPassword || '';
      if (pw.length < 12 || pw !== body.confirmPassword) {
        throw makeLocalError(400, 'New password must be 12+ characters and match confirmation.');
      }
      try {
        const recKek = await deriveAesKey((body.recoveryCode || '').trim(), b64.dec(db.user.recSalt));
        const rawVaultKey = await aesDecrypt(recKek, db.user.recoveryWrappedKey);
        const newSalt = crypto.getRandomValues(new Uint8Array(16));
        const newKek = await deriveAesKey(pw, newSalt);
        db.user.salt = b64.enc(newSalt);
        db.user.pwHash = await sha256B64(db.user.salt + ':' + pw);
        db.user.wrappedVaultKey = await aesEncrypt(newKek, rawVaultKey);
        db.security = { failedAttempts: 0, lockUntil: 0 };
        saveLocalDb(db);
        return { message: 'Master password updated. You can now log in.' };
      } catch {
        throw makeLocalError(400, 'Invalid recovery code.');
      }
    }

    if (path === '/api/wipe' && method === 'POST') {
      if (body.confirmText !== 'WIPE') throw makeLocalError(400, 'Type WIPE to confirm vault deletion.');
      localStorage.removeItem(LOCAL_KEY);
      state.localVaultKey = null;
      return { ok: true };
    }

    if (!state.localVaultKey || !db) throw makeLocalError(401, 'Vault is locked. Please log in.');

    if (path === '/api/credentials' && method === 'GET') {
      const params = new URLSearchParams(rawQuery || '');
      const q = (params.get('q') || '').trim().toLowerCase();
      const cat = params.get('category') || '';
      const all = db.credentials || [];
      const categories = [...new Set(all.map((c) => c.category || 'General'))].sort();
      const filtered = all.filter((c) => {
        const matchQ = !q || [c.websiteName, c.websiteUrl, c.accountUsername, c.notes]
          .some((f) => (f || '').toLowerCase().includes(q));
        const matchCat = !cat || cat === 'All' || (c.category || 'General') === cat;
        return matchQ && matchCat;
      });
      return {
        items: filtered.map(({ encryptedPassword, ...rest }) => rest),
        categories,
        totalCount: all.length
      };
    }

    if (path === '/api/credentials' && method === 'POST') {
      if (!body.websiteName?.trim() || !body.password) throw makeLocalError(400, 'Website name and password are required.');
      const encryptedPassword = await aesEncrypt(state.localVaultKey, body.password);
      const item = {
        id: db.nextId++,
        websiteName: body.websiteName.trim(),
        websiteUrl: (body.websiteUrl || '').trim(),
        accountUsername: (body.accountUsername || '').trim(),
        category: (body.category || 'General').trim() || 'General',
        notes: (body.notes || '').trim(),
        updatedAt: new Date().toISOString(),
        encryptedPassword
      };
      db.credentials.push(item);
      saveLocalDb(db);
      const { encryptedPassword: _, ...dto } = item;
      return dto;
    }

    const revealMatch = path.match(/^\/api\/credentials\/(\d+)\/reveal$/);
    if (revealMatch && method === 'POST') {
      const id = Number(revealMatch[1]);
      const pwHash = await sha256B64(db.user.salt + ':' + (body.masterPassword || ''));
      if (pwHash !== db.user.pwHash) throw makeLocalError(401, 'Incorrect master password.');
      const item = db.credentials.find((c) => c.id === id);
      if (!item) throw makeLocalError(404, 'Credential not found.');
      return { password: await aesDecrypt(state.localVaultKey, item.encryptedPassword) };
    }

    const idMatch = path.match(/^\/api\/credentials\/(\d+)$/);
    if (idMatch && method === 'PUT') {
      const id = Number(idMatch[1]);
      const item = db.credentials.find((c) => c.id === id);
      if (!item) throw makeLocalError(404, 'Credential not found.');
      item.websiteName = (body.websiteName || item.websiteName).trim();
      item.websiteUrl = (body.websiteUrl || '').trim();
      item.accountUsername = (body.accountUsername || '').trim();
      item.category = (body.category || 'General').trim() || 'General';
      item.notes = (body.notes || '').trim();
      item.updatedAt = new Date().toISOString();
      if (body.password) item.encryptedPassword = await aesEncrypt(state.localVaultKey, body.password);
      saveLocalDb(db);
      const { encryptedPassword: _, ...dto } = item;
      return dto;
    }

    if (idMatch && method === 'DELETE') {
      const id = Number(idMatch[1]);
      db.credentials = db.credentials.filter((c) => c.id !== id);
      saveLocalDb(db);
      return { ok: true };
    }

    if (path === '/api/settings' && method === 'GET') {
      return db.settings;
    }

    if (path === '/api/settings' && method === 'PUT') {
      db.settings = {
        otpEnabled: Boolean(body.otpEnabled),
        autoLockMinutes: Math.max(1, Number(body.autoLockMinutes) || 5),
        lockoutLongHours: Number(body.lockoutLongHours) === 24 ? 24 : 12,
        otpExpiryMinutes: Math.max(1, Number(body.otpExpiryMinutes) || 5)
      };
      saveLocalDb(db);
      return { ok: true };
    }

    if (path === '/api/change-password' && method === 'POST') {
      const curHash = await sha256B64(db.user.salt + ':' + (body.currentPassword || ''));
      if (curHash !== db.user.pwHash) throw makeLocalError(401, 'Invalid current password.');
      const next = body.newPassword || '';
      if (next.length < 12 || next !== body.confirmPassword) {
        throw makeLocalError(400, 'New password must be 12+ characters and match confirmation.');
      }
      const oldKek = await deriveAesKey(body.currentPassword, b64.dec(db.user.salt));
      const rawVaultKey = await aesDecrypt(oldKek, db.user.wrappedVaultKey);
      const newSalt = crypto.getRandomValues(new Uint8Array(16));
      const newKek = await deriveAesKey(next, newSalt);
      db.user.salt = b64.enc(newSalt);
      db.user.pwHash = await sha256B64(db.user.salt + ':' + next);
      db.user.wrappedVaultKey = await aesEncrypt(newKek, rawVaultKey);
      saveLocalDb(db);
      return { message: 'Master password updated successfully.' };
    }

    throw makeLocalError(404, 'Endpoint not found.');
  }

  // -------------------- API Helper --------------------
  async function api(url, options = {}) {
    if (state.useLocalVault) {
      return localApi(url, options);
    }
    const res = await fetch(url, {
      headers: { 'Content-Type': 'application/json', ...(options.headers || {}) },
      ...options
    });
    const contentType = res.headers.get('content-type') || '';
    if (res.status === 404 && url === '/api/status') {
      state.useLocalVault = true;
      return localApi(url, options);
    }
    if (!contentType.includes('application/json') && url === '/api/status') {
      state.useLocalVault = true;
      return localApi(url, options);
    }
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
    $('btn-goto-signup').addEventListener('click', () => showAuthView('view-signup'));
    $('btn-goto-login').addEventListener('click', () => showAuthView('view-login'));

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

    $('btn-export-vault').addEventListener('click', () => {
      if (!state.useLocalVault) {
        toast('Your local Java vault is stored in password_manager.db in your project folder.', 'info');
        return;
      }
      const db = loadLocalDb();
      if (!db) {
        toast('No browser vault data found to export.', 'error');
        return;
      }
      const blob = new Blob([JSON.stringify(db, null, 2)], { type: 'application/json' });
      const a = document.createElement('a');
      a.href = URL.createObjectURL(blob);
      a.download = `vaultguard-${db.user?.username || 'backup'}.json`;
      a.click();
      URL.revokeObjectURL(a.href);
      toast('Encrypted vault exported! Import it on any device to sign in.', 'success');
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
