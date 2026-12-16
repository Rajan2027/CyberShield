/* Sign-in screen. Shown only when the server says authentication is required (production mode), or when a request
   comes back 401. The token is kept in memory only: reloading the page asks for the password again. */
(function () {
  'use strict';
  const els = { box: $('signin'), form: $('si-form'), setup: $('si-setup'), err: $('si-error'), title: $('si-title'), intro: $('si-intro'), submit: $('si-submit'), note: $('si-note'), forgot: $('si-forgot'), back: $('si-back') };
  let view = 'signin', linkToken = '';  // signin | forgot | reset | invite
  let config = { auth_required: false, bootstrap_required: false };
  const inert = (on) => { for (const id of ['sidebar', 'main']) { const n = $(id); if (n) n.inert = on; } };

  const show = (id, on) => { const n = $(id); const label = n.closest('label'); (label || n).hidden = !on; };
  function mode() {
    const first = config.bootstrap_required && view === 'signin';
    const noMail = view === 'forgot' && !config.email_configured;
    els.setup.hidden = !(first || view === 'invite');
    show('si-org', first); show('si-boot', first && config.bootstrap_token_required);
    show('si-email', view === 'signin' || (view === 'forgot' && !noMail));
    show('si-password', view !== 'forgot');
    els.note.hidden = true; els.err.hidden = true;
    els.forgot.hidden = view !== 'signin' || first;
    els.back.hidden = view === 'signin';
    els.submit.hidden = noMail;
    const text = {
      signin: first ? ['Create the first account', 'No accounts exist yet. This creates the owner account and your organization. A setup token from the server operator is required.', 'Create account']
        : ['Sign in', 'This server requires an account. Use the email and password for your organization.', 'Sign in'],
      forgot: noMail ? ['Reset your password', 'This server cannot send email. Ask an owner of your organization to send you a reset link.', '']
        : ['Reset your password', 'Enter your account email. If the account exists, we send a link that works once and expires in one hour.', 'Send reset link'],
      reset: ['Choose a new password', 'Use at least 12 characters. You will be signed out everywhere and must sign in again. Two-factor sign-in stays on.', 'Change password'],
      invite: ['Accept your invitation', 'Tell us your name and choose a password (at least 12 characters). Then sign in.', 'Create account'],
    }[view];
    els.title.textContent = text[0]; els.intro.textContent = text[1]; els.submit.textContent = text[2];
    $('si-pw-label').textContent = view === 'signin' ? 'Password' : 'New password';
    $('si-password').autocomplete = view === 'signin' && !first ? 'current-password' : 'new-password';
    $('si-otp-wrap').hidden = $('si-otp-wrap').hidden || view !== 'signin';
  }
  function setView(next, message) {
    view = next; mode();
    if (message) { els.note.textContent = message; els.note.hidden = false; }
    const focus = { signin: 'si-email', forgot: 'si-email', reset: 'si-password', invite: 'si-name' }[view];
    if (config.bootstrap_required && view === 'signin') $('si-name').focus(); else if (!(view === 'forgot' && !config.email_configured)) $(focus).focus(); else els.back.focus();
  }
  function fail(message, field) {
    els.err.textContent = message; els.err.hidden = false;
    for (const id of ['si-email', 'si-password', 'si-name', 'si-org', 'si-boot']) $(id).removeAttribute('aria-invalid');
    if (field) { $(field).setAttribute('aria-invalid', 'true'); $(field).focus(); }
  }
  function open() {
    if (!els.box.hidden) return;
    mode(); els.err.hidden = true; els.box.hidden = false; inert(true);
    (view === 'invite' ? $('si-name') : view === 'reset' ? $('si-password') : config.bootstrap_required ? $('si-name') : $('si-email')).focus();
  }
  // Keep keyboard focus inside the sign-in dialog: the footer and the skip link sit outside the inert areas.
  els.box.addEventListener('keydown', (event) => {
    if (event.key !== 'Tab') return;
    const items = [...els.box.querySelectorAll('input, button, select, textarea, a[href]')].filter((n) => !n.disabled && n.offsetParent !== null);
    if (!items.length) return;
    const first = items[0], last = items[items.length - 1];
    if (event.shiftKey && document.activeElement === first) { event.preventDefault(); last.focus(); }
    else if (!event.shiftKey && document.activeElement === last) { event.preventDefault(); first.focus(); }
  });
  document.addEventListener('focusin', (event) => {
    if (!els.box.hidden && !els.box.contains(event.target)) {
      const first = [...els.box.querySelectorAll('input, button')].find((n) => !n.disabled && n.offsetParent !== null);
      if (first) first.focus();
    }
  });
  function close() { els.box.hidden = true; inert(false); $('si-password').value = ''; $('si-boot').value = ''; $('si-otp').value = ''; $('si-otp-wrap').hidden = true; $('si-otp').removeAttribute('aria-invalid'); }

  function apply(data) {
    const orgs = data.organizations || (data.organization ? [data.organization] : []);
    window.Session.token = data.access_token;
    window.Session.org = orgs.length ? orgs[0].id : null;
    window.Session.user = data.user;
    window.Session.organizations = orgs;
    close();
    const main = $('main'); if (main) main.focus({ preventScroll: true });  // do not leave focus on the page body
    document.dispatchEvent(new CustomEvent('cs-signed-in', { detail: { data: Object.assign({}, data, { organizations: orgs }) } }));
    toast('Signed in as ' + data.user.email);
  }

  els.form.addEventListener('submit', async (event) => {
    event.preventDefault();
    if (view !== 'signin') return submitLink();
    const email = $('si-email').value.trim(), password = $('si-password').value;
    if (!email) return fail('Enter your email address.', 'si-email');
    if (!password) return fail('Enter your password.', 'si-password');
    els.submit.disabled = true; els.submit.setAttribute('aria-busy', 'true');
    try {
      if (config.bootstrap_required) {
        if (!$('si-name').value.trim()) return fail('Enter your name.', 'si-name');
        if (!$('si-org').value.trim()) return fail('Enter an organization name.', 'si-org');
        const opts = form({ email, password, display_name: $('si-name').value.trim(), organization_name: $('si-org').value.trim() });
        if (config.bootstrap_token_required) opts.headers['X-Bootstrap-Token'] = $('si-boot').value;
        apply(await request('/setup/bootstrap', opts)); config.bootstrap_required = false;
      } else {
        apply(await request('/auth/login', form({ email, password, otp: $('si-otp-wrap').hidden ? undefined : $('si-otp').value.trim() })));
      }
    } catch (e) {
      if (/two-factor code required/i.test(e.message)) needOtp('Enter the 6-digit code from your authenticator app, or a recovery code.');
      else fail(e.message, $('si-otp-wrap').hidden ? 'si-password' : 'si-otp');
    }
    finally { els.submit.disabled = false; els.submit.removeAttribute('aria-busy'); }
  });

  async function submitLink() {
    const password = $('si-password').value;
    els.submit.disabled = true; els.submit.setAttribute('aria-busy', 'true');
    try {
      if (view === 'forgot') {
        const email = $('si-email').value.trim();
        if (!email) return fail('Enter your email address.', 'si-email');
        const r = await request('/auth/forgot-password', form({ email }));
        els.err.hidden = true; els.note.textContent = r.status; els.note.hidden = false;
      } else if (view === 'reset') {
        if (password.length < 12) return fail('Use at least 12 characters.', 'si-password');
        await request('/auth/reset-password', form({ token: linkToken, new_password: password }));
        linkToken = ''; $('si-password').value = '';
        setView('signin', 'Password changed. Sign in with the new password.');
      } else {
        const name = $('si-name').value.trim();
        if (!name) return fail('Enter your name.', 'si-name');
        if (password.length < 12) return fail('Use at least 12 characters.', 'si-password');
        const r = await request('/auth/accept-invite', form({ token: linkToken, display_name: name, password }));
        linkToken = ''; $('si-password').value = ''; $('si-name').value = '';
        $('si-email').value = r.email;
        setView('signin', 'Account created. Sign in with your new password.');
      }
    } catch (e) { fail(e.message, view === 'forgot' ? 'si-email' : 'si-password'); }
    finally { els.submit.disabled = false; els.submit.removeAttribute('aria-busy'); }
  }
  els.forgot.addEventListener('click', () => setView('forgot'));
  els.back.addEventListener('click', () => { linkToken = ''; setView('signin'); });

  function needOtp(message) {
    $('si-otp-wrap').hidden = false; els.err.textContent = message; els.err.hidden = false;
    $('si-otp').setAttribute('aria-invalid', 'true'); $('si-otp').focus();
  }
  // A one-time link (#invite=... or #reset=...). app.js has already moved the address bar on to a normal page,
  // so the token comes from window.LinkHash (first load) or from the hash itself (link pasted into an open tab).
  function takeLink(fragment) {
    const m = /^(invite|reset)=([\w-]{20,200})$/.exec(fragment || '');
    if (!m) return false;
    view = m[1]; linkToken = m[2];
    history.replaceState(null, '', location.pathname + location.search);
    if (els.box.hidden) open(); else mode();
    return true;
  }
  window.addEventListener('hashchange', () => { if (takeLink(location.hash.slice(1))) window.scrollTo(0, 0); });
  window.Auth = {
    open,
    async init() {
      try { config = await request('/auth/config'); } catch (e) { return; }
      if (takeLink(window.LinkHash)) { window.LinkHash = ''; return; }
      if (config.auth_required && !window.Session.token) { if (els.box.hidden) open(); else mode(); }
    },
    signOut() { window.Session.token = null; window.Session.org = null; window.Session.user = null; if (config.auth_required) open(); },
  };
  window.Auth.init();
})();
