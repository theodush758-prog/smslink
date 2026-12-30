const $ = selector => document.querySelector(selector);
let me = null;
let contacts = [];
let activeContact = null;
let socket = null;
let statusPoll = null;
let csrfToken = null;
let emailConfigured = false;
let chatStatusTimer = null;
let sendSignature = '';
let sendRequestKey = '';
let adminSearchTimer = null;
let lastRegisterField = null;
let announcementTargetsLoaded = false;

const esc = value => String(value ?? '').replace(/[&<>"']/g, character => ({
  '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;'
})[character]);
const messageStatus = status => ({
  queued: 'Queued', processing: 'Sending', accepted: 'Accepted by gateway',
  sent: 'Sent', delivered: 'Delivered', failed: 'Failed', retrying: 'Retry scheduled',
  unknown: 'Outcome unknown — needs review', waiting_gateway: 'Waiting for gateway',
  cancelled: 'Cancelled', demo_sent: 'Sent', received: 'Received', demo_received: 'Received'
}[status] || 'Status unavailable');
const messageStatusIcon = status => ({
  queued: '…', processing: '…', accepted: '✓', sent: '✓✓',
  delivered: '✓✓', failed: '!', retrying: '↻',
  unknown: '?', waiting_gateway: '…', cancelled: '–', demo_sent: '✓'
}[status] || '');
const messageStatusShort = status => ({
  queued: 'Queued', processing: 'Sending', accepted: 'Accepted', sent: 'Sent',
  delivered: 'Delivered', failed: 'Failed', retrying: 'Retrying',
  unknown: 'Unknown', waiting_gateway: 'Waiting', cancelled: 'Cancelled', demo_sent: 'Sent'
}[status] || messageStatus(status));
const formatDate = value => {
  if (!value) return '—';
  const date = new Date(String(value).replace(' ', 'T') + (String(value).endsWith('Z') ? '' : 'Z'));
  return Number.isNaN(date.getTime()) ? esc(value) : date.toLocaleString();
};
const formatMessageTime = value => {
  if (!value) return '';
  const raw = String(value);
  const date = new Date(raw.replace(' ', 'T') + (raw.endsWith('Z') ? '' : 'Z'));
  if (Number.isNaN(date.getTime())) return '';
  const time = date.toLocaleTimeString([], { hour: 'numeric', minute: '2-digit' });
  return date.toDateString() === new Date().toDateString()
    ? time
    : `${date.toLocaleDateString()} ${time}`;
};

async function getCsrfToken() {
  if (csrfToken) return csrfToken;
  const response = await fetch('/api/csrf-token', { credentials: 'same-origin', cache: 'no-store' });
  const data = await response.json().catch(() => ({}));
  if (!response.ok || !data.token) throw new Error('Could not initialize secure requests. Refresh the page and try again.');
  csrfToken = data.token;
  return csrfToken;
}

async function api(url, options = {}) {
  const method = String(options.method || 'GET').toUpperCase();
  const headers = { 'Content-Type': 'application/json', ...(options.headers || {}) };
  if (!['GET', 'HEAD', 'OPTIONS'].includes(method)) headers['X-CSRF-Token'] = await getCsrfToken();
  const response = await fetch(url, { credentials: 'same-origin', ...options, method, headers });
  const data = await response.json().catch(() => ({}));
  if (!response.ok) {
    const publicMessage = response.status >= 500
      ? 'Something went wrong. Please try again shortly.'
      : (data.error || 'The request could not be completed. Please try again.');
    const error = new Error(publicMessage);
    error.status = response.status;
    throw error;
  }
  return data;
}

function toast(message) {
  const element = $('#toast');
  element.textContent = message;
  element.classList.add('show');
  clearTimeout(toast.timer);
  toast.timer = setTimeout(() => element.classList.remove('show'), 3200);
}

function modal(html, { required = false } = {}) {
  $('#modalContent').innerHTML = html;
  $('#modal').classList.remove('hidden');
  $('#closeModal').classList.toggle('hidden', required);
  $('#modal').dataset.required = required ? 'true' : 'false';
}

$('#closeModal').addEventListener('click', () => {
  if ($('#modal').dataset.required !== 'true') $('#modal').classList.add('hidden');
});

async function withButton(button, busyText, action) {
  if (!button || button.disabled) return;
  const original = button.innerHTML;
  button.disabled = true;
  button.classList.add('is-loading');
  button.innerHTML = `<span class="spinner" aria-hidden="true"></span>${esc(busyText)}`;
  try {
    return await action();
  } finally {
    button.disabled = false;
    button.classList.remove('is-loading');
    button.innerHTML = original;
  }
}

function formValues(form) {
  const values = Object.fromEntries(new FormData(form));
  for (const input of form.querySelectorAll('input[type=checkbox]')) values[input.name] = input.checked;
  return values;
}

function showAuthError(message) { $('#authError').textContent = message; }
function initials(name) {
  return String(name || 'S').trim().split(/\s+/).slice(0, 2).map(part => part[0]).join('').toUpperCase();
}

document.querySelectorAll('.tab').forEach(button => button.addEventListener('click', () => {
  document.querySelectorAll('.tab').forEach(tab => tab.classList.toggle('active', tab === button));
  $('#loginForm').classList.toggle('hidden', button.dataset.tab !== 'login');
  $('#registerForm').classList.toggle('hidden', button.dataset.tab !== 'register');
  showAuthError('');
  $('#registerError').textContent = '';
  requestAnimationFrame(updateRegisterScrollHint);
}));

$('#loginForm').addEventListener('submit', async event => {
  event.preventDefault();
  const button = event.submitter || event.target.querySelector('[type=submit]');
  try {
    await withButton(button, 'Signing in...', async () => {
      await api('/api/login', { method: 'POST', body: JSON.stringify(formValues(event.target)) });
      await boot();
    });
    showAuthError('');
  } catch (error) {
    showAuthError(error.message);
  }
});

$('#registerForm').addEventListener('submit', async event => {
  event.preventDefault();
  const values = formValues(event.target);
  if (values.password !== values.confirmPassword) {
    $('#registerError').textContent = 'The passwords do not match.';
    $('#registerError').scrollIntoView({ block: 'nearest', behavior: 'smooth' });
    return;
  }
  const button = event.submitter || event.target.querySelector('[type=submit]');
  try {
    const result = await withButton(button, 'Creating account...', async () => {
      const response = await api('/api/register', { method: 'POST', body: JSON.stringify(values) });
      await boot();
      return response;
    });
    $('#registerError').textContent = '';
    toast(result.emailMessage || 'Account created. Verify your email to unlock the term credits.');
  } catch (error) {
    $('#registerError').textContent = error.message;
    lastRegisterField?.closest('label')?.after($('#registerError'));
    $('#registerError').scrollIntoView({ block: 'nearest', behavior: 'smooth' });
  }
});

$('#logoutBtn').addEventListener('click', async event => {
  try {
    await withButton(event.currentTarget, 'Signing out...', async () => {
      await api('/api/logout', { method: 'POST', body: JSON.stringify({}) });
      csrfToken = null;
      location.reload();
    });
  } catch (error) {
    toast(error.message);
  }
});

document.querySelectorAll('.password-toggle').forEach(button => button.addEventListener('click', () => {
  const input = button.closest('.password-field').querySelector('input');
  const showing = input.type === 'password';
  input.type = showing ? 'text' : 'password';
  button.textContent = showing ? 'Hide' : 'Show';
  button.setAttribute('aria-label', `${showing ? 'Hide' : 'Show'} ${input.name === 'confirmPassword' ? 'confirm password' : 'password'}`);
  button.setAttribute('aria-pressed', String(showing));
}));

const registerForm = $('#registerForm');
const registerScrollHint = $('#registerScrollHint');
function updateRegisterScrollHint() {
  const hasMore = registerForm.scrollHeight - registerForm.scrollTop - registerForm.clientHeight > 8;
  const focused = registerForm.contains(document.activeElement);
  registerScrollHint.classList.toggle('visible', hasMore && focused);
}
registerForm.addEventListener('scroll', updateRegisterScrollHint);
registerForm.addEventListener('focusin', event => {
  if (event.target.matches('input,textarea,select')) lastRegisterField = event.target;
  updateRegisterScrollHint();
});
registerForm.addEventListener('focusout', () => setTimeout(updateRegisterScrollHint, 80));

$('#forgotPasswordBtn').addEventListener('click', () => {
  modal(`<h2 id="modalTitle">Forgot password?</h2><p class="hint">Enter your registered email. If it has been verified, a reset link will be sent.</p><form id="forgotForm"><label>Email address<input type="email" name="email" required autocomplete="email"></label><button class="primary wide" type="submit">Send reset link</button></form>`);
});

async function boot() {
  try {
    me = await api('/api/me');
    $('#feedbackBtn').classList.remove('hidden');
    $('#authView').classList.add('hidden');
    $('#logoutBtn').classList.remove('hidden');
    $('#editProfileBtn').classList.remove('hidden');
    $('#userLabel').textContent = me.fullName;
    const health = await api('/api/health');
    updateGatewayBadge(health.gatewayStatus, health.mode);
    emailConfigured = health.emailConfigured;

    if (socket) socket.disconnect();
    socket = window.io ? window.io() : null;
    if (socket) {
      socket.on('new-message', event => {
        if (event?.direction === 'in') {
          handleIncomingMessage(event).catch(error => {
            console.error('Incoming message refresh failed:', error.message);
            toast('New SMS received. Refresh the conversation to view it.');
          });
        } else if (activeContact && isChatVisible()) {
          loadMessages().catch(error => toast(error.message));
        }
        refreshMe().catch(error => console.error('Balance update failed:', error.message));
        if (me?.role === 'admin') loadAdmin().catch(error => console.error('Admin refresh failed:', error.message));
      });
      socket.on('gateway-status', status => {
        updateGatewayBadge(status, health.mode);
        if (me?.role === 'admin') setGatewayOfflineNotice(status);
      });
      socket.on('inbound-review', () => {
        if (me?.role === 'admin') loadAdmin().catch(error => console.error('Admin refresh failed:', error.message));
      });
      socket.on('announcement', () => {
        if (me?.role === 'student') loadAnnouncements().catch(error => console.error('Alert refresh failed:', error.message));
      });
    }

    if (me.role === 'admin') {
      $('#adminView').classList.remove('hidden');
      await loadAdmin();
      startLiveUpdates(health.mode);
      return;
    }

    $('#studentView').classList.remove('hidden');
    updateStudentHeader();
    updateCredits();
    updateEmailPanel();
    await loadContacts();
    await loadAnnouncements();
    startLiveUpdates(health.mode);
    if (!me.termsAccepted) openTermsModal();
  } catch (error) {
    $('#authView').classList.remove('hidden');
    if (error.message && !error.message.includes('Please sign in')) console.error('Dashboard initialization failed:', error.message);
  }
}

function startLiveUpdates(mode) {
  if (statusPoll) clearInterval(statusPoll);
  statusPoll = setInterval(async () => {
    try {
      const health = await api('/api/health');
      updateGatewayBadge(health.gatewayStatus, mode);
      if (me?.role !== 'admin') {
        await loadContacts({notifyNew:true});
        await loadAnnouncements();
      }
      if (activeContact && isChatVisible()) await loadMessages();
      if (me?.role === 'admin') await loadAdmin();
    } catch (error) {
      console.error('Live status refresh failed:', error.message);
    }
  }, 7000);
}

function updateGatewayBadge(status, mode) {
  const badge = $('#gatewayBadge');
  if (mode !== 'textbee') {
    badge.classList.add('hidden');
    return;
  }
  badge.textContent = status === 'online' ? 'GATEWAY ONLINE' : status === 'offline' ? 'GATEWAY OFFLINE' : 'GATEWAY UNKNOWN';
  badge.classList.remove('hidden');
  badge.classList.toggle('live', status === 'online');
  badge.classList.toggle('offline', status === 'offline');
}

function updateStudentHeader() {
  $('#profileName').textContent = me.fullName;
  $('#profileUsername').textContent = `@${me.username}`;
  $('#sideName').textContent = me.fullName;
  $('#sideAvatar').textContent = initials(me.fullName);
  $('#userLabel').textContent = me.fullName;
  $('#userAvatar').textContent = initials(me.fullName);
  $('#contactLimitLabel').textContent = `${me.contactCount} of ${me.contactLimit} guardian numbers · ${me.plan.name}`;
  $('#planName').textContent = me.plan.name;
  $('#planDetails').textContent = `Up to ${me.contactLimit} guardian numbers${me.plan.expiresAt ? ` · expires ${formatDate(me.plan.expiresAt)}` : ''}.`;
}

function updateCredits() {
  $('#creditLabel').textContent = `${me.freeRemaining} free · ${me.paidCredits} paid`;
  $('#freeCount').textContent = me.freeRemaining;
  $('#paidCount').textContent = me.paidCredits;
  $('#totalCount').textContent = me.totalCredits;
  $('#summaryCredits').textContent = me.totalCredits;
  $('#summaryFreeCredits').textContent = me.freeRemaining;
  const low = me.totalCredits <= 3;
  const creditLink = $('#getCreditsNav');
  creditLink.classList.toggle('credits-low', low);
  creditLink.innerHTML = `<span class="rail-icon">▤</span> ${low ? `Buy Credits · ${me.totalCredits} left` : 'Buy Credits'}`;
}

async function refreshMe() {
  me = await api('/api/me');
  updateStudentHeader();
  updateCredits();
  updateEmailPanel();
}

function updateEmailPanel() {
  const status = $('#emailStatus');
  const input = $('#emailForm [name=email]');
  let verifyForm = $('#verifyCodeForm');
  if (!verifyForm) {
    verifyForm = document.createElement('form');
    verifyForm.id = 'verifyCodeForm';
    verifyForm.className = 'hidden';
    verifyForm.innerHTML = '<label>Six-digit verification code<input type="text" name="code" required inputmode="numeric" autocomplete="one-time-code" pattern="[0-9]{6}" minlength="6" maxlength="6"></label><button class="primary wide" type="submit">Verify email</button>';
    $('#resendVerifyBtn').before(verifyForm);
  }
  const targetEmail = me.pendingEmail || me.email || '';
  input.value = targetEmail;
  input.readOnly = false;
  if (me.pendingEmail) {
    status.textContent = `A verification code was sent to ${me.pendingEmail}. Enter the six-digit code below. Your previous verified email remains available for recovery until this address is verified.`;
    $('#emailForm button').textContent = 'Send verification code';
    $('#resendVerifyBtn').classList.toggle('hidden', !emailConfigured);
    verifyForm.classList.remove('hidden');
  } else if (me.emailVerified) {
    status.textContent = `Verified: ${me.email}. Changing this address requires verification before it is used for account recovery.`;
    $('#emailForm button').textContent = 'Change recovery email';
    $('#resendVerifyBtn').classList.add('hidden');
    verifyForm.classList.add('hidden');
  } else if (!emailConfigured) {
    status.textContent = 'Email delivery is not configured. Ask the administrator to configure the verification service.';
    $('#emailForm button').textContent = 'Save and send verification code';
    $('#resendVerifyBtn').classList.add('hidden');
    verifyForm.classList.add('hidden');
  } else {
    status.textContent = me.email ? `A verification code was sent to ${me.email}. Check your inbox and spam folder, then enter the six-digit code below.` : 'Add and verify an email to unlock the free term credits and password recovery.';
    $('#emailForm button').textContent = 'Save and send verification code';
    $('#resendVerifyBtn').classList.toggle('hidden', !me.email);
    verifyForm.classList.toggle('hidden', !me.email);
  }
}

document.querySelector('#emailPanel').addEventListener('submit', async event => {
  if (event.target.id !== 'verifyCodeForm') return;
  event.preventDefault();
  const button = event.submitter || event.target.querySelector('[type=submit]');
  try {
    await withButton(button, 'Verifying...', async () => {
      const result = await api('/api/email/verify', { method:'POST', body:JSON.stringify(formValues(event.target)) });
      event.target.reset();
      await refreshMe();
      toast(result.message || 'Email verified.');
    });
  } catch (error) {
    $('#emailStatus').textContent = error.message;
    toast(error.message);
  }
});

$('#emailForm').addEventListener('submit', async event => {
  event.preventDefault();
  const button = event.submitter || event.target.querySelector('[type=submit]');
  try {
    await withButton(button, 'Sending code...', async () => {
      const result = await api('/api/email', { method: 'POST', body: JSON.stringify(formValues(event.target)) });
      await refreshMe();
      toast(result.message || 'Verification code sent. Check your inbox.');
    });
  } catch (error) {
    $('#emailStatus').textContent = error.message;
    toast(error.message);
  }
});

$('#resendVerifyBtn').addEventListener('click', async event => {
  try {
    await withButton(event.currentTarget, 'Sending code...', async () => {
      const result = await api('/api/email/resend', { method: 'POST', body: JSON.stringify({}) });
      toast(result.message || 'Verification code sent again.');
    });
  } catch (error) {
    $('#emailStatus').textContent = error.message;
    toast(error.message);
  }
});

function openTermsModal() {
  modal(`<h2 id="modalTitle">Accept the current terms</h2><p>Use one account only. Creating extra accounts, changing identity details to bypass free SMS limits, or using another student's account is prohibited. Repeated or unusually high SMS sending may be rate-limited and reviewed. We may review objective signals such as repeated registrations from one network, matching name/school/class details, guardian numbers shared across accounts, rapid guardian-contact changes, and unusually high message volume. These are signals for human review, not proof of abuse; shared networks and guardian numbers can be normal for schools and families. Delayed or missing replies are not treated as suspicious.</p><p>You may ask someone to purchase a plan for your username. Credits belong only to the named student after an administrator verifies the payment. Never share account passwords, payment PINs, or one-time codes. Mobile-money payment instructions appear only after a verified recipient is configured. Do not send harmful, threatening, unlawful, or unwanted messages. Message contents are stored for conversation history and may be reviewed by authorized administrators for support and safety.</p><p>Email verification confirms email access, not identity. Guardian numbers are not independently verified; only add numbers you have permission to contact.</p><label class="check-label"><input id="termsAcceptance" type="checkbox"> I accept the current terms and privacy information.</label><button id="acceptTermsBtn" class="primary wide" type="button" disabled>Accept and continue</button>`, { required: true });
  $('#termsAcceptance').addEventListener('change', event => { $('#acceptTermsBtn').disabled = !event.target.checked; });
  $('#acceptTermsBtn').addEventListener('click', async event => {
    try {
      await withButton(event.currentTarget, 'Saving...', async () => {
        await api('/api/terms/accept', { method: 'POST', body: JSON.stringify({ accepted: true }) });
        $('#modal').classList.add('hidden');
        $('#modal').dataset.required = 'false';
        await refreshMe();
        await loadContacts();
      });
    } catch (error) {
      toast(error.message);
    }
  });
}

async function loadAnnouncements() {
  const items = await api('/api/announcements');
  const list = $('#announcementList');
  list.classList.toggle('hidden', items.length === 0);
  list.innerHTML = items.map(item => `<article class="user-announcement" role="status"><div><b>${esc(item.title)}</b><p>${esc(item.message)}</p><small>${formatDate(item.created_at)}</small></div><button class="announcement-dismiss" type="button" data-dismiss-announcement="${item.id}" aria-label="Dismiss alert">×</button></article>`).join('');
}

$('#announcementList').addEventListener('click', async event => {
  const button = event.target.closest('[data-dismiss-announcement]');
  if (!button) return;
  try {
    await api(`/api/announcements/${button.dataset.dismissAnnouncement}/read`, { method: 'PATCH', body: JSON.stringify({}) });
    button.closest('.user-announcement').remove();
    if (!$('#announcementList').children.length) $('#announcementList').classList.add('hidden');
  } catch (error) { toast(error.message); }
});

async function loadContacts({ notifyNew = false } = {}) {
  const previousUnread = new Map(contacts.map(contact => [contact.id, Number(contact.unread_count) || 0]));
  contacts = await api('/api/contacts');
  $('#summaryContacts').textContent = contacts.length;
  renderContacts();
  if (notifyNew) {
    const incoming = contacts.find(contact => (Number(contact.unread_count) || 0) > (previousUnread.get(contact.id) || 0));
    if (incoming) toast(`New SMS from ${incoming.name}`);
  }
}

function renderContacts() {
  const query = $('#contactSearch').value.toLowerCase();
  const matched = contacts.filter(contact => `${contact.name} ${contact.phone} ${contact.relationship}`.toLowerCase().includes(query));
  $('#contactList').innerHTML = matched.map(contact => {
    const unreadCount = Number(contact.unread_count) || 0;
    const preview = contact.last_message
      ? `${contact.last_message_direction === 'out' ? 'You: ' : ''}${contact.last_message}`
      : `${contact.phone}${contact.relationship ? ` · ${contact.relationship}` : ''}`;
    return `
    <div class="contact-row">
      <button class="contact ${activeContact?.id === contact.id ? 'selected' : ''}" type="button" data-open-contact="${contact.id}" title="${esc(contact.name)} · ${esc(contact.phone)}">
        <span class="avatar">${esc(initials(contact.name))}</span><span class="contact-copy"><b>${esc(contact.name)}</b><small class="contact-preview">${esc(preview)}</small></span>
        ${unreadCount ? `<span class="unread-badge" aria-label="${unreadCount} new SMS" title="${unreadCount} new SMS">${unreadCount > 99 ? '99+' : unreadCount}</span>` : ''}
      </button>
      <button class="contact-edit" type="button" data-edit-contact="${contact.id}" aria-label="Edit ${esc(contact.name)}">Edit</button>
    </div>`;
  }).join('') || '<p class="hint contact-empty">No contacts yet. Add a parent or guardian to start.</p>';
  const options = '<option value="">Choose a contact</option>' + contacts.map(contact =>
    `<option value="${contact.id}">${esc(contact.name)} · ${esc(contact.phone)}</option>`).join('');
  $('#quickComposeForm [name=contactId]').innerHTML = options;
  $('#sidebarComposeForm [name=contactId]').innerHTML = options;
  $('#quickComposeForm').classList.toggle('hidden', contacts.length === 0);
  $('#sidebarComposeForm').classList.toggle('hidden', contacts.length === 0);
  $('#emptyChatHint').textContent = contacts.length ? 'Choose a contact, then write a message.' : 'Add a parent or guardian contact to start a conversation.';
  $('#emptyAddContactBtn').classList.toggle('hidden', contacts.length > 0);
  $('#contactLimitLabel').textContent = `${me.contactCount} of ${me.contactLimit} guardian numbers · ${me.plan.name}`;
}

$('#contactSearch').addEventListener('input', renderContacts);
$('#contactList').addEventListener('click', async event => {
  const open = event.target.closest('[data-open-contact]');
  const edit = event.target.closest('[data-edit-contact]');
  if (edit) {
    const contact = contacts.find(item => item.id === Number(edit.dataset.editContact));
    if (contact) openContactForm(contact);
  } else if (open) {
    await openChat(Number(open.dataset.openContact));
  }
});

function openContactForm(contact = null) {
  const editing = Boolean(contact);
  modal(`<h2 id="modalTitle">${editing ? 'Edit contact' : 'Add parent or guardian'}</h2>
    <form id="contactForm" data-contact-id="${contact?.id || ''}">
      <label>Parent/guardian name<input name="name" required minlength="2" maxlength="60" value="${esc(contact?.name || '')}"></label>
      <label>Phone number<input name="phone" required maxlength="18" placeholder="+2507XXXXXXXX" value="${esc(contact?.phone || '')}"></label>
      <label>Relationship (optional)<input name="relationship" maxlength="40" placeholder="e.g. Mother, uncle, guardian" value="${esc(contact?.relationship || '')}"></label>
      <p class="hint">Free accounts can save up to 3 guardian numbers. Additional numbers require a paid plan. Only add a number you have permission to contact; saving a number does not verify its owner.</p>
      <button class="primary wide" type="submit">${editing ? 'Save changes' : 'Save contact'}</button>
      ${editing ? '<button id="deleteContactBtn" class="outline wide danger-button" type="button">Delete contact</button>' : ''}
    </form>`);
}

$('#addContactBtn').addEventListener('click', () => openContactForm());
$('#emptyAddContactBtn').addEventListener('click', () => openContactForm());

async function openChat(id) {
  activeContact = contacts.find(contact => contact.id === id);
  if (!activeContact) return;
  const selectedContact = activeContact;
  $('#emptyChat').classList.add('hidden');
  $('#chatPane').classList.remove('hidden');
  $('.workspace').classList.add('chat-open');
  $('#chatName').textContent = activeContact.name;
  $('#chatPhone').textContent = `${activeContact.phone}${activeContact.relationship ? ` · ${activeContact.relationship}` : ''}`;
  $('#chatReplyStatus').textContent = '';
  $('#chatReplyStatus').classList.add('hidden');
  $('#chatAvatar').textContent = initials(activeContact.name);
  $('#messages').innerHTML = '<div class="conversation-loading" role="status" aria-live="polite"><span class="spinner" aria-hidden="true"></span>Loading conversation…</div>';
  renderContacts();
  try {
    await loadMessages();
    await loadContacts();
  } catch (error) {
    if (activeContact?.id === selectedContact.id) {
      $('#messages').innerHTML = `<p class="conversation-load-error" role="alert">${esc(error.message)} Tap a contact to try again.</p>`;
    }
  }
}

$('#backToContacts').addEventListener('click', () => $('.workspace').classList.remove('chat-open'));

function isChatVisible() {
  return !document.hidden && !$('#chatPane').classList.contains('hidden') &&
    (window.innerWidth > 720 || $('.workspace').classList.contains('chat-open'));
}

async function handleIncomingMessage(event) {
  const contactId = Number(event.contactId);
  const wasOpen = activeContact?.id === contactId && isChatVisible();
  await loadContacts();
  const contact = contacts.find(item => item.id === contactId);

  if (wasOpen) {
    await loadMessages();
    await loadContacts();
    const status = $('#chatReplyStatus');
    status.textContent = 'New SMS received';
    status.classList.remove('hidden');
    clearTimeout(chatStatusTimer);
    chatStatusTimer = setTimeout(() => {
      if (status.textContent === 'New SMS received') {
        status.textContent = '';
        status.classList.add('hidden');
      }
    }, 5000);
    return;
  }

  const contactName = contact?.name || 'your guardian';
  toast(`New SMS from ${contactName}`);
  if (document.hidden && 'Notification' in window && Notification.permission === 'granted') {
    new Notification('New SMS', { body: `From ${contactName}` });
  }
}

async function loadMessages() {
  if (!activeContact) return;
  const selectedContact = activeContact;
  const list = await api(`/api/messages/${selectedContact.id}`);
  if (activeContact?.id !== selectedContact.id) return;
  $('#messages').innerHTML = list.map(message => {
    const outgoing = message.direction === 'out';
    return `
      <article class="message-item ${outgoing ? 'message-out' : 'message-in'}">
        <time class="message-timestamp">${formatChatTimestamp(message.created_at)}</time>
        <div class="message-row ${outgoing ? 'message-row-out' : 'message-row-in'}">
          ${outgoing ? '' : `<span class="message-avatar" aria-hidden="true">${esc(initials(selectedContact.name))}</span>`}
          <div class="bubble ${outgoing ? 'out' : 'in'}" data-message-id="${message.id}" data-status="${esc(message.status)}" data-body="${esc(message.body)}">
            <span class="message-body">${esc(message.body)}</span>
            ${message.last_error ? `<span class="message-error">${esc(message.last_error)}</span>` : ''}
            ${outgoing ? `<span class="message-status status-${esc(message.status)}" title="${esc(messageStatus(message.status))}" aria-label="${esc(messageStatus(message.status))}"><span class="message-status-icon" aria-hidden="true">${messageStatusIcon(message.status)}</span><span class="message-status-label">${esc(messageStatusShort(message.status))}</span></span>` : ''}
            <div class="bubble-actions hidden">
              <button type="button" data-forward="${message.id}">Forward</button>
              ${message.status === 'failed' ? `<button type="button" data-retry="${message.id}">Retry</button>` : ''}
              <button type="button" data-delete="${message.id}" aria-label="Remove message from this chat">Delete</button>
            </div>
          </div>
        </div>
      </article>`;
  }).join('') || '<p class="hint empty-messages">No messages yet. Say hello to your family.</p>';
  const latestMessage = list[list.length - 1];
  const waitingForReply = latestMessage?.direction === 'out' &&
    ['accepted', 'sent', 'delivered'].includes(latestMessage.status);
  $('#chatReplyStatus').textContent = waitingForReply ? 'Waiting for reply' : '';
  $('#chatReplyStatus').classList.toggle('hidden', !waitingForReply);
  $('#messages').scrollTop = $('#messages').scrollHeight;
}

function formatChatTimestamp(value) {
  if (!value) return '';
  const raw = String(value);
  const date = new Date(raw.replace(' ', 'T') + (raw.endsWith('Z') ? '' : 'Z'));
  return Number.isNaN(date.getTime()) ? '' : date.toLocaleString([], {
    month: 'short', day: 'numeric', year: 'numeric', hour: 'numeric', minute: '2-digit'
  });
}

function estimateText(text) {
  return window.familySmsEncoding.calculateSmsSegments(text || '');
}

function updateEstimate(input) {
  const result = estimateText(input.value);
  const counter = input.closest('form')?.querySelector('.segment-preview');
  const messageEstimate = input.closest('#sendForm') ? $('#messageEstimate') : counter;
  if (!messageEstimate) return;
  const count = Array.from(input.value).length;
  const available = me ? me.totalCredits : 0;
  messageEstimate.textContent = `${count}/480 · ${result.segments} SMS credit${result.segments === 1 ? '' : 's'} (${result.encoding}) · ${available} available`;
  messageEstimate.classList.toggle('error-text', result.segments > available);
}

document.querySelectorAll('#sendForm textarea, #quickComposeForm textarea, #sidebarComposeForm textarea')
  .forEach(input => input.addEventListener('input', () => updateEstimate(input)));

async function sendMessage(contactId, input, button) {
  const body = input.value.trim();
  if (!body) return;
  const keyForSend = `${contactId}\u0000${body}`;
  if (sendSignature !== keyForSend) {
    sendSignature = keyForSend;
    sendRequestKey = crypto.randomUUID();
  }
  try {
    await withButton(button, 'Sending...', async () => {
      const result = await api('/api/messages', {
        method: 'POST',
        body: JSON.stringify({ contactId:Number(contactId), message:body, requestKey:sendRequestKey })
      });
      sendSignature = '';
      sendRequestKey = '';
      input.value = '';
      updateEstimate(input);
      await refreshMe();
      if (activeContact?.id === Number(contactId)) await loadMessages();
      toast(result.status === 'waiting_gateway' ? 'Message saved and waiting for the SMS gateway.'
        : `Message queued (${result.segments} SMS segment${result.segments === 1 ? '' : 's'}).`);
    });
  } catch (error) {
    const insufficientCredits = error.status === 402 ||
      (error.status === 403 && /SMS credits|test SMS are finished|allowance is finished/i.test(error.message));
    if (insufficientCredits) openCredits(error.message);
    else toast(error.message);
  }
}

$('#sendForm').addEventListener('submit', async event => {
  event.preventDefault();
  if (activeContact) await sendMessage(activeContact.id, event.target.message, event.submitter);
});
$('#quickComposeForm').addEventListener('submit', async event => {
  event.preventDefault();
  await sendMessage(event.target.contactId.value, event.target.message, event.submitter);
});
$('#sidebarComposeForm').addEventListener('submit', async event => {
  event.preventDefault();
  await sendMessage(event.target.contactId.value, event.target.message, event.submitter);
});

$('#messages').addEventListener('click', async event => {
  const forward = event.target.closest('[data-forward]');
  const remove = event.target.closest('[data-delete]');
  const retry = event.target.closest('[data-retry]');
  const bubble = event.target.closest('.bubble');
  if (bubble && !forward && !remove && !retry) {
    const messageId = bubble.dataset.messageId;
    const failed = bubble.dataset.status === 'failed';
    modal(`<h2 id="modalTitle">Message options</h2><p class="hint">${esc(bubble.dataset.body)}</p><button class="outline wide" type="button" data-message-action="forward" data-message-id="${messageId}">Forward message</button>${failed ? `<button class="outline wide" type="button" data-message-action="retry" data-message-id="${messageId}">Retry sending</button>` : ''}<button class="outline wide danger-button" type="button" data-message-action="delete" data-message-id="${messageId}">Remove message</button>`);
    return;
  }
  if (forward) {
    const message = forward.closest('.bubble');
    modal(`<h2 id="modalTitle">Forward message</h2><p class="hint">Choose a contact. The text will be placed in the composer for you to review before sending.</p><div class="forward-contacts">${contacts.map(contact => `<button type="button" class="outline wide" data-forward-contact="${contact.id}">${esc(contact.name)} · ${esc(contact.phone)}</button>`).join('') || '<p class="hint">Add a contact first.</p>'}</div>`);
    $('#modalContent').dataset.forwardBody = message.dataset.body;
    return;
  }
  if (remove) {
    const message = remove.closest('.bubble');
    const status = message.dataset.status;
    if (status === 'processing') {
      toast('This SMS is being submitted. Wait for its status before deleting it.');
      return;
    }
    const queued = ['queued', 'retrying', 'waiting_gateway'].includes(status);
    const acceptedByGateway = ['accepted', 'sent', 'delivered'].includes(status);
    const confirmation = queued
      ? 'Cancel this queued message, restore its reserved credits, and remove it from your history?'
      : acceptedByGateway
        ? 'The gateway has already accepted this SMS. This only removes it from your chat history; it cannot be deleted from the gateway or recalled from the recipient.'
        : status === 'unknown'
          ? 'The SMS outcome is unknown. Remove it from your history? This will not cancel a request that may have reached the gateway.'
          : 'Remove this message from your chat history?';
    if (!confirm(confirmation)) return;
    try {
      await withButton(remove, 'Deleting...', async () => {
        await api(`/api/messages/${remove.dataset.delete}`, { method: 'DELETE', body: JSON.stringify({}) });
        await refreshMe();
        await loadMessages();
      });
      toast('Message removed from your history.');
    } catch (error) { toast(error.message); }
  }
  if (retry) {
    try {
      await withButton(retry, 'Retrying...', async () => {
        await api(`/api/messages/${retry.dataset.retry}/retry`, { method: 'POST', body: JSON.stringify({}) });
        await loadMessages();
      });
      toast('Confirmed failed message requeued.');
    } catch (error) { toast(error.message); }
  }
});

$('#modalContent').addEventListener('click', async event => {
  const messageAction = event.target.closest('[data-message-action]');
  if (messageAction) {
    const message = document.querySelector(`.bubble[data-message-id="${Number(messageAction.dataset.messageId)}"]`);
    const action = messageAction.dataset.messageAction;
    const original = message?.querySelector(`[data-${action}="${Number(messageAction.dataset.messageId)}"]`);
    $('#modal').classList.add('hidden');
    original?.click();
    return;
  }
  const forward = event.target.closest('[data-forward-contact]');
  if (forward) {
    const body = $('#modalContent').dataset.forwardBody || '';
    const contactId = Number(forward.dataset.forwardContact);
    $('#modal').classList.add('hidden');
    await openChat(contactId);
    const input = $('#sendForm [name=message]');
    input.value = body;
    updateEstimate(input);
    input.focus();
    return;
  }
  if (event.target.closest('#deleteContactBtn')) {
    const form = $('#contactForm');
    if (!confirm('Remove this contact from the list? Existing conversation history remains stored privately.')) return;
    const button = event.target.closest('#deleteContactBtn');
    try {
      await withButton(button, 'Deleting...', async () => {
        await api(`/api/contacts/${form.dataset.contactId}`, { method: 'DELETE', body: JSON.stringify({}) });
        if (activeContact?.id === Number(form.dataset.contactId)) {
          activeContact = null;
          $('#chatPane').classList.add('hidden');
          $('#emptyChat').classList.remove('hidden');
          $('.workspace').classList.remove('chat-open');
        }
        $('#modal').classList.add('hidden');
        await refreshMe();
        await loadContacts();
      });
      toast('Contact removed.');
    } catch (error) { toast(error.message); }
  }
});

$('#modalContent').addEventListener('submit', async event => {
  const form = event.target;
  event.preventDefault();
  const button = event.submitter || form.querySelector('[type=submit]');
  try {
    if (form.id === 'contactForm') {
      await withButton(button, 'Saving...', async () => {
        const values = formValues(form);
        const id = form.dataset.contactId;
        await api(id ? `/api/contacts/${id}` : '/api/contacts', {
          method: id ? 'PATCH' : 'POST', body: JSON.stringify(values)
        });
        $('#modal').classList.add('hidden');
        await refreshMe();
        await loadContacts();
      });
      toast('Contact saved.');
    } else if (form.id === 'profileForm') {
      await withButton(button, 'Saving...', async () => {
        me = await api('/api/profile', { method: 'PATCH', body: JSON.stringify(formValues(form)) });
        updateStudentHeader();
        updateCredits();
        updateEmailPanel();
        $('#modal').classList.add('hidden');
      });
      toast('Account settings saved.');
    } else if (form.id === 'profileEmailForm') {
      await withButton(button, 'Sending code...', async () => {
        const result = await api('/api/email', { method: 'POST', body: JSON.stringify(formValues(form)) });
        await refreshMe();
        openProfileModal();
        toast(result.message || 'Verification code sent. Check your inbox.');
      });
    } else if (form.id === 'profileVerifyForm') {
      await withButton(button, 'Verifying...', async () => {
        const result = await api('/api/email/verify', { method:'POST', body:JSON.stringify(formValues(form)) });
        await refreshMe();
        openProfileModal();
        toast(result.message || 'Email verified.');
      });
    } else if (form.id === 'changePasswordForm') {
      await withButton(button, 'Updating...', async () => {
        await api('/api/change-password', { method: 'POST', body: JSON.stringify(formValues(form)) });
        form.reset();
      });
      toast('Password changed. Other sessions have been signed out.');
    } else if (form.id === 'forgotForm') {
      const result = await withButton(button, 'Sending...', async () =>
        api('/api/password/forgot', { method: 'POST', body: JSON.stringify(formValues(form)) }));
      $('#modal').classList.add('hidden');
      toast(result.message);
    } else if (form.id === 'resetForm') {
      await withButton(button, 'Resetting...', async () => {
        await api('/api/password/reset', { method: 'POST', body: JSON.stringify(formValues(form)) });
        $('#modal').classList.add('hidden');
        document.querySelector('[data-tab=login]').click();
        toast('Password changed. Sign in with your new password.');
      });
    } else if (form.id === 'paymentForm') {
      await withButton(button, 'Submitting...', async () => {
        await api('/api/payment-requests', { method: 'POST', body: JSON.stringify(formValues(form)) });
        $('#modal').classList.add('hidden');
        toast('Payment request submitted for administrator verification.');
      });
    }
  } catch (error) {
    const inline = form.querySelector('.form-error');
    if (inline) inline.textContent = error.message;
    else toast(error.message);
  }
});

function openProfileModal() {
  const targetEmail = me.pendingEmail || me.email || '';
  modal(`<h2 id="modalTitle">Account settings</h2>
    <form id="profileForm">
      <label>Full name<input name="fullName" required minlength="2" maxlength="80" value="${esc(me.fullName)}"></label>
      <label>Username<input name="username" required minlength="3" maxlength="24" pattern="[a-zA-Z0-9_]+" value="${esc(me.username)}"></label>
      <label>School name<input name="schoolName" required minlength="2" maxlength="120" value="${esc(me.schoolName)}"></label>
      <label>Class or level<input name="className" required maxlength="80" value="${esc(me.className)}"></label>
      <p class="form-error error" role="alert" aria-live="polite"></p>
      <button class="primary wide" type="submit">Save profile</button>
    </form>
    <hr><h3>Email and recovery</h3><p class="hint" id="profileEmailStatus">${me.pendingEmail
      ? `Verification pending for ${esc(me.pendingEmail)}.`
      : me.emailVerified ? `Verified: ${esc(me.email)}. A changed email is not used for recovery until verified.`
        : emailConfigured ? `A six-digit verification code will be sent to ${esc(targetEmail)}.`
          : 'Email delivery is not configured; ask the administrator.'}</p>
    <form id="profileEmailForm"><label>Email address<input type="email" name="email" required maxlength="254" value="${esc(targetEmail)}"></label><button class="outline wide" type="submit">${me.email ? 'Save and send verification code' : 'Add and send verification code'}</button></form>
    ${me.email && !me.emailVerified && emailConfigured ? `<form id="profileVerifyForm"><label>Six-digit verification code<input type="text" name="code" required inputmode="numeric" autocomplete="one-time-code" pattern="[0-9]{6}" minlength="6" maxlength="6"></label><button class="primary wide" type="submit">Verify email</button></form><button id="profileResendVerifyBtn" class="outline wide" type="button">Resend verification code</button>` : ''}
    <hr><h3>Change password</h3><form id="changePasswordForm"><label>Current password<input name="currentPassword" type="password" required autocomplete="current-password"></label><label>New password (at least 3 characters)<input name="newPassword" type="password" required minlength="3" autocomplete="new-password"></label><button class="outline wide" type="submit">Change password</button></form>`);
}

$('#editProfileBtn').addEventListener('click', openProfileModal);

$('#modalContent').addEventListener('click', async event => {
  if (!event.target.closest('#profileResendVerifyBtn')) return;
  const button = event.target.closest('#profileResendVerifyBtn');
  try {
    await withButton(button, 'Sending code...', async () => {
      const result = await api('/api/email/resend', { method: 'POST', body: JSON.stringify({}) });
      toast(result.message || 'Verification code sent again.');
    });
  } catch (error) {
    const status = $('#profileEmailStatus');
    if (status) status.textContent = error.message;
  }
});

function openCredits(reason = '') {
  const content = `<h2 id="modalTitle">Get SMS credits</h2>${reason ? `<p class="warning-text">${esc(reason)} Choose a paid plan below, or share your username with someone who can sponsor it.</p><p class="hint">Your message stays in the composer. After the administrator verifies the payment and adds credits, return and press Send again.</p>` : ''}<p class="hint">One SMS segment consumes one credit. Incoming replies are free. Payments are verified manually; never send a PIN or one-time code.</p><p class="hint">Need help paying? Share your username <b>@${esc(me.username)}</b> with someone you trust. At checkout they can buy a plan for your username without using your account or password.</p><div id="planChoices" class="plan-choices"><p class="hint">Loading plans...</p></div><p class="hint">The free plan includes 3 guardian numbers. Paid plans increase this limit.</p>`;
  modal(content);
  api('/api/plans').then(plans => {
    $('#planChoices').innerHTML = plans.map(plan => `<article class="plan-option"><div><b>${esc(plan.name)}</b><small>${plan.sms_credits} SMS credits · up to ${plan.contact_limit} guardian numbers · ${plan.term_days} days</small><strong>${Number(plan.price_rwf).toLocaleString()} RWF</strong></div><button class="primary" type="button" data-purchase-plan-id="${plan.id}">Choose plan</button></article>`).join('') || '<p class="hint">No paid plans are available yet. Ask the administrator.</p>';
  }).catch(error => { $('#planChoices').textContent = error.message; });
}

async function openPaymentForm(planId) {
  const [plans, paymentInfo] = await Promise.all([
    api('/api/plans'),
    api('/api/payment-info')
  ]);
  const plan = plans.find(item => item.id === Number(planId));
  if (!plan) return toast('This plan is no longer available.');
  modal(`<h2 id="modalTitle">Pay for ${esc(plan.name)}</h2><p><b>${Number(plan.price_rwf).toLocaleString()} RWF</b> · ${plan.sms_credits} SMS credits · up to ${plan.contact_limit} guardian numbers for ${plan.term_days} days.</p><p class="warning-text">This form does not take or send a payment. You or your sponsor must complete the mobile-money payment first, then return here with the transaction ID. Credits are added only after an administrator verifies the payment.</p><p class="hint">How to get the transaction ID: complete payment on your phone and check the confirmation SMS from MTN or Airtel. Copy the transaction/reference number from that SMS and enter it below. Never enter a PIN or one-time code in this app.</p><form id="paymentForm"><input type="hidden" name="planId" value="${plan.id}"><label>Student username receiving the plan (optional)<input name="beneficiaryUsername" maxlength="24" pattern="[a-zA-Z0-9_]{3,24}" placeholder="Leave blank to pay for yourself"></label><p class="hint">The selected student receives the plan after payment verification. Do not share account passwords.</p><label>Payment method<select name="paymentMethod" required><option value="mtn">MTN Mobile Money</option><option value="airtel">Airtel Money</option><option value="other">Other approved method</option></select></label><div id="mobileMoneyGuide" class="notice"></div><label>Payment transaction ID<input name="reference" required minlength="3" maxlength="100" placeholder="From the payment confirmation SMS"></label><p class="form-error error" role="alert"></p><button class="primary wide" type="submit">Submit completed payment for verification</button></form>`);
  const updateInstructions = () => {
    const method = $('#paymentForm [name=paymentMethod]').value;
    const guide = $('#mobileMoneyGuide');
    const submit = $('#paymentForm [type=submit]');
    if (method === 'other') {
      guide.textContent = 'Use another payment method only if your school/platform administrator has explicitly approved it.';
      submit.disabled = false;
      return;
    }
    if (!paymentInfo.configured) {
      guide.textContent = 'Mobile-money payments are not enabled yet: the administrator must configure and verify the receiving number first. Do not send money to an unconfirmed number.';
      submit.disabled = true;
      return;
    }
    const code = paymentInfo.ussd[method];
    const uri = `tel:${code.replace('#', '%23')}`;
    const network = method === 'mtn' ? 'MTN' : 'Airtel';
    guide.innerHTML = `<b>Send to ${esc(paymentInfo.recipientName)} · ${esc(paymentInfo.recipientNumber)}</b><p>On ${network}, use ${esc(code)}.</p><a class="outline" href="${esc(uri)}">Open ${network} USSD in phone dialer</a><small>Review the recipient and amount in the USSD menu before confirming. Return here only after the payment completes.</small>`;
    submit.disabled = false;
  };
  $('#paymentForm [name=paymentMethod]').addEventListener('change', updateInstructions);
  updateInstructions();
}

async function openPaymentHistory() {
  modal('<h2 id="modalTitle">Payment history</h2><div id="paymentHistory" class="history-list">Loading...</div><button id="openCreditHistory" class="outline wide" type="button">View credit transaction history</button>');
  try {
    const payments = await api('/api/payment-requests');
    $('#paymentHistory').innerHTML = payments.map(payment => `<div class="history-row"><div><b>${esc(payment.plan_name || `${payment.credits_requested} credits`)}</b><small>${payment.beneficiary_username && payment.beneficiary_username !== me.username ? `For @${esc(payment.beneficiary_username)} · ` : ''}${esc(payment.reference)} · ${esc(payment.amount_note)} · ${formatDate(payment.created_at)}</small>${payment.admin_note ? `<small>${esc(payment.admin_note)}</small>` : ''}</div><span class="status-pill status-${esc(payment.status)}">${esc(payment.status)}</span></div>`).join('') || '<p class="hint">No payment requests yet.</p>';
  } catch (error) { $('#paymentHistory').textContent = error.message; }
}

async function openCreditHistory() {
  modal('<h2 id="modalTitle">Credit transaction history</h2><div id="creditHistory" class="history-list">Loading...</div>');
  try {
    const transactions = await api('/api/credit-transactions');
    $('#creditHistory').innerHTML = transactions.map(entry => `<div class="history-row"><div><b>${esc(entry.reason)}</b><small>${esc(entry.balance_type)} balance · ${formatDate(entry.created_at)}</small></div><strong class="${entry.amount < 0 ? 'negative' : 'positive'}">${entry.amount > 0 ? '+' : ''}${entry.amount}</strong></div>`).join('') || '<p class="hint">No credit transactions yet.</p>';
  } catch (error) { $('#creditHistory').textContent = error.message; }
}

function openContactsView() {
  modal(`<h2 id="modalTitle">Parent and guardian contacts</h2><p class="hint">${me.contactCount} of ${me.contactLimit} allowed. Extra numbers require a paid plan. Terms acceptance permits messaging but does not verify number ownership.</p><div class="contact-manage-list">${contacts.map(contact => `<div class="history-row"><div><b>${esc(contact.name)}${contact.relationship ? ` · ${esc(contact.relationship)}` : ''}</b><small>${esc(contact.phone)} · permission confirmed by student</small></div><div class="button-row"><button class="outline" data-manage-edit="${contact.id}" type="button">Edit</button><button class="outline danger-button" data-manage-delete="${contact.id}" type="button">Delete</button></div></div>`).join('') || '<p class="hint">No saved contacts.</p>'}</div><button id="manageAddContact" class="primary wide" type="button">Add contact</button>`);
}

function openHelp() {
  modal(`<h2 id="modalTitle">Help and message statuses</h2><p><b>Queued:</b> stored safely while waiting for the gateway.</p><p><b>Accepted:</b> the SMS provider accepted the request; this is not delivery confirmation.</p><p><b>Delivered:</b> a verified carrier delivery report arrived. Some carriers do not provide reports.</p><p><b>Unknown:</b> the provider may have accepted the request, so it cannot be resent until an administrator checks the provider evidence.</p><p>For email, account, or payment help, contact your school or the platform administrator. Never share a password, mobile-money PIN, or one-time code.</p>`);
}

function openFeedbackForm() {
  modal(`<h2 id="modalTitle">Share feedback</h2><p class="hint">Tell the SMS Link team what is working or what could be better. An administrator can see your username with this message.</p><form id="feedbackForm"><label>Feedback type<select name="category" required><option value="idea">Suggestion</option><option value="problem">Something is not working</option><option value="other">Other</option></select></label><label>Your feedback<textarea name="message" required minlength="10" maxlength="2000" rows="5" placeholder="Share the details…"></textarea></label><p id="feedbackError" class="form-error error" role="alert"></p><button class="primary wide" type="submit">Send feedback</button></form>`);
}

$('#feedbackBtn').addEventListener('click', openFeedbackForm);
$('#modalContent').addEventListener('submit', async event => {
  if (event.target.id !== 'feedbackForm') return;
  event.preventDefault();
  const form = event.target;
  const button = event.submitter || form.querySelector('[type=submit]');
  try {
    await withButton(button, 'Sending feedback...', async () => {
      await api('/api/feedback', { method: 'POST', body: JSON.stringify(formValues(form)) });
    });
    $('#modal').classList.add('hidden');
    toast('Thanks, your feedback was sent to the SMS Link team.');
  } catch (error) {
    $('#feedbackError').textContent = error.message;
  }
});

document.querySelectorAll('[data-nav]').forEach(button => button.addEventListener('click', async () => {
  document.querySelectorAll('[data-nav]').forEach(nav => nav.classList.toggle('active', nav === button));
  const action = button.dataset.nav;
  if (action === 'contacts') openContactsView();
  else if (action === 'credits') openCredits();
  else if (action === 'payments') await openPaymentHistory();
  else if (action === 'settings') openProfileModal();
  else if (action === 'help') openHelp();
  else {
    $('#modal').classList.add('hidden');
    $('.workspace').classList.remove('chat-open');
    activeContact = null;
    $('#chatPane').classList.add('hidden');
    $('#emptyChat').classList.remove('hidden');
    renderContacts();
  }
}));

$('#railLogoutBtn').addEventListener('click', () => $('#logoutBtn').click());

$('#sideProfileBtn').addEventListener('click', openProfileModal);
$('#balanceShortcut').addEventListener('click', () => openCredits());

$('#modalContent').addEventListener('click', async event => {
  const plan = event.target.closest('[data-purchase-plan-id]');
  if (plan) {
    try {
      await withButton(plan, 'Opening payment steps...', async () => openPaymentForm(plan.dataset.purchasePlanId));
    } catch (error) { toast(error.message); }
    return;
  }
  if (event.target.closest('#openCreditHistory')) {
    await openCreditHistory();
    return;
  }
  if (event.target.closest('#manageAddContact')) {
    openContactForm();
    return;
  }
  const edit = event.target.closest('[data-manage-edit]');
  if (edit) {
    const contact = contacts.find(item => item.id === Number(edit.dataset.manageEdit));
    if (contact) openContactForm(contact);
    return;
  }
  const remove = event.target.closest('[data-manage-delete]');
  if (remove) {
    if (!confirm('Remove this contact? Existing conversation history remains stored privately.')) return;
    try {
      await api(`/api/contacts/${remove.dataset.manageDelete}`, { method: 'DELETE', body: JSON.stringify({}) });
      await refreshMe();
      await loadContacts();
      openContactsView();
      toast('Contact removed.');
    } catch (error) { toast(error.message); }
  }
});

async function loadAdmin() {
  const search = encodeURIComponent($('#adminSearch').value.trim());
  const data = await api(`/api/admin/overview?search=${search}`);
  $('#adminMetrics').innerHTML = [
    ['Students', data.stats.totalStudents],
    ['Verified', data.stats.verifiedStudents],
    ['Unverified', data.stats.unverifiedStudents],
    ['Subscriptions', data.stats.activeSubscriptions],
    ['Pending payments', data.stats.pendingPayments],
    ['Messages', data.stats.totalMessages],
    ['Queued', data.stats.queuedMessages],
    ['Failed / unknown', data.stats.failedMessages],
    ['Delivered', data.stats.deliveredMessages]
  ].map(([label,value]) => `<div class="metric-card"><small>${esc(label)}</small><b>${Number(value || 0).toLocaleString()}</b></div>`).join('');
  const alert = $('#adminGatewayAlert');
  alert.classList.toggle('hidden', data.smsConfigured);
  alert.textContent = data.smsConfigured ? '' : `Live SMS is unavailable until provider setup is complete: ${data.smsConfigurationError || 'Check server configuration.'}`;
  $('#adminPaymentConfig').textContent = data.paymentInfoConfigured
    ? 'Mobile-money instructions are configured. Confirm the receiving SIM and registered name before collecting payments.'
    : 'MTN/Airtel instructions are disabled. Configure a valid PAYMENT_RECIPIENT_NUMBER and PAYMENT_RECIPIENT_NAME in the server environment.';
  $('#gatewayState').textContent = `Status: ${data.gateway.status} · last status check/webhook ${formatDate(data.gateway.updated_at)} · last provider success ${formatDate(data.gateway.last_success_at)}${data.gateway.last_error ? ` · last error: ${data.gateway.last_error}` : ''}`;
  setGatewayOfflineNotice(data.gateway.status);
  renderAdminUsers(data.users);
  renderAdminPayments(data.payments);
  renderAdminSecurity(data.securityEvents);
  renderAdminInbound(data.inbound);
  renderAdminPlans(data.plans);
  await loadAdminQueue();
  await loadAdminAudit();
}

function renderAdminUsers(users) {
  $('#adminUsers').innerHTML = users.map(user => `<div class="admin-row admin-user-row">
    <div><b>${esc(user.full_name)} · ${esc(user.active ? 'active' : 'disabled')}</b>
      <small>@${esc(user.username)} · ${esc(user.email || 'no email')} · ${user.email_verified ? 'verified' : 'unverified'}</small>
      <small>${esc(user.school_name || '')} · ${esc(user.class_name || '')} · free ${user.free_remaining} · paid ${user.paid_credits} · ${user.flagged ? 'flagged for review' : 'no open flags'}</small>
    </div>
    <div class="button-row"><button class="outline" data-user-activity="${user.id}" type="button">Activity</button><button class="outline" data-credit="${user.id}" type="button">± credits</button><button class="outline" data-toggle="${user.id}" data-active="${user.active ? 0 : 1}" type="button">${user.active ? 'Disable' : 'Enable'}</button></div>
  </div>`).join('') || '<p class="hint">No students found.</p>';
}

function renderAdminPayments(payments) {
  $('#adminPayments').innerHTML = payments.map(payment => `<div class="admin-row">
    <div><b>@${esc(payment.username)}${payment.beneficiary_username && payment.beneficiary_username !== payment.username ? ` paid for @${esc(payment.beneficiary_username)}` : ''} · ${esc(payment.plan_name || `${payment.credits_requested} credits`)}</b>
      <small>${esc(payment.reference)} · ${esc(payment.amount_note)} · ${esc(payment.payment_method)} · ${esc(payment.status)}</small>
      ${payment.admin_note ? `<small>${esc(payment.admin_note)}</small>` : ''}
    </div>
    ${payment.status === 'pending' ? `<div class="button-row"><button class="primary" data-payment-verify="${payment.id}" type="button">Verify</button><button class="outline" data-payment-reject="${payment.id}" type="button">Reject</button></div>` : ''}
  </div>`).join('') || '<p class="hint">No payment requests.</p>';
}

function renderAdminSecurity(events) {
  $('#adminSecurity').innerHTML = events.map(item => `<div class="security-event"><div><b>${esc(item.event_type)} · ${esc(item.risk_level)}</b><small>@${esc(item.username || 'unknown')} · ${esc(item.details)} · ${formatDate(item.created_at)}</small></div><button class="outline" data-security="${item.id}" type="button">Mark reviewed</button></div>`).join('') || '<p class="hint">No unreviewed security signals.</p>';
}

function renderAdminInbound(items) {
  $('#adminInbound').innerHTML = items.map(item => `<div class="admin-row"><div><b>${esc(item.sender)} · ${item.reviewed ? 'reviewed' : 'needs review'}</b><small>${esc(item.reason)} · ${esc(item.body)} · ${formatDate(item.created_at)}</small></div>${item.reviewed ? '' : `<button class="outline" data-inbound="${item.id}" type="button">Mark reviewed</button>`}</div>`).join('') || '<p class="hint">No unmatched messages.</p>';
}

async function loadAdminFeedback() {
  const items = await api('/api/admin/feedback');
  $('#adminFeedback').innerHTML = items.map(item => `<article class="feedback-row ${item.status === 'new' ? 'feedback-new' : ''}"><div class="feedback-row-head"><b>${esc(item.category === 'problem' ? 'Something is not working' : item.category === 'idea' ? 'Suggestion' : 'Other')}</b><span>@${esc(item.username)} · ${formatDate(item.created_at)}</span></div><p>${esc(item.message)}</p>${item.status === 'new' ? `<button class="outline" data-feedback="${item.id}" type="button">Mark reviewed</button>` : '<span class="status-pill status-verified">Reviewed</span>'}</article>`).join('') || '<p class="hint">No feedback submitted yet.</p>';
}

async function loadAnnouncementTargets() {
  if (announcementTargetsLoaded) return;
  const targets = await api('/api/admin/announcement-targets');
  $('#announcementRecipients').innerHTML = targets.map(user => {
    const group = [user.school_name, user.class_name].filter(Boolean).join(' · ');
    const searchText = `${user.full_name} ${user.username} ${group}`.toLowerCase();
    return `<label class="announcement-target" data-search="${esc(searchText)}"><input type="checkbox" value="${user.id}"><span><b>${esc(user.full_name)}</b><small>@${esc(user.username)}${group ? ` · ${esc(group)}` : ''}</small></span></label>`;
  }).join('') || '<p class="hint">No active student accounts.</p>';
  announcementTargetsLoaded = true;
}

$('#announcementAudience').addEventListener('change', async event => {
  const audience = event.target.value;
  const isTargeted = audience !== 'all';
  $('#announcementRecipientsWrap').classList.toggle('hidden', !isTargeted);
  $('#announcementAudienceHelp').textContent = audience === 'all'
    ? 'All active student accounts will receive this alert.'
    : audience === 'one' ? 'Select exactly one active student.' : 'Select two or more active students for this group.';
  $('#announcementResult').textContent = '';
  $('#announcementTargetSearch').value = '';
  $('#announcementRecipients').querySelectorAll('.announcement-target').forEach(label => label.classList.remove('hidden'));
  if (!isTargeted) return;
  try {
    await loadAnnouncementTargets();
    if (audience === 'one') {
      const selected = [...$('#announcementRecipients').querySelectorAll('input:checked')];
      selected.slice(1).forEach(input => { input.checked = false; });
    }
  }
  catch (error) { $('#announcementResult').textContent = error.message; }
});

$('#announcementTargetSearch').addEventListener('input', event => {
  const query = event.target.value.trim().toLowerCase();
  $('#announcementRecipients').querySelectorAll('.announcement-target').forEach(label => {
    label.classList.toggle('hidden', !label.dataset.search.includes(query));
  });
});

$('#announcementRecipients').addEventListener('change', event => {
  if ($('#announcementAudience').value !== 'one' || !event.target.checked) return;
  $('#announcementRecipients').querySelectorAll('input[type=checkbox]').forEach(input => {
    if (input !== event.target) input.checked = false;
  });
});

$('#announcementForm').addEventListener('submit', async event => {
  event.preventDefault();
  const form = event.target;
  const audience = $('#announcementAudience').value;
  const userIds = [...$('#announcementRecipients').querySelectorAll('input:checked')].map(input => Number(input.value));
  const button = event.submitter || form.querySelector('[type=submit]');
  $('#announcementResult').textContent = '';
  try {
    let result;
    await withButton(button, 'Sending alert...', async () => {
      result = await api('/api/admin/announcements', {
        method: 'POST',
        body: JSON.stringify({ ...formValues(form), audience, userIds })
      });
    });
    form.reset();
    $('#announcementRecipientsWrap').classList.add('hidden');
    $('#announcementRecipients').querySelectorAll('input').forEach(input => { input.checked = false; });
    $('#announcementRecipients').querySelectorAll('.announcement-target').forEach(label => label.classList.remove('hidden'));
    $('#announcementAudienceHelp').textContent = 'All active student accounts will receive this alert.';
    $('#announcementResult').textContent = `Alert sent to ${result.recipientCount} student${result.recipientCount === 1 ? '' : 's'}.`;
  } catch (error) {
    $('#announcementResult').textContent = error.message;
  }
});

function renderAdminPlans(plans) {
  $('#adminPlans').innerHTML = plans.map(plan => `<div class="admin-row"><div><b>${esc(plan.name)} · ${plan.active ? 'active' : 'inactive'}</b><small>${esc(plan.code)} · ${plan.price_rwf.toLocaleString()} RWF · ${plan.sms_credits} free SMS · ${plan.contact_limit} guardian numbers · ${plan.term_days} days</small></div><button class="outline" data-edit-plan="${plan.id}" type="button">Edit plan</button></div>`).join('');
}

async function loadAdminQueue() {
  const status = encodeURIComponent($('#queueStatus').value);
  const search = encodeURIComponent($('#queueSearch')?.value.trim() || '');
  const messages = await api(`/api/admin/messages?status=${status}&search=${search}`);
  $('#adminQueue').innerHTML = messages.map(message => `<div class="admin-row queue-row"><div><b>#${message.id} · @${esc(message.username)} → ${esc(message.contact_name || 'contact')} · ${messageStatus(message.status)}</b><small>${esc(message.body)} · ${message.segment_count} ${esc(message.encoding)} segment(s) · ${formatDate(message.created_at)}${message.retry_at ? ` · retry ${formatDate(message.retry_at)}` : ''}</small>${message.last_error ? `<small class="message-error">${esc(message.last_error)}</small>` : ''}</div><div class="button-row">${message.status === 'failed' ? `<button class="outline" data-admin-retry="${message.id}" type="button">Retry</button>` : ''}${message.status === 'unknown' ? `<button class="outline" data-reconcile="${message.id}" data-action="sent" type="button">Mark sent</button><button class="outline" data-reconcile="${message.id}" data-action="delivered" type="button">Mark delivered</button><button class="outline" data-reconcile="${message.id}" data-action="not_sent" type="button">Confirm not sent</button>` : ''}</div></div>`).join('') || '<p class="hint">No messages match this filter.</p>';
}

async function loadAdminAudit() {
  const entries = await api('/api/admin/audit-log');
  $('#adminAudit').innerHTML = entries.map(entry => `<div class="admin-row"><div><b>${esc(entry.action)} · ${esc(entry.actor_username || 'system')} → ${esc(entry.target_username || 'platform')}</b><small>${esc(entry.details)} · ${formatDate(entry.created_at)}</small></div></div>`).join('') || '<p class="hint">No recorded administrator or account actions.</p>';
}

$('#adminSearch').addEventListener('input', () => {
  clearTimeout(adminSearchTimer);
  adminSearchTimer = setTimeout(() => loadAdmin().catch(error => toast(error.message)), 300);
});
$('#queueStatus').addEventListener('change', () => loadAdminQueue().catch(error => toast(error.message)));
$('#gatewayTestBtn').addEventListener('click', async event => {
  try {
    await withButton(event.currentTarget, 'Checking...', async () => {
      const result = await api('/api/admin/gateway/test', { method: 'POST', body: JSON.stringify({}) });
      renderGatewayDevice(result.device);
      await loadAdmin();
      toast(`Live TextBee device status: ${result.status}.`);
    });
  } catch (error) {
    $('#gatewayDeviceInfo').classList.add('hidden');
    $('#gatewayState').textContent = `Status: unknown · live check failed: ${error.message}`;
    toast(error.message);
  }
});
function setGatewayOfflineNotice(status) {
  const notice = $('#gatewayOfflineNotice');
  notice.classList.toggle('hidden', status !== 'offline');
  notice.querySelector('span').textContent = status === 'offline'
    ? 'TextBee reports this gateway offline. Messages can still be submitted to TextBee and will wait for the phone to reconnect.'
    : '';
}
function renderGatewayDevice(device) {
  const panel = $('#gatewayDeviceInfo');
  const seenAgo = relativeTime(device.lastHeartbeat);
  const rows = [
    ['Device', [device.name, device.model].filter(Boolean).join(' · ') || 'Not reported'],
    ['Last seen', `${formatDate(device.lastHeartbeat)}${seenAgo ? ` (${seenAgo})` : ''}`],
    ['Heartbeat interval', device.heartbeatIntervalMinutes ? `${device.heartbeatIntervalMinutes} min` : 'Not reported'],
    ['Enabled', device.enabled === null ? 'Not reported' : device.enabled ? 'Yes' : 'No'],
    ['Delivery mode', device.deliveryMode || 'Not reported'],
    ['Incoming SMS', device.receiveSMSEnabled === null ? 'Not reported' : device.receiveSMSEnabled ? 'Enabled' : 'Disabled'],
    ['TextBee app', device.appVersionName || 'Not reported'],
    ['Battery', device.batteryInfo?.percentage == null ? 'Not reported' : `${device.batteryInfo.percentage}%${device.batteryInfo.isCharging ? ' · charging' : ''}`],
    ['Network', device.networkInfo?.networkType || 'Not reported'],
    ['SIM service', device.simInfo?.sims?.length
      ? device.simInfo.sims.map(sim => `SIM ${sim.simSlotIndex == null ? '?' : sim.simSlotIndex + 1}: ${sim.serviceState || 'unknown'}`).join(' · ')
      : 'Not reported'],
    ['Power', device.powerInfo
      ? `Battery optimization ${device.powerInfo.isIgnoringBatteryOptimizations === null ? 'unknown' : device.powerInfo.isIgnoringBatteryOptimizations ? 'off' : 'on'} · power save ${device.powerInfo.isPowerSaveMode === null ? 'unknown' : device.powerInfo.isPowerSaveMode ? 'on' : 'off'}`
      : 'Not reported']
  ];
  panel.innerHTML = rows.map(([label, value]) =>
    `<div class="gateway-device-row"><b>${esc(label)}</b><span>${esc(value)}</span></div>`
  ).join('');
  panel.classList.remove('hidden');
}
function relativeTime(value) {
  const timestamp = Date.parse(value || '');
  if (!Number.isFinite(timestamp)) return '';
  const minutes = Math.max(0, Math.floor((Date.now() - timestamp) / 60000));
  if (minutes < 1) return 'just now';
  if (minutes < 60) return `${minutes} min ago`;
  const hours = Math.floor(minutes / 60);
  if (hours < 24) return `${hours} hr ago`;
  return `${Math.floor(hours / 24)} day(s) ago`;
}
$('#gatewayOfflineBtn').addEventListener('click', async event => {
  try {
    await withButton(event.currentTarget, 'Updating...', async () => {
      await api('/api/admin/gateway/status', { method: 'POST', body: JSON.stringify({ status:'offline' }) });
      await loadAdmin();
    });
    toast('Gateway marked offline; queued messages will wait.');
  } catch (error) { toast(error.message); }
});
$('#gatewayUnknownBtn').addEventListener('click', async event => {
  try {
    await withButton(event.currentTarget, 'Updating...', async () => {
      await api('/api/admin/gateway/status', { method: 'POST', body: JSON.stringify({ status:'unknown' }) });
      await loadAdmin();
    });
    toast('Gateway status marked unknown.');
  } catch (error) { toast(error.message); }
});

$('#planForm').addEventListener('submit', async event => {
  event.preventDefault();
  const button = event.submitter || event.target.querySelector('[type=submit]');
  try {
    await withButton(button, 'Creating...', async () => {
      await api('/api/admin/plans', { method: 'POST', body: JSON.stringify(formValues(event.target)) });
      event.target.reset();
      await loadAdmin();
    });
    toast('Plan created.');
  } catch (error) { toast(error.message); }
});

$('#adminPasswordForm').addEventListener('submit', async event => {
  event.preventDefault();
  const button = event.submitter || event.target.querySelector('[type=submit]');
  try {
    await withButton(button, 'Updating...', async () => {
      await api('/api/change-password', { method: 'POST', body: JSON.stringify(formValues(event.target)) });
      event.target.reset();
    });
    toast('Administrator password changed.');
  } catch (error) { toast(error.message); }
});

$('#adminView').addEventListener('click', async event => {
  const credit = event.target.closest('[data-credit]');
  const toggle = event.target.closest('[data-toggle]');
  const security = event.target.closest('[data-security]');
  const inbound = event.target.closest('[data-inbound]');
  const verify = event.target.closest('[data-payment-verify]');
  const reject = event.target.closest('[data-payment-reject]');
  const retry = event.target.closest('[data-admin-retry]');
  const reconcile = event.target.closest('[data-reconcile]');
  const activity = event.target.closest('[data-user-activity]');
  const editPlan = event.target.closest('[data-edit-plan]');
  const button = event.target.closest('button');
  try {
    if (activity) {
      const data = await api(`/api/admin/users/${activity.dataset.userActivity}/activity`);
      modal(`<h2 id="modalTitle">${esc(data.user.full_name)} · account activity</h2><p>${esc(data.user.email || 'No email')} · ${esc(data.user.school_name || '')} · ${esc(data.user.class_name || '')}</p><h3>Subscriptions</h3><div class="history-list">${data.subscriptions.map(item => `<div class="history-row"><div><b>${esc(item.name)} · ${esc(item.status)}</b><small>${Number(item.price_rwf).toLocaleString()} RWF · ${item.sms_credits} SMS · ${item.contact_limit} contacts · expires ${formatDate(item.expires_at)}</small></div></div>`).join('') || '<p class="hint">No subscription history.</p>'}</div><h3>Recent activity</h3><div class="history-list">${data.activity.map(item => `<div class="history-row"><div><b>${esc(item.action)}</b><small>${esc(item.details)} · ${formatDate(item.created_at)}</small></div></div>`).join('') || '<p class="hint">No activity recorded.</p>'}</div>`);
    } else if (credit) {
      const amount = prompt('Enter paid credits to add (positive) or remove (negative):');
      if (amount === null) return;
      const reason = prompt('Reason for the adjustment:', 'Administrator credit adjustment');
      if (!reason) return toast('A reason is required for an auditable adjustment.');
      await withButton(button, 'Updating...', async () => {
        await api('/api/admin/credits', { method: 'POST', body: JSON.stringify({ userId:Number(credit.dataset.credit), amount:Number(amount), reason }) });
        await loadAdmin();
      });
      toast('Credit balance updated and recorded.');
    } else if (toggle) {
      const action = toggle.dataset.active === '1' ? 'enable' : 'disable';
      if (!confirm(`Are you sure you want to ${action} this student account?`)) return;
      await withButton(button, 'Updating...', async () => {
        await api(`/api/admin/users/${toggle.dataset.toggle}`, { method: 'PATCH', body: JSON.stringify({ active:toggle.dataset.active === '1' }) });
        await loadAdmin();
      });
      toast(`Student ${action}d.`);
    } else if (security || inbound) {
      const item = security || inbound;
      const route = security ? 'security-events' : 'inbound';
      await withButton(button, 'Saving...', async () => {
        const id = security ? item.dataset.security : item.dataset.inbound;
        await api(`/api/admin/${route}/${id}`, { method: 'PATCH', body: JSON.stringify({}) });
        await loadAdmin();
      });
      toast('Review action saved.');
    } else if (verify || reject) {
      const id = verify ? verify.dataset.paymentVerify : reject.dataset.paymentReject;
      const action = verify ? 'verify' : 'reject';
      if (!confirm(`${action === 'verify' ? 'Verify payment using trusted transaction evidence and grant the requested plan?' : 'Reject this payment request?'} `)) return;
      await withButton(button, action === 'verify' ? 'Verifying...' : 'Rejecting...', async () => {
        await api(`/api/admin/payments/${id}/review`, { method: 'POST', body: JSON.stringify({ action, note:'Reviewed by administrator' }) });
        await loadAdmin();
      });
      toast(`Payment ${action === 'verify' ? 'verified' : 'rejected'}.`);
    } else if (retry) {
      if (!confirm('Retry this confirmed failed message? It may use its original reserved credits again.')) return;
      await withButton(button, 'Retrying...', async () => {
        await api(`/api/admin/messages/${retry.dataset.adminRetry}/retry`, { method: 'POST', body: JSON.stringify({}) });
        await loadAdminQueue();
      });
      toast('Message requeued.');
    } else if (reconcile) {
      const action = reconcile.dataset.action;
      if (!confirm(`Confirm provider evidence that this message was ${action === 'not_sent' ? 'not sent' : action}?`)) return;
      await withButton(button, 'Saving...', async () => {
        await api(`/api/admin/messages/${reconcile.dataset.reconcile}/reconcile`, { method: 'POST', body: JSON.stringify({ action }) });
        await loadAdminQueue();
      });
      toast('Unknown delivery outcome reconciled.');
    } else if (editPlan) {
      const plan = (await api('/api/admin/plans')).find(item => item.id === Number(editPlan.dataset.editPlan));
      if (!plan) return toast('Plan not found.');
      modal(`<h2 id="modalTitle">Edit ${esc(plan.name)}</h2><form id="editPlanForm" data-plan-id="${plan.id}"><label>Name<input name="name" required maxlength="60" value="${esc(plan.name)}"></label><label>Price (RWF)<input name="priceRwf" type="number" min="0" required value="${plan.price_rwf}"></label><label>SMS credits<input name="smsCredits" type="number" min="0" max="10000" required value="${plan.sms_credits}"></label><label>Guardian numbers<input name="contactLimit" type="number" min="3" max="100" required value="${plan.contact_limit}"></label><label>Term (days)<input name="termDays" type="number" min="1" max="365" required value="${plan.term_days}"></label><label class="check-label"><input name="active" type="checkbox" ${plan.active ? 'checked' : ''}> Active and available for purchase</label><button class="primary wide" type="submit">Save plan</button></form>`);
    }
  } catch (error) {
    toast(error.message);
  }
});

$('#modalContent').addEventListener('submit', async event => {
  if (event.target.id !== 'editPlanForm') return;
  event.preventDefault();
  const form = event.target;
  const button = event.submitter || form.querySelector('[type=submit]');
  try {
    await withButton(button, 'Saving...', async () => {
      await api(`/api/admin/plans/${form.dataset.planId}`, { method:'PATCH', body:JSON.stringify(formValues(form)) });
      $('#modal').classList.add('hidden');
      await loadAdmin();
    });
    toast('Plan updated.');
  } catch (error) { toast(error.message); }
});

async function handleAuthLink() {
  const url = new URL(location.href);
  const verify = url.searchParams.get('verify');
  const reset = url.searchParams.get('reset');
  if (verify) {
    try {
      const result = await api('/api/email/verify', { method:'POST', body:JSON.stringify({ token:verify }) });
      toast(result.message || 'Email verified.');
    } catch (error) { toast(error.message); }
    url.searchParams.delete('verify');
    history.replaceState({}, '', url.pathname + url.search + url.hash);
  }
  if (reset) {
    modal(`<h2 id="modalTitle">Set a new password</h2><p class="hint">Choose a password of at least 3 characters.</p><form id="resetForm"><input type="hidden" name="token" value="${esc(reset)}"><label>New password<input type="password" name="newPassword" minlength="3" required autocomplete="new-password"></label><button class="primary wide" type="submit">Reset password</button></form>`);
    url.searchParams.delete('reset');
    history.replaceState({}, '', url.pathname + url.search + url.hash);
  }
}

handleAuthLink().finally(async () => {
  const splashStartedAt = Date.now();
  await boot();
  await new Promise(resolve => setTimeout(resolve, Math.max(0, 1300 - (Date.now() - splashStartedAt))));
  const splash = document.getElementById('appSplash');
  if (splash) {
    splash.classList.add('is-leaving');
    splash.addEventListener('transitionend', () => splash.remove(), { once: true });
    setTimeout(() => splash.remove(), 500);
  }
});
