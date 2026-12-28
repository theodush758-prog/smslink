/**
 * Family SMS Bridge email sender.
 * Deploy as a Web App that executes as you. Store GAS_SHARED_SECRET in
 * Project Settings -> Script Properties. Do not put the secret in source code.
 */
function doPost(e) {
  try {
    var data = JSON.parse((e && e.postData && e.postData.contents) || '{}');
    const { to, code } = data;
    var expected = PropertiesService.getScriptProperties().getProperty('GAS_SHARED_SECRET');
    if (!expected || data.secret !== expected) {
      return json({ ok: false, error: 'Unauthorized' });
    }
    var recipient = String(to || '').trim();
    var verificationCode = String(code || '').trim();
    var subject = verificationCode
      ? 'Your FamilyLink verification code'
      : String(data.subject || '').slice(0, 180);
    var textBody = verificationCode
      ? 'Your FamilyLink verification code is: ' + verificationCode + '\n\nEnter this six-digit code in your account within 10 minutes. If you did not request this, ignore this email.'
      : String(data.text || '').slice(0, 8000);
    var htmlBody = verificationCode
      ? '<p>Your FamilyLink verification code is:</p><p style="font-size:24px;font-weight:bold;letter-spacing:4px">' + verificationCode + '</p><p>Enter this six-digit code in your account within 10 minutes. If you did not request this, ignore this email.</p>'
      : String(data.html || '').slice(0, 12000);
    if (!/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(recipient) ||
        (verificationCode && !/^\d{6}$/.test(verificationCode)) || !subject || !textBody) {
      return json({ ok: false, error: 'Invalid email request' });
    }
    MailApp.sendEmail({ to: recipient, subject: subject, body: textBody, htmlBody: htmlBody });
    return json({ ok: true });
  } catch (err) {
    var detail = String(err && err.message ? err.message : err).slice(0, 400);
    return json({ ok: false, error: 'Email send failed: ' + detail });
  }
}
function json(value) {
  return ContentService.createTextOutput(JSON.stringify(value))
    .setMimeType(ContentService.MimeType.JSON);
}
