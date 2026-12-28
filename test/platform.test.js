const test = require('node:test');
const assert = require('node:assert/strict');
const crypto = require('node:crypto');
const http = require('node:http');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');

let provider;
let providerPort;
let application;
let appPort;
let testDirectory;
let batchId;
let sendCount = 0;
let gatewayOnline = true;
let emailInvalidResponse = false;
const sentEmails = [];
const sentSmsRequests = [];

test('student, plan, queue, and admin workflows are protected and persistent', async t => {
  testDirectory = fs.mkdtempSync(path.join(os.tmpdir(), 'familylink-test-'));
  provider = http.createServer((request, response) => {
    if (request.method === 'POST' && request.url === '/gas-send') {
      let raw = '';
      request.setEncoding('utf8');
      request.on('data', chunk => { raw += chunk; });
      request.on('end', () => {
        sentEmails.push(JSON.parse(raw));
        if (emailInvalidResponse) {
          response.writeHead(200, { 'Content-Type':'text/html' });
          response.end('<html>Apps Script deployment returned HTML</html>');
          return;
        }
        response.writeHead(200, { 'Content-Type':'application/json' });
        response.end(JSON.stringify({ ok:true }));
      });
      return;
    }
    if (request.method === 'GET' && request.url === '/api/v1/gateway/devices/mock-device') {
      if (request.headers['x-api-key'] !== 'mock-key') {
        response.writeHead(401).end();
        return;
      }
      response.writeHead(200, { 'Content-Type':'application/json' });
      const device = {
        _id:'mock-device',
        name:'Test gateway',
        model:'Pixel test',
        enabled:true,
        deliveryMode:'push',
        lastHeartbeat:gatewayOnline ? new Date().toISOString() : new Date(Date.now()-61*60*1000).toISOString(),
        heartbeatIntervalMinutes:30,
        receiveSMSEnabled:true,
        appVersionName:'2.8.0',
        batteryInfo:{percentage:82,isCharging:true},
        networkInfo:{networkType:'wifi'},
        simInfo:{sims:[{simSlotIndex:0,serviceState:'IN_SERVICE'}]},
        powerInfo:{isIgnoringBatteryOptimizations:true,isDeviceIdleMode:false,isPowerSaveMode:false},
        ...(gatewayOnline ? {} : { offlineAlert:{ since:new Date(Date.now()-61*60*1000).toISOString() } })
      };
      response.end(JSON.stringify({ data:device }));
      return;
    }
    if (request.method !== 'POST' || request.url !== '/api/v1/gateway/send-sms') {
      response.writeHead(404).end();
      return;
    }
    if (request.headers['x-api-key'] !== 'mock-key') {
      response.writeHead(401).end();
      return;
    }
    let raw = '';
    request.setEncoding('utf8');
    request.on('data', chunk => { raw += chunk; });
    request.on('end', () => {
      const payload = JSON.parse(raw);
      sentSmsRequests.push({ path:request.url, payload });
      sendCount += 1;
      batchId = `mock-batch-${sendCount}`;
      if (payload.message === 'retry-once' && !provider.failedRetryOnce) {
        provider.failedRetryOnce = true;
        response.writeHead(400, { 'Content-Type':'application/json' });
        response.end(JSON.stringify({ message:'Invalid test submission' }));
        return;
      }
      if (payload.message === 'unknown-outcome') {
        response.destroy();
        return;
      }
      response.writeHead(200, { 'Content-Type':'application/json' });
      response.end(JSON.stringify({ data:{
        success:true,message:'SMS added to queue for processing',smsBatchId:batchId,recipientCount:1
      } }));
    });
  });
  await new Promise(resolve => provider.listen(0, '127.0.0.1', resolve));
  providerPort = provider.address().port;

  process.env.NODE_ENV = 'test';
  process.env.DATABASE_PATH = path.join(testDirectory, 'platform.db');
  process.env.FREE_SMS_PER_TERM = '10';
  process.env.SESSION_SECRET = 'test-session-secret-long-enough-for-integration';
  process.env.IP_HASH_SECRET = 'test-ip-hash-secret';
  process.env.ADMIN_USERNAME = 'testadmin';
  process.env.ADMIN_PASSWORD = 'TestAdminPassword123!';
  process.env.SMS_REVIEW_THRESHOLD = '1';
  process.env.SMS_MODE = 'textbee';
  process.env.TEXTBEE_API_KEY = 'mock-key';
  process.env.TEXTBEE_DEVICE_ID = 'mock-device';
  process.env.TEXTBEE_BASE_URL = `http://127.0.0.1:${providerPort}/api/v1`;
  process.env.TEXTBEE_WEBHOOK_SECRET = 'mock-webhook-secret-at-least-20';
  process.env.GAS_WEB_APP_URL = `http://127.0.0.1:${providerPort}/gas-send`;
  process.env.GAS_SHARED_SECRET = 'mock-email-secret';
  process.env.PAYMENT_RECIPIENT_NUMBER = '0780151401';
  process.env.PAYMENT_RECIPIENT_NAME = 'Esperence';

  application = require('../src/server');
  await new Promise(resolve => application.server.listen(0, '127.0.0.1', resolve));
  appPort = application.server.address().port;
  const baseUrl = `http://127.0.0.1:${appPort}`;
  process.env.APP_BASE_URL = baseUrl;
  const student = { cookie:'', csrf:'' };
  const administrator = { cookie:'', csrf:'' };

  async function csrf(client) {
    const response = await fetch(`${baseUrl}/api/csrf-token`, { headers:client.cookie ? { Cookie:client.cookie } : {} });
    if (response.headers.get('set-cookie')) client.cookie = response.headers.get('set-cookie').split(';')[0];
    const data = await response.json();
    client.csrf = data.token;
  }

  async function request(client, route, { method='GET', body } = {}) {
    if (!['GET','HEAD','OPTIONS'].includes(method) && !client.csrf) await csrf(client);
    const headers = {};
    if (client.cookie) headers.Cookie = client.cookie;
    if (body !== undefined) headers['Content-Type'] = 'application/json';
    if (!['GET','HEAD','OPTIONS'].includes(method)) {
      headers.Origin = baseUrl;
      headers['X-CSRF-Token'] = client.csrf;
    }
    const response = await fetch(`${baseUrl}${route}`, {
      method, headers, body:body === undefined ? undefined : JSON.stringify(body)
    });
    if (response.headers.get('set-cookie')) client.cookie = response.headers.get('set-cookie').split(';')[0];
    const data = await response.json().catch(() => ({}));
    return { status:response.status, data };
  }

  async function signedWebhook(event) {
    const raw = JSON.stringify(event);
    const timestamp = String(Math.floor(Date.now()/1000));
    const signature = crypto.createHmac('sha256',process.env.TEXTBEE_WEBHOOK_SECRET)
      .update(`${timestamp}.${raw}`).digest('hex');
    return fetch(`${baseUrl}/webhooks/textbee`, {
      method:'POST',
      headers:{'Content-Type':'application/json','X-Textbee-Signature':`t=${timestamp},v1=${signature}`},
      body:raw
    });
  }

  async function waitForMessageStatus(messageId, expected) {
    const deadline=Date.now()+5000;
    while(Date.now()<deadline) {
      const message=application.db.prepare('SELECT status FROM messages WHERE id=?').get(messageId);
      if(message?.status===expected) return;
      await new Promise(resolve=>setTimeout(resolve,25));
    }
    assert.equal(application.db.prepare('SELECT status FROM messages WHERE id=?').get(messageId)?.status,expected);
  }

  t.after(async () => {
    await new Promise(resolve => application.server.close(resolve));
    await new Promise(resolve => provider.close(resolve));
    application.db.close();
    for (const file of ['platform.db','platform.db-shm','platform.db-wal']) {
      const target=path.join(testDirectory,file);
      if(fs.existsSync(target)) fs.unlinkSync(target);
    }
    fs.rmdirSync(testDirectory);
  });

  const registration=await request(student,'/api/register',{
    method:'POST',
    body:{
      fullName:'Test Student',email:'student@example.test',schoolName:'Test School',className:'S2',
      password:'StrongStudentPass123!',confirmPassword:'StrongStudentPass123!',termsAccepted:true
    }
  });
  assert.equal(registration.status,201,JSON.stringify(registration.data));
  assert.match(registration.data.emailMessage,/verification code sent/i);
  assert.equal(sentEmails.length,1);
  const verifyCode=sentEmails[0].text.match(/code is: (\d{6})/)[1];
  assert.equal(sentEmails[0].to,'student@example.test');
  assert.equal(sentEmails[0].code,verifyCode);
  const storedVerifyToken=application.db.prepare("SELECT token_hash,expires_at FROM email_tokens WHERE purpose='verify'").get();
  const studentId=application.db.prepare('SELECT id FROM users WHERE email=?').get('student@example.test').id;
  assert.equal(storedVerifyToken.token_hash,crypto.createHmac('sha256',process.env.SESSION_SECRET)
    .update(`${studentId}:student@example.test:${verifyCode}`).digest('hex'));
  assert.ok(storedVerifyToken.expires_at<=Date.now()+10*60*1000);
  for(let attempt=1;attempt<=5;attempt++) {
    const invalidCode=verifyCode==='000000'?'000001':'000000';
    const invalidVerification=await request(student,'/api/email/verify',{method:'POST',body:{code:invalidCode}});
    assert.equal(invalidVerification.status,400);
  }
  assert.equal(application.db.prepare("SELECT attempt_count FROM email_tokens WHERE purpose='verify'").get().attempt_count,5);
  assert.ok(application.db.prepare("SELECT used_at FROM email_tokens WHERE purpose='verify'").get().used_at);
  const resendInitial=await request(student,'/api/email/resend',{method:'POST',body:{}});
  assert.equal(resendInitial.status,200,JSON.stringify(resendInitial.data));
  const currentVerifyCode=sentEmails[1].text.match(/code is: (\d{6})/)[1];
  const me=await request(student,'/api/me');
  assert.equal(me.status,200);
  assert.equal(me.data.freeRemaining,2);
  assert.equal(me.data.contactLimit,3);
  assert.equal(me.data.termsAccepted,true);
  const verifiedEmail=await request(student,'/api/email/verify',{method:'POST',body:{code:currentVerifyCode}});
  assert.equal(verifiedEmail.status,200,JSON.stringify(verifiedEmail.data));
  assert.equal((await request(student,'/api/me')).data.freeRemaining,10);
  const emailChange=await request(student,'/api/email',{
    method:'POST',body:{email:'new-student@example.test'}
  });
  assert.equal(emailChange.status,200,JSON.stringify(emailChange.data));
  assert.equal(sentEmails[2].to,'new-student@example.test');
  assert.equal((await request(student,'/api/me')).data.email,'student@example.test');
  const expiredReplacementCode=sentEmails[2].text.match(/code is: (\d{6})/)[1];
  application.db.prepare("UPDATE email_tokens SET expires_at=? WHERE purpose='verify' AND email='new-student@example.test'").run(Date.now()-1);
  const expiredVerification=await request(student,'/api/email/verify',{
    method:'POST',body:{code:expiredReplacementCode}
  });
  assert.equal(expiredVerification.status,400);
  emailInvalidResponse=true;
  const originalConsoleError=console.error;
  const loggedEmailErrors=[];
  console.error=(...args)=>loggedEmailErrors.push(args);
  let invalidResponse;
  try {
    invalidResponse=await request(student,'/api/email/resend',{method:'POST',body:{}});
  } finally {
    console.error=originalConsoleError;
    emailInvalidResponse=false;
  }
  assert.equal(invalidResponse.status,502);
  assert.match(invalidResponse.data.error,/HTML page instead of JSON/);
  assert.ok(loggedEmailErrors.some(([message,details]) =>
    message.includes('invalid JSON response') && details.body.includes('Apps Script deployment returned HTML')));
  const resendReplacement=await request(student,'/api/email/resend',{method:'POST',body:{}});
  assert.equal(resendReplacement.status,200,JSON.stringify(resendReplacement.data));
  const newReplacementCode=sentEmails.at(-1).code;
  const replacementVerification=await request(student,'/api/email/verify',{
    method:'POST',body:{code:newReplacementCode}
  });
  assert.equal(replacementVerification.status,200,JSON.stringify(replacementVerification.data));
  const reusedReplacementCode=await request(student,'/api/email/verify',{
    method:'POST',body:{code:newReplacementCode}
  });
  assert.equal(reusedReplacementCode.status,400);
  const updatedAccount=await request(student,'/api/me');
  assert.equal(updatedAccount.data.email,'new-student@example.test');
  assert.equal(updatedAccount.data.freeRemaining,10);
  const profileUpdate=await request(student,'/api/profile',{
    method:'PATCH',
    body:{
      fullName:'Updated Test Student',
      username:updatedAccount.data.username,
      schoolName:'Updated Test School',
      className:'S3'
    }
  });
  assert.equal(profileUpdate.status,200,JSON.stringify(profileUpdate.data));
  assert.deepEqual(
    [profileUpdate.data.fullName,profileUpdate.data.schoolName,profileUpdate.data.className],
    ['Updated Test Student','Updated Test School','S3']
  );
  const refreshedProfile=await request(student,'/api/me');
  assert.equal(refreshedProfile.data.fullName,'Updated Test Student');
  assert.equal(refreshedProfile.data.schoolName,'Updated Test School');
  assert.equal(refreshedProfile.data.className,'S3');

  const contacts=[];
  for(let index=1;index<=3;index++) {
    const response=await request(student,'/api/contacts',{
      method:'POST',body:{name:`Guardian ${index}`,phone:`+25078810000${index}`,relationship:'Parent'}
    });
    assert.equal(response.status,201,JSON.stringify(response.data));
    contacts.push(response.data.id);
  }
  const capped=await request(student,'/api/contacts',{
    method:'POST',body:{name:'Fourth Guardian',phone:'+250788100004'}
  });
  assert.equal(capped.status,402);

  const incoming=await signedWebhook({
    webhookEvent:'MESSAGE_RECEIVED',
    contactNumber:'+250788100001',
    message:'New reply for unread status',
    smsId:'inbound-unread-status-1'
  });
  assert.equal(incoming.status,200);
  const unreadContacts=await request(student,'/api/contacts');
  const unreadContact=unreadContacts.data.find(contact=>contact.id===contacts[0]);
  assert.equal(unreadContact.unread_count,1);
  assert.equal(unreadContact.last_message,'New reply for unread status');
  assert.equal(unreadContact.last_message_direction,'in');
  const readMessages=await request(student,`/api/messages/${contacts[0]}`);
  assert.equal(readMessages.data.some(message=>message.body==='New reply for unread status'),true);
  const readContacts=await request(student,'/api/contacts');
  assert.equal(readContacts.data.find(contact=>contact.id===contacts[0]).unread_count,0);

  application.db.prepare("UPDATE gateway_state SET status='offline' WHERE id=1").run();
  gatewayOnline=false;
  const webhookSecret=process.env.TEXTBEE_WEBHOOK_SECRET;
  delete process.env.TEXTBEE_WEBHOOK_SECRET;
  const requestKey='integration-request-unique-1';
  const sent=await request(student,'/api/messages',{
    method:'POST',
    body:{contactId:contacts[0],message:'界'.repeat(71),requestKey}
  });
  assert.equal(sent.status,201,JSON.stringify(sent.data));
  assert.equal(sent.data.encoding,'UCS-2');
  assert.equal(sent.data.segments,2);
  await waitForMessageStatus(sent.data.id,'accepted');
  assert.deepEqual(sentSmsRequests[0],{
    path:'/api/v1/gateway/send-sms',
    payload:{deviceId:'mock-device',recipients:['+250788100001'],message:'界'.repeat(71)}
  });
  assert.equal(sent.data.status,'queued');
  assert.equal(application.db.prepare('SELECT free_remaining FROM users WHERE id=?').get(me.data.id).free_remaining,8);
  process.env.TEXTBEE_WEBHOOK_SECRET=webhookSecret;

  const duplicate=await request(student,'/api/messages',{
    method:'POST',
    body:{contactId:contacts[0],message:'界'.repeat(71),requestKey}
  });
  assert.equal(duplicate.status,200);
  assert.equal(duplicate.data.duplicate,true);
  assert.equal(application.db.prepare('SELECT COUNT(*) AS count FROM messages WHERE direction=?').get('out').count,1);

  const offlineWebhook=await signedWebhook({webhookEvent:'DEVICE_OFFLINE',deviceId:'mock-device',eventId:'offline-1'});
  assert.equal(offlineWebhook.status,200);
  const otherDeviceWebhook=await signedWebhook({webhookEvent:'DEVICE_ONLINE',deviceId:'other-device',eventId:'other-online-1'});
  assert.equal(otherDeviceWebhook.status,200);
  assert.equal(application.db.prepare('SELECT status FROM gateway_state WHERE id=1').get().status,'offline');
  const onlineWebhook=await signedWebhook({webhookEvent:'DEVICE_ONLINE',deviceId:'mock-device',eventId:'online-1'});
  assert.equal(onlineWebhook.status,200);
  gatewayOnline=true;
  await waitForMessageStatus(sent.data.id,'accepted');
  assert.equal(sendCount,1);
  const deleteAccepted=await request(student,`/api/messages/${sent.data.id}`,{
    method:'DELETE',body:{}
  });
  assert.equal(deleteAccepted.status,200,JSON.stringify(deleteAccepted.data));
  const hiddenAccepted=application.db.prepare('SELECT status,hidden_at FROM messages WHERE id=?').get(sent.data.id);
  assert.equal(hiddenAccepted.status,'accepted');
  assert.ok(hiddenAccepted.hidden_at);
  const visibleMessages=await request(student,`/api/messages/${contacts[0]}`);
  assert.equal(visibleMessages.data.some(message=>message.id===sent.data.id),false);
  const delivered=await signedWebhook({webhookEvent:'MESSAGE_DELIVERED',smsBatchId:batchId,smsId:'delivery-1'});
  assert.equal(delivered.status,200);
  await waitForMessageStatus(sent.data.id,'delivered');
  assert.equal(application.db.prepare('SELECT hidden_at FROM messages WHERE id=?').get(sent.data.id).hidden_at,hiddenAccepted.hidden_at);
  assert.equal(application.db.prepare('SELECT free_remaining FROM users WHERE id=?').get(me.data.id).free_remaining,8);

  const plans=await request(student,'/api/plans');
  assert.equal(plans.status,200);
  assert.deepEqual(plans.data.map(plan=>[plan.name,plan.price_rwf,plan.sms_credits]),[
    ['Pro Starter',1500,40],['Pro Standard',2500,80],['Pro Premium',3500,120]
  ]);
  const paymentInfo=await request(student,'/api/payment-info');
  assert.equal(paymentInfo.status,200);
  assert.deepEqual(paymentInfo.data.ussd,{
    mtn:'*182*1*1*0780151401#',
    airtel:'*182*1*2*0780151401#'
  });
  const beneficiary={cookie:'',csrf:''};
  const beneficiaryRegistration=await request(beneficiary,'/api/register',{
    method:'POST',
    body:{
      fullName:'Sponsored Student',email:'sponsored@example.test',schoolName:'Test School',className:'S2',
      password:'StrongStudentPass456!',confirmPassword:'StrongStudentPass456!',termsAccepted:true
    }
  });
  assert.equal(beneficiaryRegistration.status,201,JSON.stringify(beneficiaryRegistration.data));
  assert.equal((await request(beneficiary,'/api/me')).data.username,'sponsored');
  const sharedGuardian=await request(beneficiary,'/api/contacts',{
    method:'POST',body:{name:'Shared Family Contact',phone:'+250788100001',relationship:'Parent'}
  });
  assert.equal(sharedGuardian.status,201,JSON.stringify(sharedGuardian.data));
  assert.equal(application.db.prepare("SELECT COUNT(*) AS count FROM security_events WHERE event_type='guardian_number_used_by_multiple_accounts' AND risk_level='medium'").get().count,2);
  const validRecipient=process.env.PAYMENT_RECIPIENT_NUMBER;
  process.env.PAYMENT_RECIPIENT_NUMBER='070151401';
  assert.equal((await request(student,'/api/payment-info')).data.configured,false);
  const invalidRecipientPayment=await request(student,'/api/payment-requests',{
    method:'POST',body:{planId:plans.data[0].id,reference:'MTN-INVALID-RECIPIENT-01',paymentMethod:'mtn'}
  });
  assert.equal(invalidRecipientPayment.status,503);
  process.env.PAYMENT_RECIPIENT_NUMBER=validRecipient;
  const payment=await request(student,'/api/payment-requests',{
    method:'POST',body:{planId:plans.data[0].id,reference:'MTN-TEST-REFERENCE-01',paymentMethod:'mtn'}
  });
  assert.equal(payment.status,201,JSON.stringify(payment.data));
  const duplicatePayment=await request(student,'/api/payment-requests',{
    method:'POST',body:{planId:plans.data[0].id,reference:'MTN-TEST-REFERENCE-01',paymentMethod:'mtn'}
  });
  assert.equal(duplicatePayment.status,409);

  const forbidden=await request(student,'/api/admin/overview');
  assert.equal(forbidden.status,403);
  const adminLogin=await request(administrator,'/api/login',{
    method:'POST',body:{username:'testadmin',password:'TestAdminPassword123!'}
  });
  assert.equal(adminLogin.status,200,JSON.stringify(adminLogin.data));
  const liveGatewayStatus=await request(administrator,'/api/admin/gateway/test',{method:'POST',body:{}});
  assert.equal(liveGatewayStatus.status,200,JSON.stringify(liveGatewayStatus.data));
  assert.equal(liveGatewayStatus.data.status,'online');
  assert.equal(liveGatewayStatus.data.device.name,'Test gateway');
  assert.equal(liveGatewayStatus.data.device.model,'Pixel test');
  assert.ok(liveGatewayStatus.data.device.lastHeartbeat);
  assert.equal(liveGatewayStatus.data.device.batteryInfo.percentage,82);
  assert.equal(liveGatewayStatus.data.device.simInfo.sims[0].serviceState,'IN_SERVICE');
  gatewayOnline=false;
  const offlineGatewayStatus=await request(administrator,'/api/admin/gateway/test',{method:'POST',body:{}});
  assert.equal(offlineGatewayStatus.status,200,JSON.stringify(offlineGatewayStatus.data));
  assert.equal(offlineGatewayStatus.data.status,'offline');
  assert.ok(offlineGatewayStatus.data.device.lastHeartbeat);
  assert.equal(application.db.prepare('SELECT status FROM gateway_state WHERE id=1').get().status,'offline');
  gatewayOnline=true;
  const configuredDeviceId=process.env.TEXTBEE_DEVICE_ID;
  delete process.env.TEXTBEE_DEVICE_ID;
  const missingDeviceStatus=await request(administrator,'/api/admin/gateway/test',{method:'POST',body:{}});
  assert.equal(missingDeviceStatus.status,502);
  assert.match(missingDeviceStatus.data.error,/device ID is not configured/i);
  process.env.TEXTBEE_DEVICE_ID=configuredDeviceId;
  const recoveredGatewayStatus=await request(administrator,'/api/admin/gateway/test',{method:'POST',body:{}});
  assert.equal(recoveredGatewayStatus.status,200);
  assert.equal(recoveredGatewayStatus.data.status,'online');
  const verified=await request(administrator,`/api/admin/payments/${payment.data.id}/review`,{
    method:'POST',body:{action:'verify',note:'Verified against test evidence'}
  });
  assert.equal(verified.status,200,JSON.stringify(verified.data));
  assert.equal(application.db.prepare('SELECT paid_credits FROM users WHERE id=?').get(me.data.id).paid_credits,40);
  for(let index=1;index<=2;index++) {
    const testSms=await request(beneficiary,'/api/messages',{
      method:'POST',body:{
        contactId:sharedGuardian.data.id,message:`Test SMS ${index}`,requestKey:`sponsor-test-sms-${index}`
      }
    });
    assert.equal(testSms.status,201,JSON.stringify(testSms.data));
    await waitForMessageStatus(testSms.data.id,'accepted');
  }
  const exhaustedCredits=await request(beneficiary,'/api/messages',{
    method:'POST',body:{
      contactId:sharedGuardian.data.id,message:'Need more credits',requestKey:'sponsor-test-sms-exhausted'
    }
  });
  assert.equal(exhaustedCredits.status,403);
  assert.match(exhaustedCredits.data.error,/SMS credits/);
  const sponsoredPayment=await request(student,'/api/payment-requests',{
    method:'POST',body:{
      planId:plans.data[0].id,reference:'MTN-SPONSORED-REFERENCE-01',
      paymentMethod:'airtel',beneficiaryUsername:'sponsored'
    }
  });
  assert.equal(sponsoredPayment.status,201,JSON.stringify(sponsoredPayment.data));
  const sponsoredReview=await request(administrator,`/api/admin/payments/${sponsoredPayment.data.id}/review`,{
    method:'POST',body:{action:'verify',note:'Verified sponsored plan payment'}
  });
  assert.equal(sponsoredReview.status,200,JSON.stringify(sponsoredReview.data));
  assert.equal(application.db.prepare('SELECT paid_credits FROM users WHERE username=?').get('sponsored').paid_credits,40);
  assert.equal(application.db.prepare('SELECT paid_credits FROM users WHERE id=?').get(me.data.id).paid_credits,40);
  const newContact=await request(student,'/api/contacts',{
    method:'POST',body:{name:'Guardian Four',phone:'+250788100004'}
  });
  assert.equal(newContact.status,201,JSON.stringify(newContact.data));
  const ledger=await request(student,'/api/credit-transactions');
  assert.equal(ledger.status,200);
  assert.ok(ledger.data.some(entry=>entry.amount===40 && entry.balance_type==='paid'));
  const beneficiaryLedger=await request(beneficiary,'/api/credit-transactions');
  assert.ok(beneficiaryLedger.data.some(entry=>entry.amount===40 && entry.reason.includes('@student')));
  const audit=await request(administrator,'/api/admin/audit-log');
  assert.equal(audit.status,200);
  assert.ok(audit.data.some(entry=>entry.action==='payment_verified'));
  const adminOverview=await request(administrator,'/api/admin/overview');
  assert.equal(adminOverview.data.paymentInfoConfigured,true);
  assert.ok(adminOverview.data.payments.some(entry=>entry.beneficiary_username==='sponsored' && entry.username===me.data.username));

  const failedOnFirstAttempt=await request(student,'/api/messages',{
    method:'POST',body:{contactId:contacts[0],message:'retry-once',requestKey:'integration-retry-once-1'}
  });
  assert.equal(failedOnFirstAttempt.status,201,JSON.stringify(failedOnFirstAttempt.data));
  await waitForMessageStatus(failedOnFirstAttempt.data.id,'failed');
  assert.ok(application.db.prepare("SELECT id FROM security_events WHERE event_type='high_message_volume' AND risk_level='medium'").get());
  assert.equal(application.db.prepare('SELECT paid_credits FROM users WHERE id=?').get(me.data.id).paid_credits,40);
  const retry=await request(student,`/api/messages/${failedOnFirstAttempt.data.id}/retry`,{method:'POST',body:{}});
  assert.equal(retry.status,200,JSON.stringify(retry.data));
  await waitForMessageStatus(failedOnFirstAttempt.data.id,'accepted');
  const deliveryFailure=await signedWebhook({
    webhookEvent:'MESSAGE_FAILED',smsBatchId:batchId,smsId:'confirmed-failure-after-retry'
  });
  assert.equal(deliveryFailure.status,200);
  await waitForMessageStatus(failedOnFirstAttempt.data.id,'failed');
  assert.equal(application.db.prepare('SELECT paid_credits FROM users WHERE id=?').get(me.data.id).paid_credits,40);

  const uncertain=await request(student,'/api/messages',{
    method:'POST',body:{contactId:contacts[0],message:'unknown-outcome',requestKey:'integration-uncertain-1'}
  });
  assert.equal(uncertain.status,201,JSON.stringify(uncertain.data));
  await waitForMessageStatus(uncertain.data.id,'unknown');
  assert.equal(application.db.prepare('SELECT paid_credits FROM users WHERE id=?').get(me.data.id).paid_credits,39);
  const unsafeRetry=await request(student,`/api/messages/${uncertain.data.id}/retry`,{method:'POST',body:{}});
  assert.equal(unsafeRetry.status,409);
  const sendsBeforeReconcile=sendCount;
  const reconciled=await request(administrator,`/api/admin/messages/${uncertain.data.id}/reconcile`,{
    method:'POST',body:{action:'not_sent'}
  });
  assert.equal(reconciled.status,200,JSON.stringify(reconciled.data));
  assert.equal(sendCount,sendsBeforeReconcile);
  assert.equal(application.db.prepare('SELECT paid_credits FROM users WHERE id=?').get(me.data.id).paid_credits,40);

  application.db.prepare("UPDATE users SET paid_credits_expires_at=datetime('now','-1 day'),subscription_expires_at=datetime('now','-1 day') WHERE id=?").run(me.data.id);
  application.db.prepare("UPDATE subscriptions SET expires_at=datetime('now','-1 day') WHERE user_id=?").run(me.data.id);
  const expiredAccount=await request(student,'/api/me');
  assert.equal(expiredAccount.status,200);
  assert.equal(expiredAccount.data.plan.code,'free');
  assert.equal(expiredAccount.data.paidCredits,0);
  assert.ok((await request(student,'/api/credit-transactions')).data.some(entry=>entry.amount===-40 && entry.reason==='Expired plan credits'));

  const passwordReset=await request(student,'/api/password/forgot',{method:'POST',body:{email:'new-student@example.test'}});
  assert.equal(passwordReset.status,200);
  const resetEmail=sentEmails.findLast(email=>email.subject.includes('Reset'));
  assert.ok(resetEmail);
  assert.equal(resetEmail.code,undefined);
  const resetToken=resetEmail.text.match(/[?&]reset=([a-f0-9]{64})/)[1];
  const reset=await request(student,'/api/password/reset',{
    method:'POST',body:{token:resetToken,newPassword:'AnotherStrongPass123!'}
  });
  assert.equal(reset.status,200,JSON.stringify(reset.data));
  assert.equal((await request(student,'/api/me')).status,401);
  const renewedSession=await request({cookie:'',csrf:''},'/api/login',{
    method:'POST',body:{email:'new-student@example.test',password:'AnotherStrongPass123!'}
  });
  assert.equal(renewedSession.status,200,JSON.stringify(renewedSession.data));
});
