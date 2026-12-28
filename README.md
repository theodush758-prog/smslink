# FamilyLink SMS — Student / Parent two-way SMS

A starter project with a WhatsApp-inspired student dashboard, Node.js/Express backend, local SQLite database, manual credit administration, TextBee adapter, signed incoming webhook and a **built-in demo mode**. Demo mode is the default and does not send real SMS.

## What is included
- Student registration with full name, email, school and class; sign in with email or username and password.
- Add multiple parent/guardian contacts.
- WhatsApp-style incoming/outgoing chat bubbles, live new-SMS notifications, unread chat badges and delivery indicators, with profile editing and message forwarding/deletion. Forwarding fills the composer for review; deleting an unsent queued message cancels it and restores its credit, while deleting a sent message only removes local history.
- Persistent SMS outbox with live queued, waiting-for-gateway, accepted, sent, delivered, retrying, failed and unknown statuses. TextBee queues API-accepted messages while the phone is offline; transient API failures retry a bounded number of times.
- 2 test SMS for unverified accounts; adding and verifying a recovery email unlocks the free term allowance (10 SMS by default). Paid credits remain separate.
- Dashboard email verification with six-digit, expiring codes and email-based password reset using Google Apps Script.
- Admin dashboard: add/remove credits, enable/disable accounts, review payment requests and review suspicious-activity signals.
- Manual payment review: carrier payment SMS is **not** automatically treated as proof. Admin checks the transaction independently and approves/rejects the request.
- A student can submit a paid plan for their own username or sponsor another active student by username. Verified plan credits and contact limits go only to the named student; passwords are never shared.
- Configurable MTN/Airtel USSD payment guides open the device dialer, with payment references submitted for manual review.
- TextBee outbound SMS API integration.
- TextBee incoming, delivery-status and device-online/offline webhooks with timestamped HMAC-SHA256 signature verification and duplicate-event protection.
- Editable Free, Pro Starter, Pro Standard and Pro Premium plans; per-segment billing, term subscriptions, payment review and credit history.
- Demo mode to test conversations without TextBee credentials or SMS charges.

## Requirements
- Node.js 20 or newer (Node 22/24 supported by the project dependencies).
- npm.
- An Android phone for TextBee real-SMS mode. TextBee is not a phone-free SMS service: it uses the SIM in your Android phone.

## Run locally — no API key required
1. Extract this ZIP.
2. Open a terminal in the extracted `family-sms-bridge` folder.
3. Copy `.env.example` to `.env`.
   - Windows PowerShell: `Copy-Item .env.example .env`
   - macOS/Linux: `cp .env.example .env`
4. Install packages: `npm install`
5. Start: `npm start`
6. Open `http://localhost:3000`.
7. The sample `.env.example` lets the app start on port 3000 in safe demo mode. Recovery-email sending stays disabled until Google Apps Script is configured; the dashboard reports this instead of silently accepting an address.

Default admin credentials on first launch:
- Username: `admin`
- Password: `ChangeThisAdminPassword123!`

**Immediately sign in and use the administrator dashboard's “Change administrator password” form.** The sample admin login is only for local testing. Also replace `SESSION_SECRET` in `.env` before deployment.

### Test the student experience
1. Create a student account.
2. Add a parent contact using a test number you control or have permission to use.
3. Use the dashboard's message box to choose a contact and send. On a phone, the composer is in the conversations panel; selecting a conversation opens its chat composer. In demo mode a simulated outgoing message is stored; no carrier SMS is sent.
4. Use the yellow “Testing tool: simulate a parent's reply” box to create an incoming message.
5. Register another student if you want to test admin credit management.
6. Sign out and sign in as admin to approve a credit request or add credits manually.

## Email verification and password recovery (Google Apps Script)

The student registers with an email address and password; a username is generated from the email address and can be changed in account settings. The dashboard lets the student change the recovery email; a replacement address remains pending until its six-digit verification code is entered. Codes expire after 10 minutes and are invalidated after five incorrect attempts; request a new code from the dashboard if needed. Until the email is verified, the account receives only 2 test SMS. A successful first email verification grants `FREE_SMS_PER_TERM` (10 by default). Verifying a replacement email later does not grant another free allowance. Password recovery continues to send a one-time reset link only to the verified email.

1. Open `google-apps-script/EmailService.gs` in the Apps Script editor at https://script.google.com and paste the file contents into a new project.
2. In Apps Script, open **Project Settings → Script Properties** and add `GAS_SHARED_SECRET` with a long random value. Do not put that value in the script source or share it.
3. Deploy → **New deployment** → type **Web app**. Set **Execute as: Me**. Set access to **Anyone** (the script still checks the secret on every request). Copy the Web App URL ending in `/exec`.
4. In the Node project's private `.env`, set:
   - `GAS_WEB_APP_URL=https://script.google.com/macros/s/YOUR_DEPLOYMENT_ID/exec`
   - `GAS_SHARED_SECRET=the-exact-same-long-random-value`
   - `APP_BASE_URL=https://your-public-https-domain`
5. Save the Apps Script deployment and restart the Node server. Test by creating a student account, adding an email in the dashboard, and entering the six-digit code sent to that address.
6. To test password recovery, sign out, choose **Forgot password?**, enter the verified recovery email, and open the reset link sent to that address.

The recovery-email form is also available in the account dashboard, including on narrow screens where the profile sidebar is hidden. Both `GAS_WEB_APP_URL` and `GAS_SHARED_SECRET` are required. Until those are configured, email submission returns a clear setup error without changing the saved email address or creating an unusable verification token.

Google Apps Script sends mail from the Google account that owns the deployment and is subject to Google's sending quotas. If sending fails, the app shows an email-service error; check Apps Script executions and deployment settings. Never ask a student or guardian for their email password or Google verification code.
For verification, the app POSTs the recipient as `to` and the six-digit value as `code`; `doPost(e)` reads those fields from `e.postData.contents` and uses them to compose the verification email. Password-reset messages continue to use the supplied subject and message body.

## Free access and abuse review

- Registration creates 2 test credits. Email verification unlocks 10 free credits by default; change `FREE_SMS_PER_TERM` in `.env` before launch if you choose a different term allowance.
- Each email can be attached to only one account. Email verification is evidence that the user can receive mail at that address; it does not prove a person's identity or guardian relationship.
- The app records a keyed hash of the network IP (not the raw IP) with registration events. Three or more registrations from one network in 24 hours or repeated identical name/school/class profiles create a review signal. School networks are shared, so this is **not** an automatic ban and the app does not disable accounts just because they share an IP.
- Each student can save up to `MAX_GUARDIAN_CONTACTS` (3 by default) guardian contacts. More than 3 additions within 24 hours, or numbers shared across accounts, create review signals. Shared numbers are common for siblings and must not automatically block them.
- At `SMS_REVIEW_THRESHOLD` outbound SMS segments per hour (20 by default), the app creates a review signal, deduplicated to one signal per student per hour. A separate hard limit rejects sends at 30 messages per hour. These limits are intended to catch unexpected repeated sending without assuming a student's reason.
- The admin dashboard shows unreviewed security signals. Review context before taking action. Do not automatically disable all related accounts based on one signal.
- The app deliberately does not record keystrokes, typing speed, mouse movements, browser fingerprints, or whether/how quickly a student replies to an SMS. A delayed or missing reply can have many ordinary explanations and is not treated as suspicious. Signals are for trained human review, not proof of abuse or automatic blocking.
- Students see a warning at registration: creating extra accounts to obtain more free SMS may result in review or restrictions.

## Plans, SMS credits and delivery status

The initial plans are seeded on first start and can be edited by an administrator:

| Plan | Price per 90-day term | SMS credits | Guardian numbers |
| --- | ---: | ---: | ---: |
| Free | 0 RWF | 10 after first email verification (2 test SMS before verification) | 3 |
| Pro Starter | 1,500 RWF | 40 | 5 |
| Pro Standard | 2,500 RWF | 80 | 10 |
| Pro Premium | 3,500 RWF | 120 | 15 |

The student dashboard estimates GSM-7 or Unicode SMS segments before sending; each segment uses one credit. Students submit a payment reference and method, while an administrator independently checks the transaction and approves or rejects the plan request. Approval activates the subscription and credits. Plan prices, credit amounts, contact limits and term length are editable under the administrator's plan settings.

Message status updates appear in the conversation as delivery events arrive, with polling as a fallback if the live connection drops. `waiting_gateway` means the app has not yet submitted the message to TextBee. `accepted` means TextBee accepted it into its queue; an offline phone can send it after reconnecting. `sent` means the phone/carrier accepted it, not confirmed delivered; `delivered` requires a carrier delivery report. Inbound messages and automatic `sent`/`delivered`/`failed` updates require a configured webhook. Without one, sending and manual device-status checks still work, but delivery updates will not arrive automatically. Temporary errors are retried up to `MAX_SMS_ATTEMPTS` (8 by default). An uncertain provider response is marked `unknown` and is deliberately not resent automatically, to avoid duplicate SMS; an administrator must reconcile it using provider evidence. A confirmed failure restores the reserved credits. Deleting a queued message cancels it and restores credits. Deleting a message already accepted by TextBee, sent, or delivered only removes it from the student's local history; this integration cannot recall it or delete it from the gateway.

## Connect TextBee later
Do not enter API credentials until you have created your own TextBee account and paired your Android phone. The credentials are not included in this project.

1. In `.env`, set:
   - `SMS_MODE=textbee`
   - `TEXTBEE_API_KEY=your_private_api_key`
   - `TEXTBEE_DEVICE_ID=your_gateway_device_id`
   - `TEXTBEE_BASE_URL=https://api.textbee.dev/api/v1`
   - `TEXTBEE_WEBHOOK_SECRET=a-long-random-secret-at-least-20-characters`
2. Restart the server.
3. In the TextBee Android app, enable **Receive SMS** and grant its SMS permission.
4. Expose the server through a public HTTPS URL (for example, your chosen hosting provider) and register this webhook URL in TextBee:
   `https://YOUR-DOMAIN/webhooks/textbee`
5. Subscribe to `MESSAGE_RECEIVED`, `MESSAGE_SENT`, `MESSAGE_DELIVERED`, `MESSAGE_FAILED`, `DEVICE_OFFLINE` and `DEVICE_ONLINE`, using the exact same webhook signing secret configured in `.env`.
6. Send a test message to the SIM in the Android gateway phone. TextBee should forward it to the webhook.

TextBee API details used:
- Outbound: `POST /api/v1/gateway/send-sms` with `x-api-key` and JSON fields `deviceId`, `recipients`, and `message`.
- Live status: the administrator's **Check live gateway status** action queries `GET /api/v1/gateway/devices/{deviceId}` using the API key. It uses the API's heartbeat/offline-alert data, so no webhook is needed for a manual status check. The admin panel shows last-seen time, device/app details, battery, network, SIM and power state, and displays a scrolling offline notice when TextBee reports the phone offline. The device ID is read only from `TEXTBEE_DEVICE_ID`; provider credentials and IDs are never returned to the browser.
- Sending and device-info/status checks use the API key directly and do not require a webhook. TextBee accepts offline-device messages into its queue; a webhook is only needed for automatic inbound SMS and delivery/device event updates in this app.
- The app saves outgoing messages to a persistent outbox before contacting TextBee. Sending does not depend on webhook setup or the app's cached gateway status; TextBee accepts and queues messages for an offline phone. If an API request fails, the local outbox retries with the same TextBee idempotency key. `DEVICE_ONLINE` webhooks can prompt local retries, but are not required to submit messages. Real SMS mode requires both `TEXTBEE_API_KEY` and `TEXTBEE_DEVICE_ID`.
- The conversation view refreshes status over Socket.IO and polls as a fallback, so new messages and delivery-state changes appear without a manual reload.
- Delivery events: `MESSAGE_SENT` means the carrier accepted the SMS; only `MESSAGE_DELIVERED` confirms a carrier delivery report. Carriers do not always provide delivery reports. `MESSAGE_FAILED` marks a confirmed failure and restores the SMS credit.
- Webhook signature is HMAC-SHA256 over `<timestamp>.<raw request body>`, signed with the subscription secret.
- TextBee requires the Android gateway phone to have internet and power. If it is offline, incoming SMS uploads/webhook processing are delayed until it reconnects. This project does not promise instant delivery while offline.

Official docs:
- https://textbee.dev/docs/getting-started
- https://textbee.dev/docs/sending-sms/sending-sms
- https://textbee.dev/docs/receiving-sms
- https://textbee.dev/docs/webhooks

## Important inbound routing limitation
TextBee sends incoming replies to the phone number in the Android gateway SIM. This app matches the parent's sender number against saved contacts. If that same parent number is saved by more than one student account, the webhook deliberately does **not** guess which student should receive the reply; it places the message in the administrator's incoming-review list. Other unmatched senders, including possible carrier payment notices, also appear there. A production version should add a carefully designed shared-family conversation model or a reply code/unique virtual number strategy. Never route an ambiguous reply to the wrong student's private inbox.

## Payment verification

This project does not parse MTN/Airtel payment SMS and automatically grant credits. SMS formats can vary and messages can be spoofed or misunderstood. Student submits a payment reference; an administrator checks the actual transaction using the carrier's trusted account/app/statement, then approves credits in the admin panel. Because this involves payments and a service used by students, arrange real payments and operation with a responsible adult and follow carrier/provider terms. Do not store mobile-money PINs or OTPs in this app.

### Configure MTN/Airtel payment instructions

Before showing a mobile-money destination, confirm the complete number and registered payee name directly with the account holder. Set these private server `.env` values, then restart the server:

```dotenv
PAYMENT_RECIPIENT_NUMBER=07XXXXXXXX
PAYMENT_RECIPIENT_NAME=Esperence
```

The number must be a valid Rwandan mobile number (`07XXXXXXXX` or `+2507XXXXXXXX`). The app builds the configured USSD guides using the supplied formats:

- MTN: `*182*1*1*07XXXXXXXX#`
- Airtel: `*182*1*2*07XXXXXXXX#`

On a phone, tapping the link opens the dialer with the USSD code; the user must review the recipient/amount and start the USSD session themselves. A desktop may not support `tel:` links. The app never executes USSD automatically or requests a PIN/OTP. If the mobile-money number is missing or invalid, the MTN/Airtel payment option is disabled rather than showing an unverified destination.

The plan form optionally accepts a beneficiary student's username. Leave it blank to pay for yourself. A sponsor's payment request and reference remain associated with the payer; after an administrator verifies the transaction, the plan and paid credits are applied to the named active student. The administrator can see payer and beneficiary before approving. No login credentials or shared account access are needed.

## Production checklist — do not skip
This is a functional prototype, not a certified school or financial service. Before real student use:
- Change admin password and `SESSION_SECRET`; use HTTPS.
- Use a persistent database and backups; local SQLite is for testing/small pilots, not multi-server deployment.
- Have an adult/school operator review the service, payment handling, privacy notice and consent process.
- Review the email verification and password-reset flow, add a privacy notice, admin audit log, data retention/deletion controls and support contacts.
- Use the built-in abuse-review signals cautiously and add guardian consent / contact ownership verification before a public launch.
- Design the shared-number reply routing issue before opening registration publicly.
- Test gateway delivery and webhook retry behavior with a phone and carrier SIM you control.
- Do not assume “sent” means delivered. Carrier status and offline phones can delay messages.
- Ensure students are not charged without clear prices, confirmation and a receipt.

## Database
The app creates `data/family-sms-bridge.db` on first run. Existing student accounts are migrated without removing their contacts or message history, and unverified accounts with more than 2 free credits move to the 2-SMS test allowance until email verification. Keep `data/` private and back it up. Never commit `.env` or the database to a public repository.

## Environment variables
See `.env.example`. `SMS_MODE=demo` is the safe default. Real sending only activates when explicitly changed to `textbee` and a valid API key is configured.
#   s m s l i n k  
 