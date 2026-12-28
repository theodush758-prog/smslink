const crypto = require('crypto');

function getMode() {
  return (process.env.SMS_MODE || (process.env.NODE_ENV === 'production' ? 'textbee' : 'demo')).toLowerCase();
}

function getConfigurationError() {
  const mode = getMode();
  if (!['demo', 'textbee'].includes(mode)) return 'SMS_MODE must be demo or textbee.';
  if (mode === 'textbee' && !process.env.TEXTBEE_API_KEY) return 'TextBee API key is not configured.';
  if (mode === 'textbee' && !process.env.TEXTBEE_DEVICE_ID) return 'TextBee device ID is not configured.';
  return '';
}

function isConfigured() { return !getConfigurationError(); }

class SmsError extends Error {
  constructor(message, { retryable = false, uncertain = false } = {}) {
    super(message);
    this.name = 'SmsError';
    this.retryable = retryable;
    this.uncertain = uncertain;
  }
}

async function sendSms({ to, message, idempotencyKey }) {
  if (getMode() === 'demo') {
    return { provider: 'demo', providerId: `demo-${Date.now()}-${crypto.randomBytes(3).toString('hex')}`, status: 'demo_sent' };
  }
  if (getMode() !== 'textbee') throw new SmsError(getConfigurationError());
  const key = process.env.TEXTBEE_API_KEY;
  if (!key) throw new SmsError('TextBee API key is not configured.');
  const deviceId = process.env.TEXTBEE_DEVICE_ID;
  if (!deviceId) throw new SmsError('TextBee device ID is not configured.');
  const base = (process.env.TEXTBEE_BASE_URL || 'https://api.textbee.dev/api/v1').replace(/\/$/, '');
  let response;
  try {
    response = await fetch(`${base}/gateway/send-sms`, {
      method: 'POST',
      headers: { 'x-api-key': key, 'Content-Type': 'application/json', ...(idempotencyKey ? { 'Idempotency-Key': idempotencyKey } : {}) },
      body: JSON.stringify({ deviceId, recipients: [to], message }),
      signal: AbortSignal.timeout(15000)
    });
  } catch (error) {
    throw new SmsError(error.message || 'TextBee connection failed; delivery outcome is unknown.', { uncertain: true });
  }
  const data = await response.json().catch(() => ({}));
  if (!response.ok) {
    const messageText = data.message || data.error || `TextBee request failed (${response.status})`;
    if (response.status === 429) throw new SmsError(messageText, { retryable: true });
    if (response.status >= 500 || response.status === 408) throw new SmsError(messageText, { uncertain: true });
    throw new SmsError(messageText);
  }
  const result = data.data || data;
  if (result.success === false) throw new SmsError(result.message || 'TextBee did not accept the message.');
  return { provider: 'textbee', providerId: result.smsBatchId || result.id || null, status: 'accepted' };
}

async function queryGatewayStatus() {
  const configurationError = getConfigurationError();
  if (configurationError) throw new SmsError(configurationError);
  if (getMode() !== 'textbee') throw new SmsError('Live gateway status is available only in TextBee mode.');

  const base = (process.env.TEXTBEE_BASE_URL || 'https://api.textbee.dev/api/v1').replace(/\/$/, '');
  const deviceId = process.env.TEXTBEE_DEVICE_ID;
  let response;
  try {
    response = await fetch(`${base}/gateway/devices/${encodeURIComponent(deviceId)}`, {
      headers: { 'x-api-key': process.env.TEXTBEE_API_KEY },
      signal: AbortSignal.timeout(10000)
    });
  } catch (error) {
    throw new SmsError(error.message || 'TextBee status check failed.');
  }

  const data = await response.json().catch(() => ({}));
  if (!response.ok) {
    throw new SmsError(data.message || data.error || `TextBee status check failed (${response.status}).`);
  }

  const result = data.data || data;
  const device = result.device || result;
  let status;
  if (device.offlineAlert || device.enabled === false || device.deliveryMode === 'none') {
    status = 'offline';
  } else {
    const lastHeartbeat = Date.parse(device.lastHeartbeat);
    const heartbeatIntervalMs = Number(device.heartbeatIntervalMinutes) * 60 * 1000;
    if (!Number.isFinite(lastHeartbeat) || !Number.isFinite(heartbeatIntervalMs) || heartbeatIntervalMs <= 0) {
      status = 'unknown';
    } else {
      const heartbeatAge = Date.now() - lastHeartbeat;
      status = heartbeatAge < 0 ? 'unknown' : heartbeatAge <= heartbeatIntervalMs * 2 ? 'online' : 'offline';
    }
  }
  return {
    status,
    device: {
      name: device.name || '',
      model: device.model || '',
      enabled: typeof device.enabled === 'boolean' ? device.enabled : null,
      deliveryMode: device.deliveryMode || '',
      lastHeartbeat: device.lastHeartbeat || null,
      heartbeatIntervalMinutes: Number.isFinite(Number(device.heartbeatIntervalMinutes))
        ? Number(device.heartbeatIntervalMinutes) : null,
      receiveSMSEnabled: typeof device.receiveSMSEnabled === 'boolean' ? device.receiveSMSEnabled : null,
      appVersionName: device.appVersionName || '',
      batteryInfo: device.batteryInfo ? {
        percentage: Number.isFinite(Number(device.batteryInfo.percentage)) ? Number(device.batteryInfo.percentage) : null,
        isCharging: typeof device.batteryInfo.isCharging === 'boolean' ? device.batteryInfo.isCharging : null
      } : null,
      networkInfo: device.networkInfo ? { networkType: device.networkInfo.networkType || '' } : null,
      simInfo: device.simInfo ? {
        sims: Array.isArray(device.simInfo.sims)
          ? device.simInfo.sims.map(sim => ({
            simSlotIndex: Number.isFinite(Number(sim.simSlotIndex)) ? Number(sim.simSlotIndex) : null,
            serviceState: sim.serviceState || ''
          }))
          : []
      } : null,
      powerInfo: device.powerInfo ? {
        isIgnoringBatteryOptimizations: typeof device.powerInfo.isIgnoringBatteryOptimizations === 'boolean'
          ? device.powerInfo.isIgnoringBatteryOptimizations : null,
        isDeviceIdleMode: typeof device.powerInfo.isDeviceIdleMode === 'boolean' ? device.powerInfo.isDeviceIdleMode : null,
        isPowerSaveMode: typeof device.powerInfo.isPowerSaveMode === 'boolean' ? device.powerInfo.isPowerSaveMode : null
      } : null
    }
  };
}

function verifyTextBeeSignature(rawBody, signatureHeader, secret) {
  if (!secret || !signatureHeader || !rawBody) return false;
  const parts = Object.fromEntries(signatureHeader.split(',').map(x => x.trim().split('=')));
  const timestamp = parts.t;
  const received = parts.v1;
  if (!timestamp || !received || !/^\d+$/.test(timestamp)) return false;
  if (Math.abs(Math.floor(Date.now() / 1000) - Number(timestamp)) > 300) return false;
  const expected = crypto.createHmac('sha256', secret).update(`${timestamp}.${rawBody}`).digest('hex');
  try {
    return crypto.timingSafeEqual(Buffer.from(expected, 'hex'), Buffer.from(received, 'hex'));
  } catch { return false; }
}

module.exports = { sendSms, queryGatewayStatus, verifyTextBeeSignature, getMode, isConfigured, getConfigurationError, SmsError };
