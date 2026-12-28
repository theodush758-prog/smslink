(function exposeSmsEncoding(root, factory) {
  const api = factory();
  if (typeof module === 'object' && module.exports) module.exports = api;
  else root.familySmsEncoding = api;
})(typeof globalThis === 'undefined' ? this : globalThis, function createSmsEncoding() {
  const GSM7_BASIC = new Set(Array.from(
    '@£$¥èéùìòÇ\nØø\rÅåΔ_ΦΓΛΩΠΨΣΘΞÆæßÉ !"#¤%&\'()*+,-./0123456789:;<=>?¡ABCDEFGHIJKLMNOPQRSTUVWXYZÄÖÑÜ§¿abcdefghijklmnopqrstuvwxyzäöñüà'
  ));
  const GSM7_EXTENSION = new Set(Array.from('\f^{}\\[~]|€'));

  function calculateSmsSegments(message) {
    let septets = 0;
    let gsm7 = true;
    let utf16Units = 0;
    for (const character of String(message)) {
      utf16Units += character.length;
      if (GSM7_BASIC.has(character)) septets += 1;
      else if (GSM7_EXTENSION.has(character)) septets += 2;
      else gsm7 = false;
    }

    if (gsm7) {
      return {
        encoding: 'GSM-7',
        units: septets,
        segments: septets === 0 ? 0 : septets <= 160 ? 1 : Math.ceil(septets / 153)
      };
    }
    return {
      encoding: 'UCS-2',
      units: utf16Units,
      segments: utf16Units === 0 ? 0 : utf16Units <= 70 ? 1 : Math.ceil(utf16Units / 67)
    };
  }
  return { calculateSmsSegments };
});
