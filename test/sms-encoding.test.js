const test = require('node:test');
const assert = require('node:assert/strict');
const { calculateSmsSegments } = require('../src/sms-encoding');

test('GSM-7 uses single-part and concatenated capacities', () => {
  assert.deepEqual(calculateSmsSegments('a'.repeat(160)), {
    encoding: 'GSM-7',
    units: 160,
    segments: 1
  });
  assert.equal(calculateSmsSegments('a'.repeat(161)).segments, 2);
  assert.equal(calculateSmsSegments('a'.repeat(306)).segments, 2);
  assert.equal(calculateSmsSegments('a'.repeat(307)).segments, 3);
});

test('GSM-7 extension characters consume two septets', () => {
  assert.deepEqual(calculateSmsSegments('^'.repeat(80)), {
    encoding: 'GSM-7',
    units: 160,
    segments: 1
  });
  assert.equal(calculateSmsSegments('^'.repeat(81)).segments, 2);
});

test('UCS-2 counts UTF-16 units, including surrogate pairs', () => {
  assert.deepEqual(calculateSmsSegments('é'), {
    encoding: 'GSM-7',
    units: 1,
    segments: 1
  });
  assert.deepEqual(calculateSmsSegments('界'.repeat(70)), {
    encoding: 'UCS-2',
    units: 70,
    segments: 1
  });
  assert.equal(calculateSmsSegments('界'.repeat(71)).segments, 2);
  assert.deepEqual(calculateSmsSegments('😀'), {
    encoding: 'UCS-2',
    units: 2,
    segments: 1
  });
});

test('empty content has zero segments', () => {
  assert.equal(calculateSmsSegments('').segments, 0);
});
