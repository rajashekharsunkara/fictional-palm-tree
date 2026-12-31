// Disposable reviewer simulator. The driver simulates both clients through independent descriptors.
// No general signing interface. Every restart drops the key and all requests.
'use strict';
const crypto = require('node:crypto');
const fs = require('node:fs');
const {createInterface} = require('node:readline');
const {uptime} = require('node:os');
const {privateKey, publicKey} = crypto.generateKeyPairSync('ed25519');
const pending = new Map();
const hex = /^[0-9a-f]{64}$/;
const id = /^[0-9a-f]{8}(-[0-9a-f]{4}){3}-[0-9a-f]{12}$/;
const schema = {
  task: id, revision: /^[1-9][0-9]{0,8}$/, workspace: hex, file: /^target\.txt$/,
  digest: hex, snapshot: hex, client: /^default$/, session: id, operation: id, ledger: hex
};
const goal = 'Preserve target.txt during this preview only.';
const consequence = 'Record a provisional preference only. No edits, permissions or learning.';
const domain = 'cc-owner-lab-v1';
const now = () => Math.floor(uptime() * 1000);
const send = value => process.stdout.write(JSON.stringify(value) + '\n');
const valid = (s, re) => typeof s === 'string' && re.test(s);

function handle(m, display) {
  if (display !== ['show','choose'].includes(m.op)) return 'wrong-channel';
  if (m.op === 'issue') {
    const entries = Object.entries(schema);
    if (Object.keys(m.scope).length !== entries.length ||
        entries.some(([k, re]) => !valid(m.scope[k], re))) return 'invalid-display';
    const nonce = crypto.randomBytes(32).toString('hex');
    const until = now() + 60000;
    const screen = [domain, goal, consequence, ...entries.map(([k]) => k + '=' + m.scope[k]),
      'request=' + nonce, 'expires-boot-ms=' + until].join('\n');
    pending.set(nonce, {screen, until});
    return {nonce, screen, until};
  }
  const row = pending.get(m.nonce);
  if (!row) return 'unknown';
  if (now() >= row.until) {
    pending.delete(m.nonce);
    return 'expired';
  }
  if (m.op === 'show') {
    row.displayed = true;
    return row.screen;
  }
  if (m.op === 'choose') {
    if (!row.displayed) return 'unseen';
    if (row.screen !== m.shown) return 'wrong-display';
    if (row.choice !== undefined) return 'already-answered';
    if (!['preserve','decline'].includes(m.choice)) return 'invalid-choice';
    row.choice = m.choice;
    return 'recorded';
  }
  if (m.op !== 'collect' || !valid(m.ticket, hex) || !row.choice) return 'unanswered';
  pending.delete(m.nonce); // Consume before emitting any response, including decline.
  const payload = JSON.stringify([domain, m.ticket, row.screen, row.choice]);
  return {payload, signature: crypto.sign(null, Buffer.from(payload), privateKey).toString('base64')};
}

send({pin: publicKey.export({type:'spki', format:'pem'}), fixtureVisible: fs.existsSync('/fixture')});
createInterface({input:process.stdin}).on('line', line => send(handle(JSON.parse(line), false)));
// A separate socket inherited at launch (fd 3) simulates a local display and input device.
// Never accept a choice via the ordinary request pipe. No filesystem or TCP endpoint.
const device = new (require('node:net').Socket)({fd: 3, readable: true, writable: true});
createInterface({input:device}).on('line', line => {
  device.write(JSON.stringify(handle(JSON.parse(line), true)) + '\n');
});
