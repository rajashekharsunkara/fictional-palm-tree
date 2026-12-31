// A fresh process per collection. Trust the driver's original pin and screen only.
'use strict';
const crypto = require('node:crypto');
const {createInterface} = require('node:readline');
const ticket = crypto.randomBytes(32).toString('hex');
console.log(ticket);
function check({pin, screen, receipt}) {
  const {payload, signature} = receipt;
  if (typeof payload !== 'string' || typeof signature !== 'string') return 'invalid';
  if (!crypto.verify(null, Buffer.from(payload), pin, Buffer.from(signature,'base64'))) return 'invalid';
  const [domain, challenge, shown, choice] = JSON.parse(payload);
  if (domain !== 'cc-owner-lab-v1' || shown !== screen) return 'wrong-request';
  if (challenge !== ticket) return 'replayed';
  if (choice === 'decline') return 'declined';
  return choice === 'preserve' ? 'provisional' : 'invalid';
}
createInterface({input:process.stdin}).once('line', line => console.log(check(JSON.parse(line))));
