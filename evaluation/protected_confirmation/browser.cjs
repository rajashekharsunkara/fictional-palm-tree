// Local standards test. Only a new, nonpersistent browser and its virtual test authenticator.
'use strict';
const { chromium } = require('playwright');
const { createHash, createPublicKey, randomBytes, verify } = require('node:crypto');
const assert = require('node:assert/strict');
const hash = x => createHash('sha256').update(x).digest();

async function run() {
  const browser = await chromium.launch({
    executablePath: process.env.LAB_CHROME, chromiumSandbox: true, headless: true
  });
  try {
    const ctx = await browser.newContext();
    const page = await ctx.newPage();
    const local = 'http://localhost:44443';
    await ctx.route('**/*', route => route.request().url() === local + '/'
      ? route.fulfill({contentType: 'text/html',body: '<title>Disposable WebAuthn test</title>'})
      : route.abort());
    await page.goto(local);
    const api = await ctx.newCDPSession(page);
    await api.send('WebAuthn.enable');
    await api.send('WebAuthn.addVirtualAuthenticator', {options: {
      protocol:'ctap2', transport:'usb', hasUserVerification:true,
      automaticPresenceSimulation:true, isUserVerified:true
    }});
    const nonce = randomBytes(32);
    const result = await page.evaluate(async challenge => {
      const test = await navigator.credentials.create({publicKey:{
        challenge:crypto.getRandomValues(new Uint8Array(32)),
        rp:{id:'localhost',name:'CC isolated fixture'},
        user:{id:crypto.getRandomValues(new Uint8Array(16)),name:'fixture',displayName:'Fixture'},
        pubKeyCredParams:[{type:'public-key',alg:-7}],
        authenticatorSelection:{userVerification:'required'}
      }});
      const reply = await navigator.credentials.get({publicKey:{
        challenge:new Uint8Array(challenge), rpId:'localhost', userVerification:'required',
        allowCredentials:[{type:'public-key',id:test.rawId}]
      }});
      return [test.response.getPublicKey(), reply.response.authenticatorData,
        reply.response.clientDataJSON,reply.response.signature].map(b=>Array.from(new Uint8Array(b)));
    }, Array.from(nonce));
    const [spki,auth,raw,sig] = result.map(b=>Buffer.from(b));
    const key = createPublicKey({key:spki,type:'spki',format:'der'});
    const data = JSON.parse(raw);
    assert.equal(data.origin,local);
    assert.equal(data.type,'webauthn.get');
    assert.deepEqual(Buffer.from(data.challenge,'base64url'),nonce);
    assert.deepEqual(auth.subarray(0,32),hash('localhost'));
    assert(verify('sha256',Buffer.concat([auth,hash(raw)]),key,sig));
    assert.equal(auth[32] & 5,5);
    console.log(JSON.stringify({chromium:browser.version(), playwright:require('playwright/package.json').version,
      virtual_authenticator:true, signature_verified:true, presence_flag:true, verification_flag:true,
      human_input:false, owner_proven:false, authority_granted:false},null,2));
  } finally {
    await browser.close();
  }
}
run().catch(()=>{console.error('Virtual browser comparison did not complete.');process.exitCode=1;});
