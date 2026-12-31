// Offline Ed25519 helper using Node's built-in crypto module.
// Reads a single JSON command from stdin so private keys never appear in argv.
"use strict";

const crypto = require("crypto");
const fs = require("fs");

function main() {
  const input = JSON.parse(fs.readFileSync(0, "utf8"));
  if (input.op === "keygen") {
    const { publicKey, privateKey } = crypto.generateKeyPairSync("ed25519");
    const pubPem = publicKey.export({ type: "spki", format: "pem" });
    const privPem = privateKey.export({ type: "pkcs8", format: "pem" });
    const pubHash = crypto.createHash("sha256").update(pubPem).digest("hex");
    process.stdout.write(JSON.stringify({ public_pem: pubPem, private_pem: privPem, pub_sha256: pubHash }) + "\n");
    return;
  }
  if (input.op === "sign") {
    const data = Buffer.from(input.data_b64, "base64");
    const key = crypto.createPrivateKey(input.private_pem);
    const sig = crypto.sign(null, data, key);
    process.stdout.write(JSON.stringify({ signature_hex: sig.toString("hex") }) + "\n");
    return;
  }
  if (input.op === "verify") {
    try {
      const data = Buffer.from(input.data_b64, "base64");
      const key = crypto.createPublicKey(input.public_pem);
      const sig = Buffer.from(input.signature_hex, "hex");
      const ok = crypto.verify(null, data, key, sig);
      process.stdout.write(JSON.stringify({ ok }) + "\n");
    } catch (_err) {
      process.stdout.write(JSON.stringify({ ok: false }) + "\n");
    }
    return;
  }
  process.stderr.write("unknown op\n");
  process.exit(2);
}

main();
