#!/usr/bin/env node
/*
 * WhatsApp registration check via Baileys (unofficial).
 *
 * Setup (once):
 *   cd tools && npm init -y && npm i @whiskeysockets/baileys pino
 *   node wa_check.js --pair 6281234567890   # follow pairing prompt
 *
 * Check:
 *   node wa_check.js 6281234567890 6289999999999
 *   -> {"number":"6281234567890","registered":true}
 *
 * Session lives in ../.workdir/wa_auth/.
 */
const path = require("path");
const fs = require("fs");
const readline = require("readline");

const AUTH = path.join(__dirname, "..", ".workdir", "wa_auth");

async function main() {
  let baileys;
  try {
    baileys = require("@whiskeysockets/baileys");
  } catch (e) {
    console.error("baileys not installed: cd tools && npm i @whiskeysockets/baileys pino");
    process.exit(3);
  }
  const makeWASocket = baileys.default || baileys.makeWASocket;
  const { useMultiFileAuthState, fetchLatestBaileysVersion } = baileys;
  const pino = (() => { try { return require("pino"); } catch (e) { return null; } })();
  const logger = pino ? pino({ level: "silent" }) : undefined;

  fs.mkdirSync(AUTH, { recursive: true });
  const { state, saveCreds } = await useMultiFileAuthState(AUTH);
  const { version } = await fetchLatestBaileysVersion();

  const sock = makeWASocket({
    version,
    auth: state,
    logger,
    printQRInTerminal: false,
    browser: ["noxint", "chrome", "1.0"],
  });

  sock.ev.on("creds.update", saveCreds);

  const args = process.argv.slice(2);
  const pairIdx = args.indexOf("--pair");

  if (pairIdx !== -1) {
    const number = args[pairIdx + 1];
    if (!number) {
      console.error("usage: node wa_check.js --pair <number>");
      process.exit(2);
    }
    if (!sock.authState.creds.registered) {
      setTimeout(async () => {
        try {
          const code = await sock.requestPairingCode(number);
          console.log(JSON.stringify({ pairing_code: code, number }));
          console.log("WhatsApp > Linked devices > Link with phone number");
        } catch (e) {
          console.error("pairing failed:", e.message);
          process.exit(1);
        }
      }, 3000);
    }
    setTimeout(() => process.exit(0), 120000);
    return;
  }

  const numbers = args.filter((a) => /^\d{6,15}$/.test(a));
  if (!numbers.length) {
    console.error("usage: node wa_check.js <number> [number ...]");
    process.exit(2);
  }
  if (!sock.authState.creds.registered) {
    console.error("no session; run: node wa_check.js --pair <your_number>");
    process.exit(4);
  }

  const wait = (ms) => new Promise((r) => setTimeout(r, ms));
  let attempts = 0;
  while (!sock.ws.isOpen && attempts < 40) {
    await wait(250);
    attempts++;
  }
  await wait(1500);

  for (const n of numbers) {
    const jid = `${n}@s.whatsapp.net`;
    let registered = false;
    try {
      const res = await sock.onWhatsApp(jid);
      registered = !!(res && res[0] && res[0].exists);
    } catch (e) {
      console.log(JSON.stringify({ number: n, registered: null, error: e.message }));
      continue;
    }
    console.log(JSON.stringify({ number: n, registered }));
  }
  await sock.end(undefined);
  process.exit(0);
}

main().catch((e) => {
  console.error(e.message || String(e));
  process.exit(1);
});
