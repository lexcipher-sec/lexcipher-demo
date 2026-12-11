// HTTPS client: connect, print what TLS negotiated, or why the connection was refused.
const https = require('node:https');
const fs = require('node:fs');

const [host, port, ca] = process.argv.slice(2);

// Node sets its own cipher list and ignores the system one. PROFILE=SYSTEM (RHEL's OpenSSL)
// hands the choice back to the system policy.
const opts = { host, port: Number(port), ca: fs.readFileSync(ca), ciphers: 'PROFILE=SYSTEM', timeout: 5000 };
const req = https.get(opts, (res) => {
  const c = res.socket.getCipher();
  const cert = res.socket.getPeerCertificate();
  let body = '';
  res.on('data', (d) => { body += d; });
  res.on('end', () => {
    body = (body.trim().split('\n')[0] || '').slice(0, 100);
    console.log(`OK       ${c.version}  ${c.standardName}`);
    console.log(`         server cert: CN=${cert.subject.CN}`);
    console.log(`         response:    ${body}`);
  });
});
req.on('error', (e) => {
  console.log(`REFUSED  ${e.code || ''} ${e.message}`);
  process.exitCode = 1;
});
