// HTTPS server. It picks no ciphers of its own: the system crypto policy decides.
const https = require('node:https');
const fs = require('node:fs');
const { constants } = require('node:crypto');

const [cert, key, port] = process.argv.slice(2);

const srv = https.createServer({
  cert: fs.readFileSync(cert),
  key: fs.readFileSync(key),
  // Node sets its own cipher list and ignores the system one. PROFILE=SYSTEM (RHEL's
  // OpenSSL) hands the choice back to the system policy for TLS 1.2 and TLS 1.3.
  ciphers: 'PROFILE=SYSTEM',
  minVersion: 'TLSv1.2',
  // OpenSSL encrypts session tickets with AES-256-CBC. A profile that denies CBC would
  // break every handshake, so use stateful resumption instead.
  secureOptions: constants.SSL_OP_NO_TICKET,
  // Without this, Node derives a session-ID context with SHA-1 at startup, and a profile
  // that denies SHA-1 stops the server before it listens.
  sessionIdContext: 'lexcipher-demo',
}, (req, res) => {
  const c = req.socket.getCipher();
  console.log(`[node-server] ${req.socket.remoteAddress} ${c.version} ${c.standardName}`);
  res.setHeader('Content-Type', 'text/plain');
  res.end(`Hello, world! (node server, ${c.version}, ${c.standardName})\n`);
});
srv.on('tlsClientError', (e) => console.log(`[node-server] handshake refused: ${e.code || e.message}`));
srv.listen(Number(port), () => console.log(`[node-server] listening on https://0.0.0.0:${port}`));
