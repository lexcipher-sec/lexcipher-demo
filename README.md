# lexcipher-demo

Python and Node.js HTTPS servers and clients on a machine where [lexcipher-openssl](https://github.com/lexcipher-sec/lexcipher-openssl) enforces an NCS-1 profile, MODERATE (128-bit) or ADVANCED (256-bit). Weak clients and weak servers on a second "machine" without the policy try to get in.

The apps pick **no** algorithms of their own. The system policy decides.

The profiles in [`profiles/`](profiles/) are the ones documented, algorithm by algorithm, at <https://lexcipher-sec.github.io/docs/profiles/>.

## Run it

```sh
git clone https://github.com/lexcipher-sec/lexcipher-demo && cd lexcipher-demo
podman build -t lexcipher-demo .        # or docker; builds lexcipher-openssl from source
podman run --rm lexcipher-demo bash -c 'scripts/apply-profile.sh ncs-moderate && scripts/test.sh ncs-moderate'
podman run --rm lexcipher-demo bash -c 'scripts/apply-profile.sh ncs-advanced && scripts/test.sh ncs-advanced'
```

To try things by hand, open a shell in one container and join it from more terminals:

```sh
podman run -it --rm --name demo lexcipher-demo bash      # terminal 1
podman exec -it demo bash                                # terminal 2, 3, ...
```

### What the image build does

The [`Containerfile`](Containerfile) has two stages.

1. **Build** (AlmaLinux 10, Rust):
   - clones lexcipher-openssl (`--build-arg LEXCIPHER_REF=<branch|tag|commit>`, default `v0.4.0`);
   - makes a throwaway P-384 **demo signing key**;
   - builds `lexcipherctl`, prints the key's trust anchor with `lexcipherctl anchor`, and builds the provider with `LEXCIPHER_TRUST_ANCHORS` pointing at it. The provider loads only policies signed by a key compiled into it.
2. **Runtime** (AlmaLinux 10, OpenSSL 3.5):
   - installs Python 3, `python3-pyOpenSSL`, Node.js, `openssl` and `nmap`;
   - copies `lexcipherctl` to `/usr/bin`, the provider to `/usr/lib64/ossl-modules/lexcipher.so`, and the demo key to `/etc/lexcipher/`;
   - runs [`scripts/certs.sh`](scripts/certs.sh): a P-384 CA, a P-521 server certificate, and two weak "rogue" certificates (RSA-2048, and one signed with SHA-1).

No profile is installed at build time. The container starts as a normal EL10 machine.

### What installing a profile does

[`scripts/apply-profile.sh <profile>`](scripts/apply-profile.sh) runs three commands:

```sh
lexcipherctl build profiles/ncs-moderate.yaml --out /tmp/ncs-moderate.bin \
  --sign-key /etc/lexcipher/demo-signing.pem          # compile the YAML and sign it
lexcipherctl apply profiles/ncs-moderate.yaml --policy /tmp/ncs-moderate.bin
lexcipherctl status
```

`apply`:
- installs the signed `policy.bin`;
- adds an `openssl.d` drop-in, so every program that uses the system OpenSSL loads the lexcipher provider;
- writes a crypto-policies module and runs `update-crypto-policies`, so TLS versions, suites and groups follow the profile;
- runs a smoke test, then `status` shows what is active.

From then on, Python, Node.js, `curl` and `openssl` all go through the policy, with no change to their code beyond the few listed [below](#what-the-apps-had-to-change-and-why).

The image signs the profile with a throwaway **demo** key, created at build time; its public half is compiled into that image's provider. Never use this image or key in production.

| Path | What |
|---|---|
| `python/server.py`, `node/server.js` | HTTPS servers; they log each handshake, and each refused one with its reason |
| `python/client.py` | client on Python's `ssl` module (and so `requests`, `httpx`, `aiohttp`) |
| `python/client_pyopenssl.py` | the same client on pyOpenSSL (refused on ADVANCED, see below) |
| `node/client.js` | Node client |
| `scripts/attack.sh` | a client with **no** policy that offers only something weak |
| `scripts/rogue-server.sh` | a server with **no** policy that offers only something weak |
| `scripts/test.sh` | every scenario, checked against the expected result |

## What happens

### Install the profile

![apply](screenshots/ncs-moderate-1-apply.png)

### Server and client

The server window shows its log; the client prints what TLS negotiated.

![connect MODERATE](screenshots/ncs-moderate-2-connect.png)
![connect ADVANCED](screenshots/ncs-advanced-2-connect.png)

### Weak clients are refused

`attack.sh` runs without the policy, so it can offer TLS 1.0, CBC suites, ChaCha20 or SHA-1 signatures. The protected server refuses each one, and its log says why.

![attacks MODERATE](screenshots/ncs-moderate-3-attacks.png)

ADVANCED also refuses what MODERATE accepts: 128-bit suites and P-256.

![128-bit on ADVANCED](screenshots/ncs-advanced-3b-128bit.png)

### Weak servers are refused

Our client, under the policy, connects to a weak server that has no policy.

| Server | MODERATE | ADVANCED |
|---|---|---|
| certificate signed with SHA-1 | refused | refused |
| RSA-2048 key | **accepted**: MODERATE sets RSA verification to `audit` (reported to the audit socket, not blocked), because public CAs still use RSA-2048 | refused |
| CBC suites only | refused | refused |
| TLS 1.1 only | refused | refused |

![rogue SHA-1](screenshots/ncs-moderate-4-rogue-sha1-cert.png)
![rogue RSA-2048 MODERATE](screenshots/ncs-moderate-4-rogue-rsa2048.png)
![rogue RSA-2048 ADVANCED](screenshots/ncs-advanced-4-rogue-rsa2048.png)

### What a scanner sees

![scan MODERATE](screenshots/ncs-moderate-6-scan.png)
![scan ADVANCED](screenshots/ncs-advanced-6-scan.png)

### Every scenario

![tests MODERATE](screenshots/ncs-moderate-7-tests.png)
![tests ADVANCED](screenshots/ncs-advanced-7-tests.png)

## What the apps had to change, and why

These are real findings from building this demo. Each one applies to any app under a strict profile, not just to this demo.

**Disable TLS session tickets (Python and Node servers).** OpenSSL encrypts session tickets with AES-256-CBC. A profile that denies CBC breaks every handshake. Set `ssl.OP_NO_TICKET` (Python) or `secureOptions: SSL_OP_NO_TICKET` (Node). TLS 1.3 then uses stateful resumption, so resumption still works.

**Node ignores the system cipher list.** Node sets its own list, so it accepted CBC and ChaCha20 suites the profile does not allow. Pass `ciphers: 'PROFILE=SYSTEM'` (RHEL's OpenSSL) to both servers and clients, and the system policy decides again.

**Node hashes with SHA-1 at server start.** Without `sessionIdContext`, `https.createServer` derives one with SHA-1. A profile that denies SHA-1 stops the server before it listens.

**Python's `ssl` module cannot check certificates on ADVANCED.** CPython hashes every peer certificate's public key with **SHA-256**, to compare it with its list of distrusted keys. NCS-1 ADVANCED does not accept SHA-256, so that hash fails and *every* certificate check fails with "unspecified certificate verification error". The cause is runtime code, not the profile. On ADVANCED:
- Python **servers** work. A plain HTTPS server checks no certificate.
- Python **clients** on the `ssl` module fail on ADVANCED. There is currently **no Python client that connects on ADVANCED with the policy fully enforced**.
- pyOpenSSL is **not** a fix, and on lexcipher-openssl 0.4.0 it is refused too. pyOpenSSL is built on pyca/cryptography, which loads OpenSSL's `default` provider when it is imported. Before 0.4.0, a digest the profile denies (SHA-256 on ADVANCED) then came from `default`, so the client connected **outside the policy**. Since 0.4.0, lexcipher serves denied digests itself and refuses them at use, so `default` no longer fills in and the handshake fails. Both were checked with this demo, at the commit before lexcipher-openssl #54 and at v0.4.0. With lexcipher-guard on, the `default` load is refused and the import fails ([lexcipher-openssl #51](https://github.com/lexcipher-sec/lexcipher-openssl/issues/51)). The pip wheels of pyOpenSSL and cryptography bundle their own OpenSSL, which no system policy reaches at all.

![Python ssl vs pyOpenSSL on ADVANCED](screenshots/ncs-advanced-5-python-ssl.png)

The screenshots for this section, the ADVANCED connection and the ADVANCED test run were taken before 0.4.0. They show pyOpenSSL connecting and label it as the ADVANCED fix; that label is wrong, for the reason above. `scripts/test.sh` now expects both Python clients to be refused on ADVANCED, and checks the rogue servers with `openssl s_client`.

**On EL, crypto-policies widens TLS 1.2/1.3 lists.** It works on cipher × key-exchange combinations, so the MODERATE server also offers `AES_256_CCM` and `TLS_AES_128_CCM_SHA256`. Both are strong, but neither is in the profile's list. Tracked in [lexcipher-openssl #68](https://github.com/lexcipher-sec/lexcipher-openssl/issues/68).

## Compatibility on ADVANCED

| Stack | Result |
|---|---|
| `openssl s_client` (tested) | works |
| Python server, `ssl` module (tested) | works |
| Python client, `ssl` module (tested), and `requests` / `httpx` / `aiohttp` on it | fails (SHA-256 distrust-list hash) |
| Python client on pyOpenSSL (system package, tested) | refused on lexcipher-openssl 0.4.0. Before 0.4.0 it connected only because pyca/cryptography activates `default` ([#51](https://github.com/lexcipher-sec/lexcipher-openssl/issues/51)) |
| Java 21 with the [lexcipher-java](https://github.com/lexcipher-sec/lexcipher-java) agent | needs lexcipher-java 0.1.0-alpha.6 or later (reads policy format v4, which lexcipher-openssl 0.4.0 writes); not re-run in this demo |
| `curl`, nginx, Node.js | not tested on ADVANCED in this demo |
