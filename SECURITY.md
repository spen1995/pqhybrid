# Security policy

PQHybrid is **experimental research software** and has not been independently
audited. Do not rely on it as the only protection for anything that matters.

## Supported versions

| Version | Supported |
|---|---|
| 3.1.x | Yes |
| < 3.1 | No (never publicly released) |

Only the latest release receives fixes.

## Reporting a vulnerability

Please report suspected vulnerabilities **privately** through GitHub:

**[Report a vulnerability](https://github.com/spen1995/pqhybrid/security/advisories/new)**
(Security tab → "Report a vulnerability").

Please do not open a public issue for security problems.

Useful to include:

- the affected version (`pqhybrid.py --version`) and how you installed the dependencies;
- what the problem is and what an attacker gains (e.g. decryption, forgery, crash, data loss);
- steps or a minimal file/script that reproduces it. For crafted inputs, generate
  throwaway identities; **never send real secret keys, passphrases or personal data**;
- whether you have shared it with anyone else.

This is a one-person project. Reports will be read and handled as time allows;
no response time is guaranteed. Please allow a reasonable period for a fix before
public disclosure, and coordinate disclosure through the advisory thread.

## Scope

In scope: the code in this repository: the file format, parsing, key handling,
key derivation, signature and encryption composition, file output handling,
build and test tooling.

Out of scope here (please report upstream): vulnerabilities in liboqs,
libmceliece, libsodium/PyNaCl, `cryptography`/OpenSSL, argon2-cffi or Python.
If an upstream issue affects PQHybrid's security, a report here is still welcome.

Known limitations that are documented in `THREAT_MODEL.md` (e.g. no forward
secrecy, unencrypted header metadata) are not vulnerabilities by themselves.
