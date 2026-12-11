# Contributing

Thanks for looking. PQHybrid is a one-person experimental project, and its main
goal now is **assurance, not features**. Reviews, test cases, bug reports and
clarifications are the most valuable contributions.

## Licence

PQHybrid is licensed under GPL-3.0-only. By submitting a contribution you agree
that it is licensed under the same terms. New source files should start with:

```
# SPDX-License-Identifier: GPL-3.0-only
```

Do not submit code you don't have the right to license this way.

## Before opening a pull request

1. **Explain why.** Describe the problem first, especially for architectural changes.
2. **Run the tests:**
   ```
   .venv/bin/python test_pqhybrid.py
   .venv/bin/python test_kat.py --all
   .venv/bin/python test_mceliece_interop.py   # if libmceliece is installed
   .venv/bin/python fuzz_decrypt.py --seconds 120
   ```
3. **Add regression tests.** A bug fix includes a test that fails without the fix.
   New rejection paths should assert the *specific* error, not just a non-zero exit.
4. **Keep the code small.** Less code is less attack surface. Removing code is welcome;
   new dependencies need a strong reason.

## Changes that need extra scrutiny

Open an issue to discuss before writing code for any of these:

- adding, removing or replacing a cryptographic primitive;
- anything that changes the file format, key derivation, signature coverage or
  identity format. These require a format version bump, an update to `PROTOCOL.md`,
  and tests for both acceptance and rejection;
- changes to parsing, length limits or the order of checks during decryption;
- changes to pinned dependency versions (`requirements.lock`, `build_deps.sh`).
  Changing liboqs requires the known-answer tests to pass against the new version.

Mark such pull requests clearly as **protocol-affecting**.

## Never commit

Secret keys (`identity.sec`), passphrases, PSK files, real encrypted personal data,
credentials or tokens. Use throwaway identities generated for the test.

## Security issues

Report vulnerabilities privately; see `SECURITY.md`. Don't open public issues for them.
