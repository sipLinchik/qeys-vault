# Security policy

Qeys Vault holds user funds. Please report vulnerabilities **privately**, not in public issues:

- GitHub: **Security → Report a vulnerability** on this repository (private advisory, only the maintainers see it).

Include the affected instruction or file, a reproduction (a LiteSVM test from `tests/` is ideal), and the impact.
We confirm receipt and keep you updated until a fix is deployed; please give us reasonable time before disclosure.

Scope: the on-chain program (`src/`, `vendor/`), the client SDK (`sdk/`), and the verified build of the mainnet program
`Gj514mJKdqSgdP1QwC47r9gLtmKLhX8d63h8i2zN3vLy`. The program is in **beta and not externally audited**; the internal
security review is in [`docs/PROGRAM.md`](docs/PROGRAM.md#internal-security-review).
