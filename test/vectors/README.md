# Published test vectors

Unmodified copies of the test vectors of the implementations this project checks itself
against. They are third-party data under the MIT licence (`LICENSE-solana-xmss`).
`SHA256SUMS` lists their checksums; `scripts/test_native.sh` verifies them before use.

| Directory | From | At |
|---|---|---|
| `solana-xmss-0.1.0/` | `solana-xmss` 0.1.0, `tests/` | crates.io release |
| `solana-xmss-pr1/` | `blueshift-gg/solana-xmss` pull request #1, `tests/` | commit `f0cf56dd628e77d289040dd822f34d5fdf0b0ffd` |
| `solana-xmss-pr2/` | `blueshift-gg/solana-xmss` pull request #2, `tests/anza-239.json` | commit `157bd30a9c3ade66997a279d25ce1c9c0a9b6b95` |

`hash-sig.json` in the first two holds signatures from an independent implementation
(`b-wagn/hash-sig`). `anza-239.json` holds signatures made by the draft code of
`anza-xyz/cryptography` pull request #239.

Both pull requests were open when these copies were taken (2026-12-18).
