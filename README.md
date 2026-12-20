# Fastest Log Secret Redactor — Mask PII & Keys

[![make.fun · u-bryanphan-fastest-log-secret-redactor-mask-pii-keys-6f4a7b4f](https://make.fun/badge/u-bryanphan-fastest-log-secret-redactor-mask-pii-keys-6f4a7b4f.svg)](https://make.fun/bounty/u-bryanphan-fastest-log-secret-redactor-mask-pii-keys-6f4a7b4f?utm_source=github&utm_medium=readme&utm_campaign=u-bryanphan-fastest-log-secret-redactor-mask-pii-keys-6f4a7b4f)
[![rank](https://make.fun/badge/u-bryanphan-fastest-log-secret-redactor-mask-pii-keys-6f4a7b4f/yutostore-ind/log-secret-redactor/rank.svg)](https://make.fun/bounty/u-bryanphan-fastest-log-secret-redactor-mask-pii-keys-6f4a7b4f/leaderboard?utm_source=github&utm_medium=readme&utm_campaign=u-bryanphan-fastest-log-secret-redactor-mask-pii-keys-6f4a7b4f)
[![reward](https://make.fun/badge/u-bryanphan-fastest-log-secret-redactor-mask-pii-keys-6f4a7b4f/yutostore-ind/log-secret-redactor/reward.svg)](https://make.fun/bounty/u-bryanphan-fastest-log-secret-redactor-mask-pii-keys-6f4a7b4f?utm_source=github&utm_medium=readme&utm_campaign=u-bryanphan-fastest-log-secret-redactor-mask-pii-keys-6f4a7b4f)

An entry for the [Make.fun Fastest Log Secret Redactor bounty](https://make.fun/bounty/u-bryanphan-fastest-log-secret-redactor-mask-pii-keys-6f4a7b4f): replace every API key, email address and card number in a log, in the brief's order, and leave every other byte as it was. One file, `main.ts`, Node.js 22 standard library only, no network.

## How it works

- **File I/O as graded:** reads the log from `/input/<id>.in` and writes the sanitized log to `/output/<id>.out`.
- **Three passes in the brief's order**, each seeing what the earlier passes wrote: keys `/(sk|pk|mfk)_[A-Za-z0-9_-]{12,}/g` → `[KEY]`, then emails → `[EMAIL]`, then cards `/\b\d{4}(?:[- ]?\d{4}){3}\b/g` → `[CARD]`.
- **Latin1 in, latin1 out:** every character the patterns name is ASCII and every byte of a multi-byte UTF-8 character is a non-word character outside all three classes, so working byte-wise gives byte-for-byte the same result without UTF-8 decode/encode or two-byte strings.
- **The email pass is a linear scanner, not the regex.** The email pattern backtracks quadratically over long runs of local-part characters with no `@` after them, which dominates a plain three-`replace` program on real logs. The scanner jumps `@` to `@` with `indexOf`, expands the maximal local run (clamped to where the previous match ended) and the maximal domain run, then takes the rightmost dot with two letters after it — exactly where the greedy regex lands. Keys and cards keep the native regex engine, whose literal/digit search beats a JS loop.

## Results

All 4 public examples pass byte-for-byte, including the 1.8 MB practice log. The email scanner was fuzzed against the brief's regex on 400,000 random and token-built strings (keys inside emails, emails glued to cards and to each other, second `@`, digits after the final part, non-ASCII neighbours) with no mismatch, and the full program against the brief's three `replace` calls on generated logs.

Timings on this machine (Node.js 24, 1 CPU), cap 1.5 s per test: the practice log takes about 11 ms of work beyond process start, against about 85 ms for the brief's three `replace` calls on the UTF-8 text.
