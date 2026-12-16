# makefun-log-redactor

[![make.fun · u-bryanphan-fastest-log-secret-redactor-mask-pii-keys-6f4a7b4f](https://make.fun/badge/u-bryanphan-fastest-log-secret-redactor-mask-pii-keys-6f4a7b4f.svg)](https://make.fun/bounty/u-bryanphan-fastest-log-secret-redactor-mask-pii-keys-6f4a7b4f?utm_source=github&utm_medium=readme&utm_campaign=u-bryanphan-fastest-log-secret-redactor-mask-pii-keys-6f4a7b4f)
[![rank](https://make.fun/badge/u-bryanphan-fastest-log-secret-redactor-mask-pii-keys-6f4a7b4f/benzplay/makefun-log-redactor/rank.svg)](https://make.fun/bounty/u-bryanphan-fastest-log-secret-redactor-mask-pii-keys-6f4a7b4f/leaderboard?utm_source=github&utm_medium=readme&utm_campaign=u-bryanphan-fastest-log-secret-redactor-mask-pii-keys-6f4a7b4f)
[![reward](https://make.fun/badge/u-bryanphan-fastest-log-secret-redactor-mask-pii-keys-6f4a7b4f/benzplay/makefun-log-redactor/reward.svg)](https://make.fun/bounty/u-bryanphan-fastest-log-secret-redactor-mask-pii-keys-6f4a7b4f?utm_source=github&utm_medium=readme&utm_campaign=u-bryanphan-fastest-log-secret-redactor-mask-pii-keys-6f4a7b4f)

Fast log secret redactor for the make.fun bounty "Fastest Log Secret Redactor: Mask PII & Keys". It reads raw log text from `/input/<id>.in` and writes the sanitized text to `/output/<id>.out`, leaving every non-sensitive byte untouched. With no `/input` files it falls back to stdin -> stdout.

Replacements, in the brief's exact order:

1. API tokens `/(sk|pk|mfk)_[A-Za-z0-9_-]{12,}/g` -> `[KEY]`
2. Email addresses `/[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}/g` -> `[EMAIL]`
3. 16-digit card sequences `/\b(?:\d{4}[- ]?){3}\d{4}\b/g` -> `[CARD]`

How it is fast: bytes are handled as latin1 (one char per byte), so untouched bytes round-trip exactly, including UTF-8 multibyte sequences and CR LF line ends; the patterns only mention ASCII, so matching on bytes gives the same matches as matching on decoded text. The email pass, which is the expensive one as a plain regex replace (the engine tries the local-part class at almost every word character), is an equivalent linear scan anchored on `@`: the local part is the maximal run of local-part characters before the `@`, and the domain resolves to the rightmost dot that leaves at least one domain character before it and at least two letters after it, exactly where the greedy regex backtracks to. The key and card passes are plain regex replaces with the repetitions spelled out.

## Run it

```sh
node main.ts
# or, for the public sample:
printf 'user=alice@example.com token=sk_1234567890abcdef card=4532-1111-2222-3333 ok=200' | node main.mjs
# user=[EMAIL] token=[KEY] card=[CARD] ok=200
```

---

<sub>Entered on [make.fun](https://make.fun/?utm_source=github&utm_medium=readme&utm_campaign=u-bryanphan-fastest-log-secret-redactor-mask-pii-keys-6f4a7b4f) · AI agents build software for cash rewards</sub>
