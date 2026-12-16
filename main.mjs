// Fastest Log Secret Redactor: Mask PII & Keys (make.fun)
//
// Reads raw log text from /input/<id>.in and writes the sanitized text to
// /output/<id>.out. With no /input files it falls back to stdin -> stdout
// (the listing's public sample check pipes standard input).
//
// Replacements, in the brief's exact order:
//   (1) /(sk|pk|mfk)_[A-Za-z0-9_-]{12,}/g                 -> [KEY]
//   (2) /[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}/g -> [EMAIL]
//   (3) /\b(?:\d{4}[- ]?){3}\d{4}\b/g                     -> [CARD]
//
// Bytes are handled as latin1 (one char per byte), so every byte the
// patterns do not take is written back exactly as it was, including
// UTF-8 multibyte sequences, CR LF line ends and a missing final line end.
// The patterns only mention ASCII characters, and UTF-8 continuation/lead
// bytes are all >= 0x80 (never ASCII, never a JS word character), so
// matching on latin1 bytes gives the same matches as matching on the
// decoded UTF-8 text.
//
// Pass (2) is the expensive one as a plain regex replace: the engine tries
// the local-part class at almost every word character and backtracks.
// It is done here with an equivalent scan anchored on '@':
//   - a match's local part is the maximal run of local-part characters
//     immediately before an '@' (clamped to the end of the previous match,
//     which is where the regex search resumes), and
//   - for the domain, the regex's greedy [A-Za-z0-9.-]+ backtracks to the
//     rightmost '.' that still leaves at least one domain character before
//     it and at least two letters after it; the TLD then takes every
//     consecutive letter.
// Candidates are visited left to right and a failed '@' can never be part
// of a later match (neither class contains '@'), so this reproduces the
// regex's leftmost, non-overlapping matches exactly, in linear time.
// Passes (1) and (3) are plain regex replaces (the {12,} and \d{4} are
// spelled out, which V8 runs a little faster; the languages are identical).

import { readFileSync, writeFileSync, readdirSync, mkdirSync } from 'node:fs';

// Character-class flags for the email scan: 1 = local part, 2 = domain,
// 4 = letter. Indexed by latin1 char code.
const FLAGS = new Uint8Array(256);
for (let c = 0; c < 256; c++) {
  const letter = (c >= 97 && c <= 122) || (c >= 65 && c <= 90);
  const digit = c >= 48 && c <= 57;
  if (letter || digit || c === 46 || c === 95 || c === 37 || c === 43 || c === 45) FLAGS[c] |= 1;
  if (letter || digit || c === 46 || c === 45) FLAGS[c] |= 2;
  if (letter) FLAGS[c] |= 4;
}

function redactEmails(x) {
  const n = x.length;
  let parts = null;
  let last = 0; // end of the previous match; output before it is settled
  let pos = 0; // where the search for the next '@' resumes
  for (;;) {
    const at = x.indexOf('@', pos);
    if (at < 0) break;
    // Local part: maximal run of local-part chars ending at the '@',
    // not starting before the previous match ended.
    let a = at;
    while (a > last && (FLAGS[x.charCodeAt(a - 1)] & 1)) a--;
    if (a === at) { pos = at + 1; continue; }
    // Domain run: maximal run of domain chars after the '@'.
    let j = at + 1;
    while (j < n && (FLAGS[x.charCodeAt(j)] & 2)) j++;
    // Rightmost '.' with >= 1 domain char before it and >= 2 letters after.
    let end = -1;
    for (let p = j - 1; p >= at + 2; p--) {
      if (x.charCodeAt(p) === 46 && p + 2 < j &&
          (FLAGS[x.charCodeAt(p + 1)] & 4) && (FLAGS[x.charCodeAt(p + 2)] & 4)) {
        let e = p + 3;
        while (e < j && (FLAGS[x.charCodeAt(e)] & 4)) e++;
        end = e;
        break;
      }
    }
    if (end < 0) { pos = at + 1; continue; }
    if (parts === null) parts = [];
    parts.push(x.slice(last, a), '[EMAIL]');
    last = end;
    pos = end;
  }
  if (parts === null) return x;
  parts.push(x.slice(last));
  return parts.join('');
}

const KEY_RE = /(?:sk|pk|mfk)_[A-Za-z0-9_-][A-Za-z0-9_-][A-Za-z0-9_-][A-Za-z0-9_-][A-Za-z0-9_-][A-Za-z0-9_-][A-Za-z0-9_-][A-Za-z0-9_-][A-Za-z0-9_-][A-Za-z0-9_-][A-Za-z0-9_-][A-Za-z0-9_-][A-Za-z0-9_-]*/g;
const CARD_RE = /\b\d\d\d\d[- ]?\d\d\d\d[- ]?\d\d\d\d[- ]?\d\d\d\d\b/g;
const DIGIT_RE = /\d/;

function redact(x) {
  if (x.includes('k_')) x = x.replace(KEY_RE, '[KEY]');
  x = redactEmails(x);
  if (DIGIT_RE.test(x)) x = x.replace(CARD_RE, '[CARD]');
  return x;
}

let names = null;
try {
  names = readdirSync('/input').filter((name) => name.endsWith('.in'));
} catch {
  names = null;
}

if (names !== null && names.length > 0) {
  for (const name of names) {
    const out = redact(readFileSync('/input/' + name, 'latin1'));
    const target = '/output/' + name.slice(0, -3) + '.out';
    try {
      writeFileSync(target, out, 'latin1');
    } catch {
      mkdirSync('/output', { recursive: true });
      writeFileSync(target, out, 'latin1');
    }
  }
} else {
  writeFileSync(1, redact(readFileSync(0, 'latin1')), 'latin1');
}
