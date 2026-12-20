// Fastest Log Secret Redactor: mask API keys, emails and card numbers.
//
// Semantics are exactly the brief's three passes, in order:
//   1. /(sk|pk|mfk)_[A-Za-z0-9_-]{12,}/g            -> [KEY]
//   2. /[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}/g -> [EMAIL]
//   3. /\b(?:\d{4}[- ]?){3}\d{4}\b/g                 -> [CARD]
// each pass seeing what the earlier passes wrote.
//
// Speed notes:
// - The input is decoded as latin1 (one byte = one char) and written back
//   as latin1. Every character the patterns name is ASCII, and every byte
//   of a multi-byte UTF-8 character is >= 0x80, hence a non-word character
//   outside all three classes either way, so the result is byte-for-byte
//   the same as working on the decoded UTF-8 text, without paying for
//   UTF-8 decode/encode or two-byte strings.
// - Pass 2 is a hand-written scanner instead of the regex. The email
//   regex backtracks quadratically over long runs of local-part
//   characters that are not followed by '@' (and over domain-like runs),
//   which dominates the whole run on real logs. The scanner jumps from
//   '@' to '@' with indexOf and expands around each one, which is
//   linear. It reproduces the regex exactly:
//   * the local part is the maximal run of local characters before the
//     '@', clamped to where the previous match ended (the regex search
//     resumes there, so a match may start inside that run);
//   * the domain is the maximal run of domain characters after the '@';
//     the regex's greedy domain part backtracks to the rightmost dot
//     that still has two letters after it, and the final part then takes
//     the maximal run of letters;
//   * a failed '@' never hides a later match: the next '@' is tried,
//     and matches never overlap.
// - Passes 1 and 3 keep the native regex engine (its literal/digit
//   search beats a JS loop); pass 3 is written in the equivalent
//   unrolled form /\b\d{4}(?:[- ]?\d{4}){3}\b/g.

import { readdirSync, readFileSync, writeFileSync } from 'node:fs';

// Character classes for the email pass, indexed by latin1 code.
const LOCAL = new Uint8Array(256); // [A-Za-z0-9._%+-]
const DOMAIN = new Uint8Array(256); // [A-Za-z0-9.-]
const LETTER = new Uint8Array(256); // [A-Za-z]
for (let c = 0; c < 256; c++) {
  const letter = (c >= 65 && c <= 90) || (c >= 97 && c <= 122);
  const digit = c >= 48 && c <= 57;
  if (letter) LETTER[c] = 1;
  if (letter || digit || c === 46 || c === 45) DOMAIN[c] = 1; // . -
  if (letter || digit || c === 46 || c === 95 || c === 37 || c === 43 || c === 45) {
    LOCAL[c] = 1; // . _ % + -
  }
}

function redactEmails(s) {
  let at = s.indexOf('@');
  if (at < 0) return s;
  const n = s.length;
  let parts = null; // output pieces, allocated on the first match
  let last = 0; // start of the not-yet-copied span
  let resume = 0; // where the regex search would resume (end of last match)
  while (at >= 0) {
    // Local part: maximal run of LOCAL characters ending at `at`,
    // not starting before `resume`.
    let start = at;
    while (start > resume && LOCAL[s.charCodeAt(start - 1)]) start--;
    let matched = false;
    if (start < at) {
      // Domain run after the '@'.
      let end = at + 1;
      while (end < n && DOMAIN[s.charCodeAt(end)]) end++;
      // Rightmost dot with at least one domain character before it
      // (p >= at + 2) and at least two letters after it.
      for (let p = end - 1; p >= at + 2; p--) {
        if (
          s.charCodeAt(p) === 46 && // .
          p + 2 < n &&
          LETTER[s.charCodeAt(p + 1)] &&
          LETTER[s.charCodeAt(p + 2)]
        ) {
          let e = p + 3;
          while (e < n && LETTER[s.charCodeAt(e)]) e++;
          if (parts === null) parts = [];
          parts.push(s.slice(last, start), '[EMAIL]');
          last = e;
          resume = e;
          at = s.indexOf('@', e);
          matched = true;
          break;
        }
      }
    }
    if (!matched) at = s.indexOf('@', at + 1);
  }
  if (parts === null) return s;
  parts.push(s.slice(last));
  return parts.join('');
}

function redact(text) {
  const keyed = text.replace(/(?:sk|pk|mfk)_[A-Za-z0-9_-]{12,}/g, '[KEY]');
  const emailed = redactEmails(keyed);
  return emailed.replace(/\b\d{4}(?:[- ]?\d{4}){3}\b/g, '[CARD]');
}

let inputName;
try {
  inputName = readdirSync('/input')[0];
} catch {
  inputName = undefined;
}
if (inputName !== undefined) {
  const input = readFileSync('/input/' + inputName, 'latin1');
  writeFileSync('/output/' + inputName.replace(/\.in$/, '.out'), redact(input), 'latin1');
} else {
  // No /input file: the listing's sample check pipes stdin instead.
  process.stdout.write(Buffer.from(redact(readFileSync(0, 'latin1')), 'latin1'));
}
