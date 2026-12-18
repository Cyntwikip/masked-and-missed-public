"""Four ways a privacy filter can mask a log, plus a placebo.

The detectors imitate a commercial PII scanner (the standard rules of Datadog's Sensitive Data Scanner).
"""
import hashlib
import random
import re

MASKS = ['none', 'redact', 'hash', 'partial', 'placebo']


def luhn(s):
    """Checksum that valid card numbers pass."""
    d = [int(c) for c in re.sub(r'\D', '', s)][::-1]
    total = sum(x if i % 2 == 0 else (2 * x - 9 if 2 * x > 9 else 2 * x) for i, x in enumerate(d))
    return 13 <= len(d) <= 19 and total % 10 == 0


DETECTORS = {   # name: (regex, extra check)
    'email':       (re.compile(r'[A-Za-z0-9._%+-]+@[A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)*\.[A-Za-z]{2,}'), None),
    'iban':        (re.compile(r'\b[A-Z]{2}\d{2}(?:[ ]?[A-Z0-9]){11,30}\b'), None),
    'credit_card': (re.compile(r'\b(?:\d[ -]?){12,18}\d\b'), luhn),
    'us_ssn':      (re.compile(r'\b\d{3}-\d{2}-\d{4}\b'), None),
    'phone':       (re.compile(r'(?<![\w.])(?:\+\d{1,3}[ .-]?)?\(?\d{3}\)?[ .-]\d{3}[ .-]\d{4}\b'), None),
    'ipv4':        (re.compile(r'\b(?:(?:25[0-5]|2[0-4]\d|1?\d?\d)\.){3}(?:25[0-5]|2[0-4]\d|1?\d?\d)\b'), None),
    'secret':      (re.compile(r'\b(?:AKIA[0-9A-Z]{16}|sk_(?:live|test)_[0-9A-Za-z]{10,}|ghp_[0-9A-Za-z]{36}'
                               r'|xox[bpa]-[0-9A-Za-z-]{10,})\b'), None),
}


def find_pii(text):
    """Non-overlapping (start, end) spans. Where matches overlap, the earliest and then the longest wins."""
    hits = sorted(((m.start(), m.end()) for rx, ok in DETECTORS.values()
                   for m in rx.finditer(text) if ok is None or ok(m.group())), key=lambda h: (h[0], h[0] - h[1]))
    out, last = [], -1
    for s, e in hits:
        if s >= last:
            out.append((s, e))
            last = e
    return out


def replace_spans(text, spans, fn):
    parts, pos = [], 0
    for s, e in spans:
        parts += [text[pos:s], fn(text[s:e])]
        pos = e
    return ''.join(parts + [text[pos:]])


def short_hash(value):
    # Unkeyed, as in the study. In production use a keyed hash: a guessable value can be found by hashing candidates.
    return hashlib.blake2b(value.encode(), digest_size=8).hexdigest()


def redact(text):
    return replace_spans(text, find_pii(text), lambda v: '[REDACTED]')


def hash_values(text):
    """The same value gets the same pseudonym everywhere in the log."""
    return replace_spans(text, find_pii(text), lambda v: f'[HASH_{short_hash(v)}]')


def partial(text):
    """Keep only the last 4 characters of each value."""
    return replace_spans(text, find_pii(text), lambda v: '*' * max(len(v) - 4, 0) + v[-4:])


def placebo(text):
    """Leave the identifiers alone and redact the same number of random ordinary words (4+ letters).

    Seeded by the log itself, so the same log always gets the same placebo.
    """
    pii = find_pii(text)
    words = [(m.start(), m.end()) for m in re.finditer(r'\b[A-Za-z]{4,}\b', text)
             if not any(s <= m.start() < e for s, e in pii)]
    pick = sorted(random.Random(short_hash(text)).sample(words, min(len(pii), len(words))))
    return replace_spans(text, pick, lambda v: '[REDACTED]')


MASK_FN = {'none': lambda t: t, 'redact': redact, 'hash': hash_values, 'partial': partial, 'placebo': placebo}
