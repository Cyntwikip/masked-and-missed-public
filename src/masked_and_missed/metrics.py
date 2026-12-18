"""AUROC, alert lines at an exact false-alarm rate, and paired bootstrap intervals."""
import numpy as np


def auroc(pos, neg):
    """Chance that a random attack scores above a random benign run; ties count half."""
    d = np.asarray(pos, float)[:, None] - np.asarray(neg, float)[None, :]
    return ((d > 0).sum() + 0.5 * (d == 0).sum()) / d.size if d.size else np.nan


def roc(pos, neg):
    """ROC points (false-alarm rates, catch rates), one per distinct score, strictest line first."""
    pos, neg = np.asarray(pos, float), np.asarray(neg, float)
    ts = np.unique(np.concatenate([pos, neg]))[::-1]
    return np.r_[0, [(neg >= t).mean() for t in ts]], np.r_[0, [(pos >= t).mean() for t in ts]]


def alert_line(benign, fpr):
    """The line (t, q) that flags exactly a share `fpr` of the benign runs.

    Flag every score above t, and count each score exactly at t as a share q of a flag. Scores are coarse, so many
    runs tie and no plain "above t" rule hits the target rate exactly.
    """
    b = np.asarray(benign, float)
    t = next(t for t in np.unique(b) if (b > t).mean() <= fpr)
    at = (b == t).mean()
    return t, min(1.0, (fpr - (b > t).mean()) / at)


def flags(scores, line):
    """Each run's flag: 1 above the line, q exactly on it, 0 below."""
    t, q = line
    v = np.asarray(scores, float)
    return np.where(v > t, 1.0, np.where(v == t, q, 0.0))


def rate(scores, line):
    """Catch rate (on attacks) or false-alarm rate (on benign runs)."""
    return flags(scores, line).mean()


def mean_ci(d, n=2000, seed=0):
    """Mean of paired differences with a 95% bootstrap interval."""
    d = np.asarray(d, float)
    if len(d) < 2:
        return d.mean() if len(d) else np.nan, np.nan, np.nan
    rng = np.random.default_rng(seed)
    lo, hi = np.percentile([rng.choice(d, len(d)).mean() for _ in range(n)], [2.5, 97.5])
    return d.mean(), lo, hi


def share_lost(raw, masked, n=2000, seed=0):
    """1 - caught(masked) / caught(raw) with a paired bootstrap 95% interval. Inputs are flags on the same runs."""
    a, b = np.asarray(raw, float), np.asarray(masked, float)
    if a.sum() == 0:
        return np.nan, np.nan, np.nan
    rng = np.random.default_rng(seed)
    bs = []
    for _ in range(n):
        i = rng.integers(0, len(a), len(a))
        if a[i].sum():
            bs.append(1 - b[i].sum() / a[i].sum())
    lo, hi = np.percentile(bs, [2.5, 97.5])
    return 1 - b.sum() / a.sum(), lo, hi
