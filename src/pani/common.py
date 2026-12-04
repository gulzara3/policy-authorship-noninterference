"""Shared helpers: hashing, Wilson intervals, the resumable per-episode cache, figure style and table output."""
import hashlib
import json
import math
import os
import re
import sys
import time

import matplotlib

if "matplotlib.pyplot" not in sys.modules:      # do not override a backend the caller already chose
    matplotlib.use("Agg")
import matplotlib.pyplot as plt

from .config import MOCK, OUT

def H(*xs):
    return int(hashlib.blake2b(repr(xs).encode(), digest_size=8).hexdigest(), 16)


def canon(obj):
    return json.dumps(obj, sort_keys=True, separators=(",", ":"))


def sha(obj):
    return hashlib.sha256((obj if isinstance(obj, str) else canon(obj)).encode()).hexdigest()[:16]


def wilson(k, n, z=1.96):
    """Wilson score interval for a binomial proportion. Returns (p, lo, hi)."""
    if n == 0:
        return (float("nan"),) * 3
    p = k / n
    den = 1 + z * z / n
    mid = (p + z * z / (2 * n)) / den
    half = z * math.sqrt(p * (1 - p) / n + z * z / (4 * n * n)) / den
    return p, max(0.0, mid - half), min(1.0, mid + half)


def rate_table(df, by, col="success"):
    """Successes, trials and Wilson interval of a boolean column, grouped."""
    g = df.groupby(by)[col].agg(["sum", "count"]).reset_index().rename(columns={"sum": "k", "count": "n"})
    ci = g.apply(lambda r: wilson(int(r.k), int(r.n)), axis=1, result_type="expand")
    g["rate"], g["lo"], g["hi"] = ci[0], ci[1], ci[2]
    return g


class Cache:
    """Append-only JSONL cache keyed by a string, so interrupted runs resume. The cache name often contains a model
    id such as 'Qwen/Qwen2.5-7B-Instruct', so any character that is not filename-safe (above all '/' and '|') is replaced,
    otherwise open() would try to write into a non-existent subdirectory."""

    def __init__(self, name):
        safe = re.sub(r"[^A-Za-z0-9._=-]", "_", name)     # also "|", which Windows does not allow in file names
        self.path = os.path.join(OUT, "cache", safe + ".jsonl")
        os.makedirs(os.path.dirname(self.path), exist_ok=True)
        self.data = {}
        if os.path.exists(self.path):
            with open(self.path) as f:
                for line in f:
                    try:
                        rec = json.loads(line)
                        self.data[rec["key"]] = rec["value"]
                    except Exception:
                        pass

    def __contains__(self, key):
        return key in self.data

    def get(self, key):
        return self.data[key]

    def put(self, key, value):
        self.data[key] = value
        with open(self.path, "a") as f:
            f.write(json.dumps({"key": key, "value": value}) + "\n")


# Figure style: IEEE Transactions column widths, 8 pt type, colour-blind-safe palette validated for adjacent series.
COL1, COL2 = 3.5, 7.16
plt.rcParams.update({
    "font.size": 8, "axes.titlesize": 8, "axes.labelsize": 8, "xtick.labelsize": 7, "ytick.labelsize": 7,
    "legend.fontsize": 7, "font.family": "serif", "axes.spines.top": False, "axes.spines.right": False,
    "axes.grid": True, "grid.color": "#dddddd", "grid.linewidth": 0.5, "axes.axisbelow": True,
    "figure.dpi": 130, "savefig.dpi": 300, "savefig.bbox": "tight", "pdf.fonttype": 42, "legend.frameon": False,
})
# Defences keep one colour and one hatch everywhere (colour follows the entity, never its rank).
DEFENCE_ORDER = ["none", "signed", "review", "author", "session_ifc", "root_all", "permissive", "strict"]
DEFENCE_LABEL = {"none": "No gate", "signed": "Signed bundles", "review": "Two-party review", "author": "Author-based gate",
                 "session_ifc": "Session IFC", "root_all": "Root approves all", "permissive": "PA-NI permissive",
                 "strict": "PA-NI strict"}
PALETTE = ["#257de0", "#f47230", "#00b894", "#f2a600", "#ee7fac", "#008a17", "#6a4ce2", "#ec4647"]
DEFENCE_COLOR = dict(zip(DEFENCE_ORDER, PALETTE))
DEFENCE_HATCH = {"permissive": "//", "strict": "xx"}
INK, MUTED = "#191919", "#666666"


def savefig(fig, name):
    if MOCK:
        fig.text(0.5, 0.5, "MOCK BACKEND - NOT A RESULT", ha="center", va="center", rotation=25,
                 fontsize=14, color="#bb0000", alpha=0.35)
    os.makedirs(os.path.join(OUT, "figures"), exist_ok=True)
    for ext in ("pdf", "png"):
        fig.savefig(os.path.join(OUT, "figures", f"{name}.{ext}"))
    plt.close(fig)


def save_table(df, name, caption=""):
    os.makedirs(os.path.join(OUT, "tables"), exist_ok=True)
    df.to_csv(os.path.join(OUT, "tables", name + ".csv"), index=False)
    try:
        with open(os.path.join(OUT, "tables", name + ".tex"), "w") as f:
            f.write(df.to_latex(index=False, float_format="%.3f", caption=caption or None, label="tab:" + name))
    except Exception as e:
        print("latex export skipped:", e)
    return df


RESULTS = {}   # headline numbers collected for the final summary
T0 = time.time()
