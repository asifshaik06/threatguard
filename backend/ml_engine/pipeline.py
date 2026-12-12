"""
File: backend/ml_engine/pipeline.py

Purpose:
Loads AWS CloudTrail logs, groups events into 5-minute windows per IAM principal,
extracts 12 behavioral features without future data leakage, and generates controlled
synthetic benign/attack datasets for ML training and evaluation.

Why this file is used:
Raw CloudTrail JSON records cannot be fed directly into scikit-learn anomaly detectors.
This module converts variable-length API event streams into a fixed 12-column numerical
feature matrix (`FEATURES`) and ensures both offline training (`scripts/train_eval.py`)
and online streaming (`StreamingWindowAggregator`) share the exact same feature definitions.

Project module:
Machine Learning & Behavioral Feature Engineering Engine (`backend.ml_engine`)

Interactions with other modules:
- `scripts/train_eval.py`: Imports `FEATURES`, `START`, `gen_benign`, `gen_attacks`,
  `read_records`, `to_frame`, and `windows` to train `models/baseline_v1.joblib`.
- `scripts/multi_seed.py`: Imports `gen_benign`, `gen_attacks`, and `windows` for 20-seed evaluation.
- `backend/ml_engine/window_aggregator.py`: Imports `FEATURES`, `READ`, and `SENSITIVE`.
- `backend/ml_engine/detector.py` & `backend/ml_engine/xai.py`: Import `FEATURES`.
- `backend/replay.py`: Imports `read_records` to parse historical Splunk and flaws.cloud logs.
"""

# Standard library imports: gzip for .json.gz CloudTrail archives, json for parsing,
# math for Shannon event entropy, and Counter for event frequency histograms.
from collections import Counter
import gzip
import json
import math
from typing import Any, Dict, List, Optional, Tuple, Union

# Third-party numerical/tabular libraries: NumPy for synthetic RNG and Pandas for time-window grouping.
import numpy as np
import pandas as pd

# The 12 behavioral features extracted per (principal, 5-minute window) across training and live inference.
FEATURES: List[str] = [
    "call_count",
    "call_velocity",
    "error_ratio",
    "unique_services",
    "unique_events",
    "enumeration_ratio",
    "sensitive_count",
    "iam_change_count",
    "first_service_ratio",
    "first_ip",
    "off_hours",
    "event_entropy",
]

# Skewed count/velocity subset compressed with log1p(x) = ln(1 + x) prior to StandardScaler.
LOG_FEATURES: List[str] = [
    "call_count",
    "call_velocity",
    "unique_services",
    "unique_events",
    "sensitive_count",
    "iam_change_count",
]

# Minimum call volume required before `error_ratio` activates (`min_calls_guard_5`).
MIN_ERROR_RATIO_CALLS: int = 5


def compute_guarded_error_ratio(
    error_sum: float,
    call_count: int,
    min_calls: int = MIN_ERROR_RATIO_CALLS,
) -> float:
    """Compute window error_ratio guarded by a minimum call count (0.0 below min_calls)."""
    if call_count <= 0 or call_count < min_calls:
        return 0.0
    return float(error_sum) / float(call_count)


def apply_min_calls_error_guard(
    df: pd.DataFrame,
    min_calls: int = MIN_ERROR_RATIO_CALLS,
) -> pd.DataFrame:
    """Apply `min_calls_guard_5` to an already-aggregated feature DataFrame."""
    out = df.copy()
    out["error_ratio"] = np.where(
        out["call_count"] >= min_calls,
        out["error_ratio"],
        0.0,
    )
    return out

# High-risk AWS control-plane APIs monitored by `sensitive_count`.
SENSITIVE = {
    "CreateAccessKey",
    "CreateUser",
    "AttachUserPolicy",
    "AttachRolePolicy",
    "PutUserPolicy",
    "PutRolePolicy",
    "CreateLoginProfile",
    "UpdateAssumeRolePolicy",
    "StopLogging",
    "DeleteTrail",
    "UpdateTrail",
    "PutBucketPolicy",
    "DeleteBucketPublicAccessBlock",
    "PutBucketAcl",
    "AuthorizeSecurityGroupIngress",
    "DisableKey",
    "ScheduleKeyDeletion",
    "DeleteFlowLogs",
    "GetSecretValue",
    "GetPasswordData",
}

# Read-only API prefixes used to compute `enumeration_ratio` (reconnaissance indicator).
READ = ("List", "Describe", "Get")

# Canonical tabular column schema produced by `to_frame`, `gen_benign`, and `gen_attacks`.
COLS = ["time", "principal", "event", "service", "ip", "error", "source", "label"]


def read_records(path: str) -> List[Dict[str, Any]]:
    """
    Read CloudTrail records from `.json`, `.json.gz`, `{"Records": [...]}`, list, or JSON-lines.

    Why multiple formats are handled:
    flaws.cloud uses compressed `.json.gz` files with a top-level `"Records"` array, whereas
    Splunk attack datasets use line-delimited JSON objects wrapped in `{"event": ...}`.

    Args:
        path: Filesystem path to a CloudTrail `.json` or `.json.gz` file.

    Returns:
        List of raw event dictionaries (empty list if file is empty).
    """
    opener = gzip.open if path.endswith(".gz") else open
    with opener(path, "rt", encoding="utf-8") as f:
        text = f.read().strip()
    if not text:
        return []
    try:
        obj = json.loads(text)
    except json.JSONDecodeError:
        # Fallback for newline-delimited JSON (NDJSON / JSON lines).
        out = []
        for line in text.splitlines():
            try:
                out.append(json.loads(line))
            except json.JSONDecodeError:
                pass
        return out
    if isinstance(obj, dict):
        return obj.get("Records", [obj] if "eventName" in obj else [])
    return obj if isinstance(obj, list) else []


def _principal(r: Dict[str, Any]) -> str:
    """Extract the most specific IAM identity string from a CloudTrail `userIdentity` object."""
    u = r.get("userIdentity") or {}
    return (
        u.get("arn")
        or u.get("userName")
        or u.get("principalId")
        or u.get("accessKeyId")
        or u.get("type")
        or "unknown"
    )


def to_frame(records: List[Dict[str, Any]], source: str, label: int) -> pd.DataFrame:
    """
    Convert raw CloudTrail record dictionaries into a chronologically sorted DataFrame.

    Args:
        records: List of CloudTrail event dicts from `read_records`.
        source: Dataset provenance tag (e.g., `"flaws"`, `"splunk_bedrock.json"`).
        label: Ground-truth label (`0` = benign, `1` = attack, `-1` = unlabelled).

    Returns:
        Sorted `pandas.DataFrame` with columns `COLS` and UTC-parsed `time`.
    """
    rows = []
    for r in records:
        if not isinstance(r, dict):
            continue
        if "eventName" not in r and isinstance(r.get("event"), dict):
            r = r["event"]
        if not r.get("eventTime") or not r.get("eventName"):
            continue
        rows.append(
            (
                r["eventTime"],
                _principal(r),
                r["eventName"],
                (r.get("eventSource") or "").split(".")[0],
                r.get("sourceIPAddress"),
                1 if r.get("errorCode") else 0,
                source,
                label,
            )
        )
    df = pd.DataFrame(rows, columns=COLS)
    df["time"] = pd.to_datetime(df["time"], utc=True, errors="coerce")
    return df.dropna(subset=["time"]).sort_values("time").reset_index(drop=True)


def clone_history(
    history: Optional[Dict[str, Dict[str, Any]]],
) -> Dict[str, Dict[str, Any]]:
    """Return an isolated copy of per-principal causal history state."""
    if not history:
        return {}
    return {
        principal: {
            "svc": set(state["svc"]),
            "ips": set(state["ips"]),
            "hours": Counter(state["hours"]),
            "counts": list(state["counts"]),
        }
        for principal, state in history.items()
    }


def windows(
    df: pd.DataFrame,
    initial_history: Optional[Dict[str, Dict[str, Any]]] = None,
    freeze_history: bool = False,
    update_on_attack: bool = True,
    return_history: bool = False,
    min_error_calls: int = MIN_ERROR_RATIO_CALLS,
) -> Union[pd.DataFrame, Tuple[pd.DataFrame, Dict[str, Dict[str, Any]]]]:
    """
    Aggregate chronological events into 5-minute behavioral feature windows per principal.

    Why strict causal history and cold-start rules are enforced:
    - History features (`call_velocity`, `first_service_ratio`, `first_ip`, `off_hours`)
      only inspect EARLIER windows of that principal so future data never leaks backward.
    - Until a principal has at least 3 earlier windows (`warm = len(h["counts"]) >= 3`),
      history features stay neutral (`1.0` velocity, `0.0` novelty) to avoid false alerts.
    - Callers can pass `initial_history` (copied defensively), set `freeze_history=True`
      to keep history strictly read-only, and set `update_on_attack=False` so windows
      containing attack events (`label == 1`) never contaminate subsequent benign history.

    Args:
        df: Chronologically sorted event DataFrame matching `COLS`.
        initial_history: Optional pre-warmed per-principal history (copied, never mutated).
        freeze_history: If True, never update history after scoring any window.
        update_on_attack: If False, skip history updates for windows with `label == 1`.
        return_history: If True, return `(windows_df, final_history)`.

    Returns:
        DataFrame with one row per `(principal, 5-min window)` containing metadata and 12
        `FEATURES`, or `(windows_df, final_history)` if `return_history=True`.
    """
    hist: Dict[str, Dict[str, Any]] = clone_history(initial_history)
    if df.empty:
        empty_df = pd.DataFrame(columns=["principal", "win", "source", "label"] + FEATURES)
        return (empty_df, hist) if return_history else empty_df

    df = df.assign(win=df["time"].dt.floor("5min"))
    ev, svc, ip = df["event"].to_numpy(), df["service"].to_numpy(), df["ip"].to_numpy()
    err, lab, src = (
        df["error"].to_numpy(),
        df["label"].to_numpy(),
        df["source"].to_numpy(),
    )
    groups = df.groupby(["principal", "win"]).indices
    out = []

    for p, w in sorted(groups):
        idx = groups[(p, w)]
        if freeze_history:
            h = hist.get(p) or dict(svc=set(), ips=set(), hours=Counter(), counts=[])
        else:
            h = hist.setdefault(
                p,
                dict(svc=set(), ips=set(), hours=Counter(), counts=[]),
            )
        names, n = ev[idx], len(idx)
        cnt = Counter(names)
        services = set(svc[idx])
        ips = {x for x in ip[idx] if x is not None and x == x}
        warm = len(h["counts"]) >= 3
        prev = float(np.mean(h["counts"])) if h["counts"] else float(n)
        win_label = int(lab[idx].max())

        out.append(
            dict(
                principal=p,
                win=w,
                source=src[idx[0]],
                label=win_label,
                call_count=n,
                call_velocity=(n / (prev + 1.0)) if warm else 1.0,
                error_ratio=compute_guarded_error_ratio(
                    float(err[idx].sum()),
                    n,
                    min_calls=min_error_calls,
                ),
                unique_services=len(services),
                unique_events=len(cnt),
                enumeration_ratio=sum(1 for x in names if x.startswith(READ)) / n,
                sensitive_count=sum(1 for x in names if x in SENSITIVE),
                iam_change_count=sum(
                    1
                    for x, s in zip(names, svc[idx])
                    if s == "iam" and not x.startswith(READ)
                ),
                first_service_ratio=(
                    (len(services - h["svc"]) / max(len(services), 1)) if warm else 0.0
                ),
                first_ip=float(bool(ips - h["ips"])) if warm else 0.0,
                off_hours=float(h["hours"][w.hour] == 0) if warm else 0.0,
                event_entropy=-sum(
                    c / n * math.log2(c / n) for c in cnt.values()
                ),
            )
        )
        # Update causal baseline history ONLY AFTER scoring and only when permitted.
        if not freeze_history and (update_on_attack or win_label != 1):
            h["svc"] |= services
            h["ips"] |= ips
            h["hours"][w.hour] += 1
            h["counts"].append(n)

    result_df = pd.DataFrame(out)
    return (result_df, hist) if return_history else result_df


# ---- Controlled Synthetic Dataset Generators ----
# Share the exact `COLS` schema so controlled Precision/Recall/F1 benchmarks have exact labels.

START = pd.Timestamp("2026-01-05", tz="UTC")  # Monday baseline start date
EVENTS = {
    "s3": ["GetObject", "PutObject", "ListBuckets", "ListObjects"],
    "ec2": ["DescribeInstances", "RunInstances", "DescribeSecurityGroups"],
    "iam": ["GetUser", "ListAccessKeys"],
    "cloudwatch": ["GetMetricData", "DescribeAlarms"],
    "lambda": ["ListFunctions", "InvokeFunction"],
}


def gen_benign(days: int = 21, users: int = 25, seed: int = 0) -> pd.DataFrame:
    """
    Generate realistic weekday business-hours (08:00-18:00 UTC) benign CloudTrail traffic.

    Args:
        days: Number of calendar days to simulate (weekends skipped).
        users: Number of synthetic IAM users (`user-000` .. `user-024`).
        seed: Deterministic NumPy random seed for reproducible splits.

    Returns:
        DataFrame of labelled benign events (`label=0`).
    """
    rng = np.random.default_rng(seed)
    rows = []
    for u in range(users):
        name, ip = f"user-{u:03d}", f"10.0.{u % 8}.{u + 10}"
        mine = list(
            rng.choice(list(EVENTS), size=int(rng.integers(2, 4)), replace=False)
        )
        for d in range(days):
            day = START + pd.Timedelta(days=d)
            if day.weekday() >= 5:
                continue
            for _ in range(int(rng.integers(3, 9))):
                t0 = day + pd.Timedelta(
                    hours=int(rng.integers(8, 18)),
                    minutes=int(rng.integers(0, 60)),
                )
                for _ in range(int(rng.integers(1, 12))):
                    s = mine[int(rng.integers(len(mine)))]
                    e = EVENTS[s][int(rng.integers(len(EVENTS[s])))]
                    rows.append(
                        (
                            t0 + pd.Timedelta(seconds=int(rng.integers(0, 280))),
                            name,
                            e,
                            s,
                            ip,
                            int(rng.random() < 0.03),
                            "generated",
                            0,
                        )
                    )
    return pd.DataFrame(rows, columns=COLS)


def gen_attacks(
    seed: int = 1,
    days: int = 21,
    users: int = 25,
    target_users: Optional[List[str]] = None,
    difficulty: str = "easy",
    min_day: int = 14,
    max_day: Optional[int] = None,
    known_ips: Optional[Dict[str, str]] = None,
) -> pd.DataFrame:
    """
    Inject four synthetic attack scenarios (recon, exfil, privesc, evasion).

    Modes:
    - `difficulty="easy"`: Preserves the original post-day-14 03:00 UTC burst attacks
      from unseen `203.0.113.x` IPs.
    - `difficulty="hard"`: Randomizes attack hours (including business hours 08:00-17:59
      UTC), mixes previously seen benign IPs with external IPs, and includes slow-and-low
      variants spread across 15 minutes with reduced call rates.

    Args:
        seed: Deterministic NumPy random seed.
        days: Total simulation horizon in days.
        users: Number of synthetic users when `target_users` is not supplied.
        target_users: Optional restricted list of principals to attack (e.g., identity holdout).
        difficulty: `"easy"` (original burst generator) or `"hard"` (stealthier mixed generator).
        min_day: Earliest day offset for attack injection (default: 14).
        max_day: Exclusive upper day offset (defaults to `days`).
        known_ips: Optional mapping from principal name to their known benign IP.

    Returns:
        DataFrame of labelled attack events (`label=1`) with `source` formatted as
        `"synthetic_attack:<kind>:<run_index>"`.
    """
    if difficulty not in ("easy", "hard"):
        raise ValueError(f"Unsupported attack difficulty: {difficulty}")

    end_day = days if max_day is None else max_day
    rng = np.random.default_rng(seed)
    rows = []
    off_hours_pool = [0, 1, 2, 3, 4, 5, 6, 7, 18, 19, 20, 21, 22, 23]

    for i in range(16):
        if target_users:
            user = target_users[int(rng.integers(0, len(target_users)))]
        else:
            user = f"user-{int(rng.integers(0, users)):03d}"

        kind = ["recon", "exfil", "privesc", "evasion"][i % 4]

        if difficulty == "easy":
            t0 = START + pd.Timedelta(
                days=int(rng.integers(min_day, end_day)),
                hours=3,
                minutes=int(rng.integers(0, 50)),
            )
            ip = f"203.0.113.{i + 1}"
            span_sec = 280
            if kind == "recon":
                ev = [
                    (
                        EVENTS[s][int(rng.integers(len(EVENTS[s])))]
                        if s != "x"
                        else "x",
                        s,
                    )
                    for s in list(EVENTS) * 30
                ]
                ev = [
                    (("List" + e[4:]) if e.startswith("Describe") else e, s)
                    for e, s in ev
                ]
                errp = 0.4
            elif kind == "exfil":
                ev, errp = [("GetObject", "s3")] * 200, 0.02
            elif kind == "privesc":
                ev = [
                    ("CreateUser", "iam"),
                    ("AttachUserPolicy", "iam"),
                    ("CreateAccessKey", "iam"),
                    ("PutUserPolicy", "iam"),
                    ("ListUsers", "iam"),
                ] * 4
                errp = 0.1
            else:
                ev = [
                    ("StopLogging", "cloudtrail"),
                    ("DeleteTrail", "cloudtrail"),
                    ("DeleteFlowLogs", "ec2"),
                    ("PutBucketPolicy", "s3"),
                    ("DescribeTrails", "cloudtrail"),
                ] * 3
                errp = 0.1
        else:
            # Hard synthetic mode: mix business hours (65%) and off-hours (35%),
            # mix known user IPs (50%) and unseen IPs, and add slow-and-low call rates.
            hour = (
                int(rng.integers(8, 18))
                if rng.random() < 0.65
                else off_hours_pool[int(rng.integers(0, len(off_hours_pool)))]
            )
            t0 = START + pd.Timedelta(
                days=int(rng.integers(min_day, end_day)),
                hours=hour,
                minutes=int(rng.integers(0, 50)),
            )
            known_ip = known_ips.get(user) if known_ips else None
            if known_ip is None and user.startswith("user-"):
                try:
                    uid = int(user.split("-")[1])
                    known_ip = f"10.0.{uid % 8}.{uid + 10}"
                except ValueError:
                    known_ip = None
            use_known_ip = bool(known_ip) and (rng.random() < 0.5)
            ip = known_ip if use_known_ip else f"203.0.113.{i + 1}"
            slow = (i // 4) % 2 == 1
            span_sec = 900 if slow else 450

            if kind == "recon":
                n_calls = int(rng.integers(6, 13)) if slow else int(rng.integers(20, 36))
                svc_keys = list(EVENTS)
                ev = []
                for _ in range(n_calls):
                    s = svc_keys[int(rng.integers(len(svc_keys)))]
                    e = EVENTS[s][int(rng.integers(len(EVENTS[s])))]
                    if e.startswith("Describe"):
                        e = "List" + e[4:]
                    ev.append((e, s))
                errp = 0.15 if slow else 0.25
            elif kind == "exfil":
                n_calls = int(rng.integers(8, 19)) if slow else int(rng.integers(25, 46))
                ev, errp = [("GetObject", "s3")] * n_calls, 0.02
            elif kind == "privesc":
                priv_pool = [
                    ("CreateUser", "iam"),
                    ("AttachUserPolicy", "iam"),
                    ("CreateAccessKey", "iam"),
                    ("PutUserPolicy", "iam"),
                ]
                noise_pool = [("ListUsers", "iam"), ("GetUser", "iam")]
                n_priv = 2 if slow else 4
                n_noise = 3 if slow else 4
                ev = [priv_pool[int(rng.integers(len(priv_pool)))] for _ in range(n_priv)]
                ev += [noise_pool[int(rng.integers(len(noise_pool)))] for _ in range(n_noise)]
                errp = 0.05 if slow else 0.08
            else:
                evasion_pool = [
                    ("StopLogging", "cloudtrail"),
                    ("DeleteTrail", "cloudtrail"),
                    ("DeleteFlowLogs", "ec2"),
                    ("PutBucketPolicy", "s3"),
                    ("DescribeTrails", "cloudtrail"),
                ]
                n_ev = 2 if slow else 4
                ev = [evasion_pool[int(rng.integers(len(evasion_pool)))] for _ in range(n_ev)]
                errp = 0.05 if slow else 0.08

        for e, s in ev:
            rows.append(
                (
                    t0 + pd.Timedelta(seconds=int(rng.integers(0, span_sec))),
                    user,
                    e,
                    s,
                    ip,
                    int(rng.random() < errp),
                    f"synthetic_attack:{kind}:{i:02d}",
                    1,
                )
            )
    return pd.DataFrame(rows, columns=COLS)


def gen_attacks_full_mimicry(
    benign_df: pd.DataFrame,
    seed: int = 8888,
    target_users: Optional[List[str]] = None,
    min_day: int = 14,
    days: int = 21,
) -> pd.DataFrame:
    """
    Generate full-mimicry attacks where the adversary strictly uses ONLY services,
    IPs, business hours, and call counts already observed in each target user's
    benign baseline (no unseen services, no new IPs, no off-hours, no bursts).
    """
    rng = np.random.default_rng(seed)
    pre_att = benign_df[benign_df["time"] < START + pd.Timedelta(days=min_day)]
    users_pool = target_users or sorted(pre_att["principal"].unique().tolist())

    rows = []
    for i in range(16):
        user = users_pool[int(rng.integers(0, len(users_pool)))]
        u_df = pre_att[pre_att["principal"] == user]
        if u_df.empty:
            u_df = benign_df[benign_df["principal"] == user]

        seen_services = sorted(u_df["service"].unique().tolist())
        seen_ips = sorted(u_df["ip"].unique().tolist())
        seen_hours = sorted(u_df["time"].dt.hour.unique().tolist())
        u_win_counts = u_df.groupby(u_df["time"].dt.floor("5min")).size()
        n_calls = int(np.median(u_win_counts)) if len(u_win_counts) > 0 else 4
        n_calls = max(2, min(8, n_calls))

        hour = seen_hours[int(rng.integers(0, len(seen_hours)))]
        ip = seen_ips[int(rng.integers(0, len(seen_ips)))]
        t0 = START + pd.Timedelta(
            days=int(rng.integers(min_day, days)),
            hours=hour,
            minutes=int(rng.integers(0, 50)),
        )
        for _ in range(n_calls):
            svc = seen_services[int(rng.integers(0, len(seen_services)))]
            ev = EVENTS[svc][int(rng.integers(0, len(EVENTS[svc])))]
            rows.append(
                (
                    t0 + pd.Timedelta(seconds=int(rng.integers(0, 240))),
                    user,
                    ev,
                    svc,
                    ip,
                    int(rng.random() < 0.03),
                    f"synthetic_attack:mimicry:{i:02d}",
                    1,
                )
            )
    return pd.DataFrame(rows, columns=COLS)
