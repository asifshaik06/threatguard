"""
Held-out `hard-v2` synthetic attack generator for one-shot final evaluation.

Parameters differ from `hard`:
- Hours: `[6, 7, 12, 13, 17, 18, 19]` (shoulder + midday hours)
- IP mix: 70% known user IP, 30% `198.51.100.x` subnet
- Call rates: 1200s (20-min drip) slow-and-low / 360s moderate, lower call counts
- New evasion pattern: `secret_harvest` (low-rate secret/parameter enumeration + logging check)

Never tune thresholds, features, or models on `hard-v2`.
"""

from typing import Dict, List, Optional

import numpy as np
import pandas as pd

from backend.ml_engine.pipeline import COLS, EVENTS, START


def gen_attacks_hard_v2(
    seed: int = 9999,
    days: int = 21,
    users: int = 25,
    target_users: Optional[List[str]] = None,
    min_day: int = 14,
    known_ips: Optional[Dict[str, str]] = None,
) -> pd.DataFrame:
    """Generate held-out `hard-v2` synthetic CloudTrail attacks."""
    rng = np.random.default_rng(seed)
    rows = []
    hour_pool = [6, 7, 12, 13, 17, 18, 19]

    for i in range(16):
        if target_users:
            user = target_users[int(rng.integers(0, len(target_users)))]
        else:
            user = f"user-{int(rng.integers(0, users)):03d}"

        kind = ["recon", "exfil", "privesc", "secret_harvest"][i % 4]
        hour = hour_pool[int(rng.integers(0, len(hour_pool)))]
        t0 = START + pd.Timedelta(
            days=int(rng.integers(min_day, days)),
            hours=hour,
            minutes=int(rng.integers(0, 40)),
        )

        known_ip = known_ips.get(user) if known_ips else None
        if known_ip is None and user.startswith("user-"):
            try:
                uid = int(user.split("-")[1])
                known_ip = f"10.0.{uid % 8}.{uid + 10}"
            except ValueError:
                known_ip = None

        use_known_ip = bool(known_ip) and (rng.random() < 0.70)
        ip = known_ip if use_known_ip else f"198.51.100.{i + 1}"

        slow = (i // 4) % 2 == 1
        span_sec = 1200 if slow else 360

        if kind == "recon":
            n_calls = int(rng.integers(4, 10)) if slow else int(rng.integers(14, 24))
            svc_keys = list(EVENTS)
            ev = []
            for _ in range(n_calls):
                s = svc_keys[int(rng.integers(len(svc_keys)))]
                e = EVENTS[s][int(rng.integers(len(EVENTS[s])))]
                if e.startswith("Describe"):
                    e = "List" + e[4:]
                ev.append((e, s))
            errp = 0.12 if slow else 0.20
        elif kind == "exfil":
            n_calls = int(rng.integers(5, 13)) if slow else int(rng.integers(18, 30))
            ev, errp = [("GetObject", "s3")] * n_calls, 0.02
        elif kind == "privesc":
            priv_pool = [
                ("CreatePolicyVersion", "iam"),
                ("SetDefaultPolicyVersion", "iam"),
                ("CreateAccessKey", "iam"),
                ("AttachRolePolicy", "iam"),
            ]
            noise_pool = [("GetUser", "iam"), ("ListRoles", "iam")]
            n_priv = 2 if slow else 3
            n_noise = 3 if slow else 4
            ev = [priv_pool[int(rng.integers(len(priv_pool)))] for _ in range(n_priv)]
            ev += [noise_pool[int(rng.integers(len(noise_pool)))] for _ in range(n_noise)]
            errp = 0.04 if slow else 0.07
        else:
            # New evasion pattern: low-rate credential/secret harvest + logging probe.
            harvest_pool = [
                ("GetSecretValue", "secretsmanager"),
                ("GetParameter", "ssm"),
                ("DescribeTrails", "cloudtrail"),
                ("PutBucketAcl", "s3"),
                ("GetCallerIdentity", "sts"),
            ]
            n_ev = 3 if slow else 5
            ev = [harvest_pool[int(rng.integers(len(harvest_pool)))] for _ in range(n_ev)]
            errp = 0.03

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
