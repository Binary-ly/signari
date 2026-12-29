"""Validate per-window Linux accounting before comparing efficiency."""
import math
import re

ROLES = ('application', 'database')
LIMITS = ('quota_us', 'period_us', 'cpus', 'limit_bytes')
COUNTERS = ('cpu_us', 'throttled_us', 'throttled_periods', 'sampled_max_bytes')


def count(value):
    return type(value) is int and 0 <= value < 2**64


def check_resources(row, limits, label):
    """Share the same limits dictionary across all phases, rounds and targets."""
    data = row['resources']
    if not isinstance(data, dict) or set(data) != {*ROLES, 'observed_us', 'samples'}:
        raise ValueError(label + ' wrong resource fields')
    us, n = data['observed_us'], data['samples']
    # Both endpoints and once a second between them. Allow a tick at a
    # boundary, but reject missing samples or a delayed final reading.
    if (not count(us) or not count(n) or
            not row['seconds'] * 1e6 - 1 <= us <= row['seconds'] * 1e6 + 500_000 or
            not max(2, math.floor(row['seconds']) + 1) <= n <= us // 1_000_000 + 2):
        raise ValueError(label + ' resource samples do not cover the operation window')
    for role in ROLES:
        group = data[role]
        if not isinstance(group, dict) or set(group) != {*LIMITS, *COUNTERS}:
            raise ValueError(label + ' wrong ' + role + ' resource fields')
        if (not all(count(group[k]) for k in group if k != 'cpus') or
                not all(group[k] for k in (*LIMITS, 'sampled_max_bytes')) or
                (role == 'application' and group['cpu_us'] == 0)):
            raise ValueError(label + ' invalid counters or missing application work')
        cpus = group['cpus']
        if not isinstance(cpus, str) or len(cpus) > 512 or not re.fullmatch(
                r'[0-9]+(?:-[0-9]+)?(?:,[0-9]+(?:-[0-9]+)?)*', cpus):
            raise ValueError(label + ' invalid processor set')
        previous = -1
        for part in cpus.split(','):
            bounds = [int(num) for num in part.split('-')]
            if previous >= bounds[0] or bounds[0] > bounds[-1]:
                raise ValueError(label + ' overlapping or reversed processor ranges')
            previous = bounds[-1]
        values = tuple(group[k] for k in LIMITS)
        if limits.setdefault(role, values) != values:
            raise ValueError(label + ' changed ' + role + ' limits or processors')


def efficiency(row):
    # Charge all measured CPU, including any refusals, to useful completions.
    return {role: dict(row['resources'][role],
                       cpu_us_per_success=row['resources'][role]['cpu_us'] / row['ops'])
            for role in ROLES}
