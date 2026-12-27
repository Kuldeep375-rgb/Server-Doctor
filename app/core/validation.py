"""Server-side input validation (Phase 5, NB-B4).

The resource-rule endpoints used to write ``payload.get("threshold")``
straight into the database. A missing or non-numeric threshold stored
NULL, and the heartbeat rule evaluation then threw on
``float(crit_limit)`` once per heartbeat — swallowed by the heartbeat's
bare ``except``, so that node's whole rule evaluation silently stopped.
The frontend validates warning < critical on add/edit, but the API must
not trust the form: every rule write goes through here first.

Rules (blueprint section 10.5, Oct-10 defaults: warning 75/85/85,
critical 90/90/90):
- metric must be CPU, RAM or DISK (upper-cased).
- warning and critical thresholds must be numbers in 0-100.
- warning must be strictly below critical (never silently clamped:
  an inverted pair is rejected with an honest error naming the values).
- duration (sustained minutes) must be an integer in 0-1440.
- channel must be one of TELEGRAM, EMAIL, WHATSAPP, WEBHOOK or NONE.
- node_id must be a non-empty string.

``validate_rule_payload`` returns ``(clean_dict, error_str)`` — exactly
one of them is set, so callers cannot accidentally use a half-validated
payload. ``clean_dict`` carries the normalised values (upper-cased
metric/channel, floats for thresholds, int for duration).
"""

METRICS = ("CPU", "RAM", "DISK")
CHANNELS = ("TELEGRAM", "EMAIL", "WHATSAPP", "WEBHOOK", "NONE")
MAX_DURATION_MINUTES = 1440


def _as_number(value, name):
    """Parse a number, rejecting booleans, blanks and non-numeric text."""
    if value is None or isinstance(value, bool):
        return None, "%s is required and must be a number." % name
    try:
        number = float(value)
    except (TypeError, ValueError):
        return None, "%s must be a number, got %r." % (name, value)
    if number != number:  # NaN
        return None, "%s must be a number, got NaN." % name
    return number, None


def validate_rule_payload(payload):
    """Validate one resource-rule payload. Returns (clean, error)."""
    if not isinstance(payload, dict):
        return None, "Rule data must be an object."
    node_id = payload.get("node_id")
    if node_id is None or str(node_id).strip() == "":
        return None, "node_id is required."
    metric = str(payload.get("metric") or "").strip().upper()
    if metric not in METRICS:
        return None, "metric must be one of CPU, RAM or DISK, got %r." % (
            payload.get("metric"),)
    warning, err = _as_number(payload.get("warning_threshold"), "warning_threshold")
    if err:
        return None, err
    critical, err = _as_number(payload.get("threshold"), "threshold")
    if err:
        return None, err
    if not 0 <= warning <= 100:
        return None, "warning_threshold must be between 0 and 100, got %s." % warning
    if not 0 <= critical <= 100:
        return None, "threshold must be between 0 and 100, got %s." % critical
    if not warning < critical:
        return None, (
            "warning_threshold (%s) must be below threshold (%s). "
            "Inverted or equal thresholds are rejected, never silently "
            "adjusted." % (warning, critical))
    duration_raw = payload.get("duration", 1)
    if duration_raw is None or isinstance(duration_raw, bool):
        return None, "duration must be a whole number of minutes."
    try:
        duration = int(duration_raw)
    except (TypeError, ValueError):
        return None, "duration must be a whole number of minutes, got %r." % (
            duration_raw,)
    if str(duration_raw).strip() not in (str(duration), "+%d" % duration) \
            and float(duration_raw) != duration:
        return None, "duration must be a whole number of minutes, got %r." % (
            duration_raw,)
    if not 0 <= duration <= MAX_DURATION_MINUTES:
        return None, "duration must be between 0 and %d minutes, got %s." % (
            MAX_DURATION_MINUTES, duration)
    channel = str(payload.get("channel") or "TELEGRAM").strip().upper()
    if channel not in CHANNELS:
        return None, "channel must be one of %s, got %r." % (
            ", ".join(CHANNELS), payload.get("channel"))
    return {
        "node_id": str(node_id).strip(),
        "metric": metric,
        "warning_threshold": warning,
        "threshold": critical,
        "duration": duration,
        "channel": channel,
    }, None


def validate_thresholds_map(rules):
    """Validate a list of rule dicts (first-run wizard step 3).

    Returns (clean_list, error). Every rule is validated by
    ``validate_rule_payload``; the first error stops the whole batch so
    a wizard step never stores a half-valid set of thresholds.
    """
    if not isinstance(rules, list) or not rules:
        return None, "At least one threshold rule is required."
    clean = []
    for rule in rules:
        one, err = validate_rule_payload(rule)
        if err:
            return None, err
        clean.append(one)
    return clean, None
