"""Filters for the Azure immutability checks (#79): time arithmetic on ISO-8601 dates and the error code
of a failed az call. Python standard library only."""

import base64
import json
import re
from datetime import datetime, timezone
from email.utils import format_datetime


def olympos_epoch(value):
    """ISO-8601 date ('2026-11-30T12:00:00Z', '...+00:00', with or without fractions) to epoch seconds."""
    s = str(value).strip()
    if s.endswith("Z"):
        s = s[:-1] + "+00:00"
    # Azure sends up to 7 fraction digits; fromisoformat takes at most 6 before Python 3.11.
    s = re.sub(r"(\.\d{6})\d+", r"\1", s)
    d = datetime.fromisoformat(s)
    if d.tzinfo is None:
        d = d.replace(tzinfo=timezone.utc)
    return int(d.timestamp())


def olympos_iso(epoch):
    """Epoch seconds to '2026-11-30T12:00:00Z' (what az --expiry-time takes)."""
    return datetime.fromtimestamp(int(epoch), timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def olympos_minute(epoch):
    """Epoch seconds to '2026-11-30T12:00Z' (what az ... generate-sas --expiry takes)."""
    return datetime.fromtimestamp(int(epoch), timezone.utc).strftime("%Y-%m-%dT%H:%MZ")


def olympos_rfc1123(epoch):
    """Epoch seconds to an HTTP date ('Mon, 30 Nov 2026 12:00:00 GMT'), as the REST headers take it."""
    return format_datetime(datetime.fromtimestamp(int(epoch), timezone.utc), usegmt=True)


_CODES = (
    re.compile(r"ErrorCode:\s*([A-Za-z0-9]+)"),  # data plane through the storage SDK
    re.compile(r"<Code>([A-Za-z0-9]+)</Code>"),  # az rest: the service's XML error body
    re.compile(r"\"code\"\s*:\s*\"([A-Za-z0-9_.]+)\""),  # ARM JSON error body
    re.compile(r"\(([A-Za-z][A-Za-z0-9_.]+)\)"),  # ARM through az: "(Code) message"
    re.compile(r"Code:\s*([A-Za-z][A-Za-z0-9_.]+)"),
)


# Messages az prints without the service's code (azure-cli 2.71, seen on a real account, 2026-11-29): the
# storage SDK's "Operation returned an invalid status '<message>'", and az's own text for a 403.
_MESSAGES = (
    ("not authorized to perform this operation using this permission", "AuthorizationPermissionMismatch"),
    ("You do not have the required permissions needed to perform this operation", "AuthorizationPermissionMismatch"),
    ("is immutable due to a policy", "BlobImmutableDueToPolicy"),
)


def olympos_error_code(stderr):
    """The service's error code in a failed az call's stderr, or '' when none is found. When az printed only
    the message, the code that message stands for."""
    text = str(stderr or "")
    for r in _CODES:
        m = r.search(text)
        if m:
            return m.group(1)
    for message, code in _MESSAGES:
        if message in text:
            return code
    return ""


def olympos_error_codes(stderr):
    """Every error code in a failed az call's stderr, outermost first, without repeats: an ARM deployment
    names DeploymentFailed and, in its details, the codes of the resources that failed."""
    text = str(stderr or "")
    found = []
    for r in _CODES:
        for m in r.finditer(text):
            if m.group(1) not in found:
                found.append(m.group(1))
    return found


def olympos_first_line(text, limit=300):
    """The first line of text that says something: no WARNING line, no bare 'ERROR:', without the 'ERROR: '
    prefix, cut to limit characters."""
    for line in str(text or "").splitlines():
        line = line.strip()
        if line.startswith("ERROR:"):
            line = line[len("ERROR:"):].strip()
        if line and not line.startswith("WARNING:"):
            return line[:limit]
    return ""


def olympos_event(message):
    """An Event Grid event from a storage queue message: JSON, or base64 of JSON. None when neither."""
    for raw in (message, None):
        try:
            if raw is None:
                raw = base64.b64decode(str(message), validate=True).decode("utf-8")
            data = json.loads(raw)
        except (ValueError, TypeError):
            continue
        if isinstance(data, list) and data:
            data = data[0]
        if isinstance(data, dict):
            return data
    return None


def _pick(d, *keys):
    for k in keys:
        if isinstance(d, dict) and d.get(k) not in (None, ""):
            return d[k]
    return None


def olympos_policy(blob):
    """The version and immutability policy of a blob as az storage blob show / list prints it.

    Returns {name, version, current, created, mode, expiry, expiry_epoch}; mode is lower case ('locked',
    'unlocked' or '' without a policy) and expiry_epoch 0 without one."""
    blob = blob or {}
    props = _pick(blob, "properties") or {}
    pol = _pick(props, "immutabilityPolicy", "immutability_policy") or _pick(blob, "immutabilityPolicy", "immutability_policy") or {}
    expiry = _pick(pol, "expiryTime", "expiry_time", "expiresOn", "untilDate")
    mode = _pick(pol, "policyMode", "policy_mode", "mode") or ""
    created = _pick(props, "creationTime", "creation_time") or _pick(blob, "creationTime")
    current = _pick(blob, "isCurrentVersion", "is_current_version")
    return {
        "name": _pick(blob, "name") or "",
        "version": _pick(blob, "versionId", "version_id") or "",
        "current": bool(current) if current is not None else None,
        "created": created or "",
        "mode": str(mode).lower(),
        "expiry": expiry or "",
        "expiry_epoch": olympos_epoch(expiry) if expiry else 0,
    }


def olympos_lifecycle_runs(events):
    """One entry per lifecycle run from LifecyclePolicyCompleted events, oldest first, each event once.

    An observation reads the same event again until it leaves the queue. errorList is a string on a real
    account, and empty even when a lock refused a delete: such a run shows only as CompletedWithError with a
    successCount below totalObjectsCount. Returns {at, status, ok, total, errors, text}."""
    runs, seen = [], set()
    for e in sorted(events or [], key=lambda e: str(e.get("eventTime", ""))):
        if e.get("id") in seen:
            continue
        seen.add(e.get("id"))
        data = e.get("data") or {}
        d = data.get("deleteSummary") or {}
        errors = d.get("errorList") or []
        errors = [errors] if isinstance(errors, str) else list(errors)
        status = (data.get("policyRunSummary") or {}).get("completionStatus") or "no status"
        at = str(data.get("scheduleTime") or e.get("eventTime") or "")[:16]
        ok, total = d.get("successCount", 0), d.get("totalObjectsCount", 0)
        runs.append({"at": at, "status": status, "ok": ok, "total": total, "errors": errors,
                     "text": "%s %s, %s of %s deleted" % (at, status, ok, total)})
    return runs


class FilterModule(object):
    def filters(self):
        return {
            "olympos_epoch": olympos_epoch,
            "olympos_iso": olympos_iso,
            "olympos_rfc1123": olympos_rfc1123,
            "olympos_minute": olympos_minute,
            "olympos_error_code": olympos_error_code,
            "olympos_error_codes": olympos_error_codes,
            "olympos_first_line": olympos_first_line,
            "olympos_event": olympos_event,
            "olympos_policy": olympos_policy,
            "olympos_lifecycle_runs": olympos_lifecycle_runs,
        }
