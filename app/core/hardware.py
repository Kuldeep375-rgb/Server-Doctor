"""Server Doctor — stable hardware fingerprint (Workstream B, 2026-11-18).

The fingerprint identifies this Master installation to the vendor
License Manager. Format: ``SD-HW-XXXX-XXXX-XXXX-XXXX`` (16 hex chars
in 4 groups of 4), derived from a SHA256 over the available machine
sources so the raw identifiers never leave the machine.

Linux sources (in order): DMI product_uuid, /etc/machine-id, primary
disk serial, primary MAC address (interface owning the default route,
never loopback). Windows sources (best effort): CS product UUID, disk
serial, MAC — each guarded with a timeout.

Stability rule: the computed fingerprint is persisted in
``license_vault`` on first computation and reused on later boots, so
the value stays identical even if a source flaps or disappears. A
stored value that does not match the current 4-group format (e.g. the
older 3-group key from ``app/core/hardware_id.py``) is recomputed once
and replaced, because the License Manager expects the 4-group form.

This module never raises for a missing source: unreadable sources are
skipped, and when no source is readable at all it falls back to the
stored value or a clearly-marked generated value, and logs the fact.
"""

import hashlib
import logging
import os
import re
import secrets
import subprocess

logger = logging.getLogger(__name__)

_HW_KEY_RE = re.compile(r"^SD-HW-[0-9A-F]{4}-[0-9A-F]{4}-[0-9A-F]{4}-[0-9A-F]{4}$")

_PLACEHOLDER_UUIDS = {
    "",
    "00000000-0000-0000-0000-000000000000",
    "ffffffff-ffff-ffff-ffff-ffffffffffff",
    "FFFFFFFF-FFFF-FFFF-FFFF-FFFFFFFFFFFF",
}


def _read_text_file(path):
    """Read a small text file, stripped. Returns "" when unreadable."""
    try:
        with open(path, "r", encoding="utf-8", errors="ignore") as handle:
            return handle.read().strip()
    except Exception:
        return ""


def _linux_disk_serial():
    """Serial of the first disk with one, via sysfs. Never raises."""
    try:
        block_dir = "/sys/block"
        names = sorted(os.listdir(block_dir))
    except Exception:
        return ""
    for name in names:
        # Skip partitions (sda1), loop and RAM devices.
        if name.startswith(("loop", "ram", "dm-")):
            continue
        if name and name[-1].isdigit() and not name.startswith("nvme"):
            continue
        serial = _read_text_file(os.path.join(block_dir, name, "device", "serial"))
        if serial:
            return serial
    return ""


def _linux_primary_mac():
    """MAC of the interface owning the default route. Never raises."""
    try:
        iface = ""
        with open("/proc/net/route", "r", encoding="utf-8", errors="ignore") as handle:
            lines = handle.readlines()
        for line in lines[1:]:
            fields = line.split()
            if len(fields) >= 2 and fields[1] == "00000000":
                iface = fields[0]
                break
        if not iface or iface == "lo":
            return ""
        mac = _read_text_file("/sys/class/net/%s/address" % iface)
        if mac and mac != "00:00:00:00:00:00":
            return mac
    except Exception:
        pass
    return ""


def _windows_sources():
    """Best-effort Windows identifiers via wmic. Fully guarded: every
    call has a timeout and any failure yields no source, never an
    exception. Returns a dict of the sources that could be read."""
    sources = {}
    commands = (
        ("product_uuid", ["wmic", "csproduct", "get", "uuid"]),
        ("disk_serial", ["wmic", "diskdrive", "get", "serialnumber"]),
        ("mac", ["wmic", "nic", "where", "NetEnabled=true", "get", "MACAddress"]),
    )
    for key, cmd in commands:
        try:
            proc = subprocess.run(
                cmd, capture_output=True, text=True, timeout=5,
                creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0),
            )
            lines = [ln.strip() for ln in (proc.stdout or "").splitlines()
                     if ln.strip() and ln.strip().lower() not in
                     ("uuid", "serialnumber", "macaddress")]
            value = lines[0] if lines else ""
            if value and value.lower() not in ("", "none"):
                sources[key] = value
        except Exception:
            continue
    return sources


def collect_fingerprint_sources():
    """Collect the available machine sources. Never raises; returns a
    dict that may be empty when nothing is readable."""
    sources = {}
    try:
        if os.name == "nt":
            return _windows_sources()
        product_uuid = _read_text_file("/sys/class/dmi/id/product_uuid")
        if product_uuid and product_uuid not in _PLACEHOLDER_UUIDS:
            sources["product_uuid"] = product_uuid
        machine_id = _read_text_file("/etc/machine-id")
        if machine_id:
            sources["machine_id"] = machine_id
        disk_serial = _linux_disk_serial()
        if disk_serial:
            sources["disk_serial"] = disk_serial
        mac = _linux_primary_mac()
        if mac:
            sources["mac"] = mac
    except Exception as exc:  # Defensive: collection must never crash boot.
        logger.warning("Hardware fingerprint collection failed: %s", exc)
    return sources


def format_fingerprint(digest_hex):
    """Format the first 16 hex chars of a digest as SD-HW-XXXX-XXXX-XXXX-XXXX."""
    part = digest_hex[:16].upper()
    return "SD-HW-%s-%s-%s-%s" % (part[0:4], part[4:8], part[8:12], part[12:16])


def compute_fingerprint():
    """Compute the fingerprint from the currently readable sources.

    Returns (fingerprint, sources_used, generated). ``generated`` is
    True only when no source at all was readable — the value is then a
    random one, clearly marked in the log, and it is still persisted
    so later boots reuse it instead of generating a new one each time.
    Never raises.
    """
    try:
        sources = collect_fingerprint_sources()
    except Exception as exc:  # pragma: no cover - defence in depth
        logger.warning("Hardware fingerprint collection failed: %s", exc)
        sources = {}
    if sources:
        material = "|".join(
            "%s=%s" % (key, sources[key]) for key in sorted(sources)
        )
        digest = hashlib.sha256(material.encode("utf-8")).hexdigest()
        return format_fingerprint(digest), sources, False
    logger.warning(
        "No hardware fingerprint source is readable; using a generated "
        "fingerprint. It will be persisted and reused, but it is not "
        "tied to this machine's hardware."
    )
    digest = hashlib.sha256(secrets.token_bytes(32)).hexdigest()
    return format_fingerprint(digest), {}, True


def get_stored_hardware_key():
    """Return the persisted fingerprint from license_vault, or ""."""
    try:
        from app.core.db import get_license_data
        data = get_license_data() or {}
        return str(data.get("hw_key") or "").strip().upper()
    except Exception as exc:
        logger.warning("Could not read stored hardware key: %s", exc)
        return ""


def _persist_hardware_key(fingerprint):
    """Persist the fingerprint in license_vault. Best effort; a
    failure is logged and does not raise."""
    try:
        from app.core.db import save_hardware_key
        save_hardware_key(fingerprint)
    except Exception as exc:
        logger.warning("Could not persist hardware fingerprint: %s", exc)


def get_hardware_key():
    """Return the stable hardware fingerprint for this installation.

    Reuses the persisted value when it matches the current format;
    otherwise computes it from the machine sources, persists it, and
    returns it. Never raises — on any failure it returns a generated
    value (logged) rather than crashing the caller.
    """
    try:
        stored = get_stored_hardware_key()
        if stored and _HW_KEY_RE.match(stored):
            return stored
        if stored:
            logger.warning(
                "Stored hardware key %r does not match the current "
                "SD-HW-XXXX-XXXX-XXXX-XXXX format; recomputing it.",
                stored,
            )
        fingerprint, _sources, generated = compute_fingerprint()
        if generated:
            logger.warning("Using generated hardware fingerprint %s", fingerprint)
        _persist_hardware_key(fingerprint)
        return fingerprint
    except Exception as exc:  # pragma: no cover - defence in depth
        logger.warning("Hardware fingerprint failed, using generated value: %s", exc)
        return format_fingerprint(hashlib.sha256(secrets.token_bytes(32)).hexdigest())


# --- Round 4 (2026-11-21): current-machine fingerprint -----------------
# The stored fingerprint above is deliberately stable: it is reused
# even if a source flaps, so the value never changes under a running
# installation. That stability hides a real hardware change — a new
# server or a replaced LAN card — from the License Manager, because
# every verify/activate call would keep sending the OLD fingerprint
# and the Manager would keep accepting the OLD key. The re-registration
# flow needs the opposite: verify/activate must send the fingerprint
# the machine has RIGHT NOW. These two helpers do that without
# touching the stability rule: they compute fresh, persist nothing,
# and never change what get_hardware_key() returns.

def get_current_hardware_key():
    """Compute the hardware fingerprint from the machine's CURRENT
    sources, without reading or writing the persisted value.

    This is the fingerprint verify/activate must send to the License
    Manager: when the server or the LAN card changed, this value
    changes with it, while get_hardware_key() would still return the
    stored (old) one. Never raises — when no source is readable at
    all, falls back to the stored value (or "" when there is none)
    instead of inventing a random fingerprint that the Manager would
    reject as a hardware change.
    """
    try:
        fingerprint, _sources, generated = compute_fingerprint()
        if generated:
            stored = get_stored_hardware_key()
            if stored:
                return stored
            return ""
        return fingerprint
    except Exception as exc:  # pragma: no cover - defence in depth
        logger.warning("Current hardware fingerprint failed: %s", exc)
        try:
            return get_stored_hardware_key()
        except Exception:
            return ""


def hardware_key_changed():
    """True when the machine's CURRENT fingerprint differs from the
    persisted one — i.e. the server changed or the LAN card changed
    since activation. False when there is no stored key yet, when the
    fingerprints agree, or when no source is readable (a generated
    fingerprint is not evidence of a hardware change). Never raises.
    """
    try:
        stored = get_stored_hardware_key()
        if not stored:
            return False
        fingerprint, _sources, generated = compute_fingerprint()
        if generated:
            return False
        return fingerprint != stored
    except Exception as exc:  # pragma: no cover - defence in depth
        logger.warning("Hardware-change check failed: %s", exc)
        return False


def is_valid_fingerprint(value):
    """True when the value matches SD-HW-XXXX-XXXX-XXXX-XXXX."""
    return bool(value) and bool(_HW_KEY_RE.match(str(value).strip().upper()))
