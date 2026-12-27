#!/usr/bin/env python3
"""
Server Doctor Installer Template Tests
=======================================
Ye test har template change ke baad chalao. Koi bhi template bug
(here-string, spacing, syntax) yahin pakda jayega.

Chalane ke liye: python3 tests/test_installers.py
"""
import ast
import os
import re
import sys
# Phase 1 (2026-11-16): repo-relative path so the tests run from a clean
# checkout. The old hardcoded '/root/server-doctor' path only worked on
# the Master machine.
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from app.api.installers import LINUX_AGENT_TEMPLATE, WINDOWS_AGENT_TEMPLATE

DUMMY = {
    "{{MASTER_URL_BASE}}": "http://192.168.56.20:8001",
    "{{SECURE_TOKEN}}": "TEST_TOKEN_12345",
    "{{AGENT_VERSION}}": "1.0",
    "{{MASTER_ALERT_API}}": "http://192.168.56.20:8001/api/v1/watchdog/alert",
    "{{MASTER_HEARTBEAT}}": "http://192.168.56.20:8001/api/v1/agent/heartbeat",
    "{{MASTER_RESULT_API}}": "http://192.168.56.20:8001/api/v1/agent/command_result",
    "{{MASTER_RESULT}}": "http://192.168.56.20:8001/api/v1/agent/command_result",
    "{{MASTER_ALERT_URL}}": "http://192.168.56.20:8001/api/v1/watchdog/alert",
    "{{MASTER_POLL}}": "http://192.168.56.20:8001/api/v1/agent/poll",
    "{{INSTALL_ID}}": "TESTINSTALLID1234",
    "{{ENROLL_CODE}}": "TESTCODE123",
}

def render(template):
    s = template
    for k, v in DUMMY.items():
        s = s.replace(k, v)
    return s

def test_no_placeholders():
    """Koi {{...}} placeholder unreplaced nahi rehna chahiye"""
    for name, tmpl in [("Linux", LINUX_AGENT_TEMPLATE), ("Windows", WINDOWS_AGENT_TEMPLATE)]:
        rendered = render(tmpl)
        leftover = re.findall(r'\{\{[A-Z_]+\}\}', rendered)
        assert not leftover, f"{name}: Unreplaced placeholders: {leftover}"
    print("✅ No unreplaced placeholders")

def test_linux_python_syntax():
    """Linux agent ka Python code syntax-valid hona chahiye"""
    rendered = render(LINUX_AGENT_TEMPLATE)
    # Python code cat << 'PY_EOF' aur PY_EOF ke beech me hai
    m = re.search(r"cat << 'PY_EOF' > /opt/server-doctor/agent\.py\n(.*?)\nPY_EOF", rendered, re.DOTALL)
    assert m, "Python heredoc not found!"
    py_code = m.group(1)
    # {{...}} already replaced, ab syntax check
    try:
        ast.parse(py_code)
    except SyntaxError as e:
        raise AssertionError(f"Linux agent Python syntax error: {e}")
    print("✅ Linux agent Python syntax OK")

def test_windows_here_string():
    """Windows installer ka here-string sahi closed hona chahiye"""
    rendered = render(WINDOWS_AGENT_TEMPLATE)
    # $AgentLogic = @' ... '@ pattern
    opens = len(re.findall(r"\$AgentLogic\s*=\s*@'", rendered))
    closes = len(re.findall(r"^'@\s*$", rendered, re.MULTILINE))
    assert opens == closes and opens > 0, f"Here-string mismatch: open={opens}, close={closes}"
    print("✅ Windows here-string balanced")

def test_windows_known_bad_patterns():
    """Wo patterns jo pehle bugs bane — dobara nahi aane chahiye"""
    rendered = render(WINDOWS_AGENT_TEMPLATE)
    # Inner agent.ps1 nikalo
    m = re.search(r"\$AgentLogic\s*=\s*@'\n(.*?)\n'@\s*$", rendered, re.DOTALL | re.MULTILINE)
    assert m, "Inner agent.ps1 not found!"
    inner = m.group(1)
    
    bad_patterns = [
        (r'in\$', "in$ (should be 'in $')"),
        (r'-\w+\$', "Missing space: -Param$var"),
        (r'\\vert\{\}', "Literal \\vert{} (should be |)"),
        (r'\\%', "Literal \\% (should be %)"),
        (r'foreach\s*\(\s*\$\w+\s+in\$', "foreach in$ bug"),
    ]
    for pat, desc in bad_patterns:
        found = re.findall(pat, inner)
        assert not found, f"Bad pattern found: {desc} -> {found[:3]}"
    print("✅ Windows known-bad patterns: none found")

def test_rotate_secret_handler():
    """Roadmap Phase 0: both agents handle the migration command —
    store the issued per-agent secret in config and confirm with
    SECRET_STORED, so the master can activate the migration."""
    for name, tmpl in [("Linux", LINUX_AGENT_TEMPLATE), ("Windows", WINDOWS_AGENT_TEMPLATE)]:
        rendered = render(tmpl)
        assert "rotate_secret" in rendered, f"{name}: rotate_secret handler missing!"
        assert "SECRET_STORED" in rendered, f"{name}: SECRET_STORED confirmation missing!"
    print("✅ rotate_secret handler present in both agents")

def test_port5000_closed():
    """Roadmap Phase 0 (2026-11-17): the Linux agent local port is
    CLOSED. No listener, no ActionHandler, no agent_tokens push
    payload. set_rule/maintenance arrive over the authenticated
    heartbeat command channel instead (both templates handle them
    there). The transient ACME challenge server (port 80, one token
    path, auto-stops) is unrelated and stays."""
    rendered = render(LINUX_AGENT_TEMPLATE)
    assert "ActionHandler" not in rendered, "Port 5000 handler still present!"
    assert "agent_tokens" not in rendered, "Port 5000 push payload still present!"
    assert "HTTPServer(('0.0.0.0'" not in rendered, "Port 5000 listener still present!"
    print("✅ Port 5000 closed (no listener, no handler, no push payload)")

def test_install_id():
    """Har template me INSTALL_ID hona chahiye"""
    for name, tmpl in [("Linux", LINUX_AGENT_TEMPLATE), ("Windows", WINDOWS_AGENT_TEMPLATE)]:
        rendered = render(tmpl)
        assert "TESTINSTALLID1234" in rendered, f"{name}: INSTALL_ID not embedded"
        assert "{{INSTALL_ID}}" not in rendered, f"{name}: INSTALL_ID placeholder not replaced"
    print("✅ INSTALL_ID embedded in both templates")

def test_verify_tls():
    """VERIFY_TLS flag hona chahiye, verify=False nahi"""
    rendered = render(LINUX_AGENT_TEMPLATE)
    assert 'VERIFY_TLS' in rendered, "VERIFY_TLS flag missing!"
    assert 'verify=False' not in rendered, "Insecure verify=False still present!"
    print("✅ TLS verify secure")

if __name__ == "__main__":
    tests = [
        test_no_placeholders,
        test_linux_python_syntax,
        test_windows_here_string,
        test_windows_known_bad_patterns,
        test_port5000_closed,
        test_rotate_secret_handler,
        test_verify_tls,
        test_install_id,
    ]
    failed = 0
    for t in tests:
        try:
            t()
        except AssertionError as e:
            print(f"❌ {t.__name__}: {e}")
            failed += 1
        except Exception as e:
            print(f"💥 {t.__name__}: Unexpected error: {e}")
            failed += 1
    
    print(f"\n{'='*50}")
    if failed:
        print(f"FAILED: {failed}/{len(tests)} tests failed")
        sys.exit(1)
    print(f"SUCCESS: All {len(tests)} tests passed!")
