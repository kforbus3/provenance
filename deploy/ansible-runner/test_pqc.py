"""The runner's OpenSSH client follows Provenance's post-quantum mode.

Under require the backend's gateway refuses classical key exchange; a playbook run
that still offered it would be the one path around the setting. Run with
`python test_pqc.py` (make ansible-runner-test).
"""
import sys
import types

# app.py imports fastapi/pydantic at module level; the functions under test need
# neither, so stub what is missing rather than install a web stack to test a list.
for name in ("fastapi", "fastapi.responses", "pydantic", "pydantic.alias_generators"):
    if name not in sys.modules:
        try:
            __import__(name)
        except ImportError:
            mod = types.ModuleType(name)
            sys.modules[name] = mod

import app  # noqa: E402


def lines_for(mode):
    return app._common("/tmp/kh", mode)


def test_require_offers_only_hybrids():
    got = lines_for("require")
    kex = [l.strip() for l in got if l.strip().startswith("KexAlgorithms")]
    assert kex == ["KexAlgorithms " + app.PQC_REQUIRE_KEX], got
    for name in app.PQC_REQUIRE_KEX.split(","):
        assert "mlkem" in name or "sntrup" in name, name


def test_off_and_prefer_leave_the_client_default():
    # OpenSSH 10 already offers ML-KEM first; naming a list here would only freeze it.
    for mode in ("off", "prefer", ""):
        assert not [l for l in lines_for(mode) if "KexAlgorithms" in l], mode


if __name__ == "__main__":
    test_require_offers_only_hybrids()
    test_off_and_prefer_leave_the_client_default()
    print("ok: ansible-runner post-quantum tests")
