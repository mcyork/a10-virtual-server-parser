"""Parse @pool hints from aFlex scripts (Tcl-based).

aFlex comment spec for pool discovery:

    # @pool: <service-group-name>
    # @pool: <service-group-name> condition=<human-readable description>

Examples inside an aFlex script:
    # @pool: SG_WEB_443 condition=default
    # @pool: SG_WEB_LEGACY condition=URI starts_with /legacy
    # @pool: SG_API_INTERNAL condition=client_addr 10.0.0.0/8

Rules:
  - Line must start with optional whitespace, then # @pool:
  - Pool name is the next non-whitespace token after the colon
  - Everything after condition= is a free-text hint (not parsed semantically)
  - Multiple @pool lines per script = multiple possible backends
  - Scripts without @pool hints are reported as unresolved
"""

import re

POOL_HINT_RE = re.compile(
    r"^\s*#\s*@pool:\s*(\S+)(?:\s+condition=(.+))?$",
    re.MULTILINE,
)


def parse_aflex_hints(script_text: str) -> list[dict]:
    """Extract @pool hints from aFlex script text.

    Returns list of {"pool": "SG_NAME", "condition": "description or empty"}.
    """
    hints = []
    for match in POOL_HINT_RE.finditer(script_text):
        hints.append({
            "pool": match.group(1),
            "condition": (match.group(2) or "").strip(),
        })
    return hints


def parse_aflex_file(path: str) -> list[dict]:
    """Read an aFlex file and extract pool hints."""
    with open(path) as f:
        return parse_aflex_hints(f.read())
