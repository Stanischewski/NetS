"""Was laeuft hier eigentlich: Version, Herkunft, Lizenz, Komponenten.

Die Frage "welche Version ist installiert?" kommt spaetestens bei der ersten
Fehlermeldung -- ein Fehler, der laengst behoben ist, sieht in einer alten
Installation genauso aus wie ein neuer. Deshalb steht das hier an einer
Stelle, statt dass man es sich aus dpkg, pip und git zusammensuchen muss.

Die Pruefung auf eine neuere Version ist die einzige Stelle, an der NetS von
sich aus nach draussen spricht: genau eine Anfrage an die GitHub-API, nur
wenn jemand die Info-Seite oeffnet, und eine Stunde lang gepuffert.
"""

from __future__ import annotations

import os
import platform
import re
import shutil
import sqlite3
import sys
import time
from importlib import metadata
from pathlib import Path

import httpx

from . import __license__, __repository__, __version__, util

PACKAGE_DIR = Path(__file__).resolve().parent
STARTED = int(time.time())

#: Wie lange ein Pruefergebnis gilt. Die unangemeldete GitHub-API erlaubt
#: 60 Anfragen je Stunde und Adresse -- das reicht bei weitem.
LATEST_TTL = 3600
#: Ein Fehlschlag (offline, Proxy) wird kuerzer gemerkt, aber nicht bei
#: jedem Oeffnen der Seite wiederholt.
ERROR_TTL = 300

_latest: dict = {}

_LICENSE_FILES = (
    PACKAGE_DIR.parent / "LICENSE",            # Quellbaum, /opt/nets
    Path("/usr/share/doc/nets/copyright"),     # Debian-Paket
)

#: (Modul, Zweck) -- Python-Abhaengigkeiten.
_COMPONENTS = (
    ("scapy", "Mitschnitt und Paketanalyse"),
    ("fastapi", "REST-API"),
    ("uvicorn", "Webserver"),
    ("httpx", "Adapter-Abfragen, Weboberflächen-Suche"),
)

#: (Programm, Zweck, Pflicht?) -- externe Werkzeuge.
_TOOLS = (
    ("ip", "Interfaces, Nachbarschaftscache, Routing", True),
    ("snmpbulkwalk", "SNMP-Adapter (Paket snmp)", False),
    ("nmap", "optionale Dienst- und OS-Erkennung", False),
    ("ping", "geroutete Sweeps (sonst nur TCP)", False),
)


def parse_version(value: str | None) -> tuple[int, ...]:
    """"v0.1.2" -> (0, 1, 2). Paketrevision und Zusaetze zaehlen nicht."""
    core = re.split(r"[-+~ ]", (value or "").strip().lstrip("vV"), maxsplit=1)[0]
    return tuple(int(p) for p in re.findall(r"\d+", core))


def compare(installed: str, latest: str) -> int:
    """<0: es gibt Neueres, 0: aktuell, >0: installiert ist neuer als das Release."""
    a, b = parse_version(installed), parse_version(latest)
    width = max(len(a), len(b))
    a, b = a + (0,) * (width - len(a)), b + (0,) * (width - len(b))
    return (a > b) - (a < b)


def _repo_slug() -> str:
    """"https://github.com/owner/name" -> "owner/name"."""
    return __repository__.rstrip("/").split("github.com/", 1)[-1]


def links() -> dict[str, str]:
    base = __repository__.rstrip("/")
    return {
        "repository": base,
        "releases": f"{base}/releases",
        "issues": f"{base}/issues",
        "readme": f"{base}#readme",
        "license": f"{base}/blob/main/LICENSE",
    }


def _git_revision(root: Path) -> dict | None:
    """Commit und Zweig, direkt aus .git gelesen -- git muss nicht installiert sein."""
    git = root / ".git"
    try:
        head = (git / "HEAD").read_text().strip()
    except OSError:
        return None
    if not head.startswith("ref:"):
        return {"commit": head[:12], "branch": None}
    ref = head.split(" ", 1)[1].strip()
    commit = None
    try:
        commit = (git / ref).read_text().strip()
    except OSError:
        try:
            for line in (git / "packed-refs").read_text().splitlines():
                if line.endswith(" " + ref):
                    commit = line.split(" ", 1)[0]
                    break
        except OSError:
            pass
    return {"commit": commit[:12] if commit else None,
            "branch": ref.removeprefix("refs/heads/")}


def installation() -> dict:
    """Wie NetS hier installiert ist -- davon haengt ab, wie man aktualisiert."""
    code = str(PACKAGE_DIR)
    if code.startswith("/usr/lib/python3/dist-packages"):
        return {"kind": "deb", "label": "Debian-Paket", "path": code}
    if sys.prefix != getattr(sys, "base_prefix", sys.prefix):
        return {"kind": "venv", "label": "virtuelle Umgebung", "path": str(PACKAGE_DIR.parent),
                "python": sys.prefix}
    revision = _git_revision(PACKAGE_DIR.parent)
    if revision:
        return {"kind": "source", "label": "Quellbaum (git)", "path": str(PACKAGE_DIR.parent),
                **revision}
    return {"kind": "other", "label": "Python-Paket", "path": code}


def _component_version(module: str) -> str | None:
    try:
        return metadata.version(module)
    except metadata.PackageNotFoundError:
        pass
    try:
        return getattr(__import__(module), "__version__", None)
    except ImportError:
        return None


def _libpcap() -> bool | None:
    """Uebersetzt libpcap BPF-Filter? Ohne sie filtert der Sniffer in Python."""
    try:
        from scapy.arch.common import compile_filter

        compile_filter("arp", linktype=1)
        return True
    except Exception as exc:
        return False if "libpcap" in str(exc) else None


def _os_name() -> str | None:
    try:
        for line in Path("/etc/os-release").read_text().splitlines():
            if line.startswith("PRETTY_NAME="):
                return line.split("=", 1)[1].strip().strip('"')
    except OSError:
        pass
    return None


def license_text() -> str | None:
    for path in _LICENSE_FILES:
        try:
            text = path.read_text(encoding="utf-8")
        except OSError:
            continue
        if text.strip():
            return text.strip()
    return None


def info(db_path: str | None = None) -> dict:
    """Alles, was sich ohne Netzzugriff sagen laesst."""
    oui = util.oui_path()
    try:
        oui_mtime = int(oui.stat().st_mtime)
    except OSError:
        oui_mtime = None

    db_bytes = None
    if db_path:
        db_bytes = 0
        for suffix in ("", "-wal", "-shm"):
            try:
                db_bytes += os.path.getsize(db_path + suffix)
            except OSError:
                pass

    return {
        "name": "NetS",
        "version": __version__,
        "description": "Passives und aktives Netzwerk-Inventar mit Historie und Layer-2-Topologie",
        "license": __license__,
        "license_text": license_text(),
        "links": links(),
        "installation": installation(),
        "started": STARTED,
        "runtime": {
            "python": platform.python_version(),
            "os": _os_name(),
            "kernel": platform.release(),
            "sqlite": sqlite3.sqlite_version,
            "db_path": db_path,
            "db_bytes": db_bytes,
            "oui_entries": len(util._oui_table()),
            "oui_path": str(oui),
            "oui_updated": oui_mtime,
        },
        "components": [
            {"name": name, "version": _component_version(name), "purpose": purpose}
            for name, purpose in _COMPONENTS
        ],
        "tools": [
            {"name": name, "path": shutil.which(name), "purpose": purpose, "required": required}
            for name, purpose, required in _TOOLS
        ] + [{"name": "libpcap", "path": None, "available": _libpcap(),
              "purpose": "Kernel-Filter für den Sniffer (sonst mehr CPU)", "required": False}],
    }


async def latest_release(force: bool = False,
                         transport: httpx.AsyncBaseTransport | None = None) -> dict:
    """Die neueste veroeffentlichte Version laut GitHub.

    Gepuffert, damit das Oeffnen der Seite nicht jedes Mal nach draussen
    fragt. `force` umgeht den Puffer (Knopf "Erneut pruefen").
    """
    age = time.time() - _latest.get("checked_at", 0)
    ttl = ERROR_TTL if _latest.get("error") else LATEST_TTL
    if _latest and not force and age < ttl:
        return dict(_latest)

    result: dict = {"installed": __version__}
    try:
        async with httpx.AsyncClient(
            timeout=8.0, transport=transport, follow_redirects=True,
            headers={"Accept": "application/vnd.github+json",
                     # GitHub verlangt einen User-Agent; mehr als den
                     # Programmnamen erfaehrt dort niemand.
                     "User-Agent": f"NetS/{__version__}"},
        ) as client:
            resp = await client.get(f"https://api.github.com/repos/{_repo_slug()}/releases/latest")
        if resp.status_code == 404:
            result["error"] = "Es ist noch keine Version veröffentlicht."
        elif resp.status_code == 403 and resp.headers.get("x-ratelimit-remaining") == "0":
            result["error"] = "GitHub-Abfragelimit erreicht -- später erneut versuchen."
        else:
            resp.raise_for_status()
            data = resp.json()
            tag = str(data.get("tag_name") or "")
            result.update({
                "tag": tag,
                "version": tag.lstrip("vV"),
                "name": data.get("name") or tag,
                "url": data.get("html_url") or links()["releases"],
                "published_at": data.get("published_at"),
                "notes": (data.get("body") or "")[:4000],
                "assets": [a.get("name") for a in data.get("assets") or [] if a.get("name")],
            })
            order = compare(__version__, tag)
            result["state"] = ("update" if order < 0 else "current" if order == 0 else "ahead")
    except httpx.HTTPError as exc:
        result["error"] = f"GitHub nicht erreichbar ({type(exc).__name__}: {exc})"[:300]
    except ValueError as exc:
        result["error"] = f"Unerwartete Antwort von GitHub ({exc})"[:300]

    result["checked_at"] = int(time.time())
    _latest.clear()
    _latest.update(result)
    return dict(result)
