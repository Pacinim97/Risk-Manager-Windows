"""Client NVD API 2.0: recupera descrizione, CVSS e riferimenti di una CVE ufficiale.
Solo libreria standard. Cache in memoria e pausa tra le richieste per rispettare
i limiti NVD (molto piu' stretti senza API key: esporta NVD_API_KEY).
"""
from __future__ import annotations

import json
import logging
import re
import threading
import time
import urllib.error
import urllib.parse
import urllib.request

import config
from core.modelli import CVEInfo

log = logging.getLogger("risk_assessment")

_CVE_RE = re.compile(r"^CVE-\d{4}-\d{4,}$")
_cache: dict[str, CVEInfo | None] = {}
_lock = threading.Lock()
_ultima_richiesta = 0.0


class NvdNonDisponibile(Exception):
    """NVD irraggiungibile o limite di richieste superato (non significa 'CVE inesistente')."""


def http_json(url: str, headers: dict | None = None, timeout: int | None = None) -> dict:
    """GET che restituisce JSON. Solleva le eccezioni di urllib/json."""
    req = urllib.request.Request(
        url, headers={"User-Agent": "risk-assessment/1.0", **(headers or {})}
    )
    with urllib.request.urlopen(req, timeout=timeout or config.HTTP_TIMEOUT_S) as risposta:
        return json.load(risposta)


def _rispetta_limite() -> None:
    global _ultima_richiesta
    pausa = config.NVD_PAUSA_CON_KEY_S if config.NVD_API_KEY else config.NVD_PAUSA_SENZA_KEY_S
    with _lock:
        attesa = _ultima_richiesta + pausa - time.monotonic()
        if attesa > 0:
            time.sleep(attesa)
        _ultima_richiesta = time.monotonic()


def _estrai_info(voce: dict) -> CVEInfo:
    cve = voce["cve"]
    descrizione = next(
        (d["value"] for d in cve.get("descriptions", []) if d.get("lang") == "en"), ""
    )
    cvss, vettore = None, ""
    metriche = cve.get("metrics", {})
    for chiave in ("cvssMetricV40", "cvssMetricV31", "cvssMetricV30", "cvssMetricV2"):
        lista = metriche.get(chiave)
        if lista:
            primaria = next((m for m in lista if m.get("type") == "Primary"), lista[0])
            dati = primaria.get("cvssData", {})
            cvss, vettore = dati.get("baseScore"), dati.get("vectorString", "")
            break

    riferimenti = cve.get("references", [])
    url_fix = [
        r["url"] for r in riferimenti
        if r.get("url") and {"Patch", "Vendor Advisory"} & set(r.get("tags", []))
    ]
    altri = [r["url"] for r in riferimenti if r.get("url") and r["url"] not in url_fix]
    return CVEInfo(
        cve_id=cve["id"],
        descrizione=descrizione,
        cvss=cvss,
        vettore=vettore,
        fix=" ".join(url_fix[:3]),
        riferimenti=(url_fix + altri)[:8],
    )


def get_cve(cve_id: str) -> CVEInfo | None:
    """CVEInfo ufficiale da NVD, oppure None se NVD non conosce quell'ID.
    Solleva NvdNonDisponibile se NVD non risponde (rete, 403/429, 5xx).
    """
    cve_id = cve_id.strip().upper()
    if not _CVE_RE.match(cve_id):
        return None
    if cve_id in _cache:
        return _cache[cve_id]

    _rispetta_limite()
    url = f"{config.NVD_URL}?{urllib.parse.urlencode({'cveId': cve_id})}"
    headers = {"apiKey": config.NVD_API_KEY} if config.NVD_API_KEY else {}
    try:
        dati = http_json(url, headers)
    except urllib.error.HTTPError as exc:
        if exc.code == 404:
            _cache[cve_id] = None
            return None
        raise NvdNonDisponibile(f"NVD HTTP {exc.code}") from exc
    except (urllib.error.URLError, TimeoutError, OSError, ValueError) as exc:
        raise NvdNonDisponibile(str(exc)) from exc

    vulnerabilita = dati.get("vulnerabilities", [])
    info = _estrai_info(vulnerabilita[0]) if vulnerabilita else None
    _cache[cve_id] = info
    return info
