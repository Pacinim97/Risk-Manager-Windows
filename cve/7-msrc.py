"""Arricchimento MSRC (Microsoft Security Update Guide, API CVRF v3.0).

Scopo: su Windows l'agent di Windows Update spesso segnala la KB mancante ma NON i CVE
che quella KB corregge. NVD non sa fare KB -> CVE. L'API MSRC sì: per ogni bollettino
mensile (CVRF) elenca le vulnerabilità con CVE, CVSS, stato "sfruttato" e le KB che le
correggono. Qui si scaricano gli ultimi N mesi, si costruisce l'indice KB -> CVE e si
arricchiscono i finding dell'OS che hanno una KB ma nessun (o pochi) CVE.

È una FONTE DI CONFRONTO ufficiale e gratuita, complementare a NVD/KEV/EPSS. Degrada
senza errori: se l'API non risponde, i finding restano com'erano (come per NVD).

Riferimento: https://api.msrc.microsoft.com (Security Update Guide, formato CVRF/CSAF).
"""
from __future__ import annotations

import logging
import re
from datetime import date, datetime
from typing import Iterable

import config
from core.modelli import CVEInfo, Finding

from .nvd_client import http_json

log = logging.getLogger("risk_assessment")

_MESI = ["Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"]
_KB_RE = re.compile(r"KB(\d{5,})", re.IGNORECASE)


def _val(x):
    """I campi CVRF JSON sono spesso {'Value': ...}: estrae il valore."""
    if isinstance(x, dict):
        return x.get("Value", "")
    return x if x is not None else ""


def _mesi_da_coprire(oggi: date, n: int) -> list[str]:
    out, anno, mese = [], oggi.year, oggi.month
    for _ in range(max(1, n)):
        out.append(f"{anno}-{_MESI[mese - 1]}")
        mese -= 1
        if mese == 0:
            mese, anno = 12, anno - 1
    return out


def _kb_dei_finding(finding: list[Finding]) -> set[str]:
    kb: set[str] = set()
    for f in finding:
        for m in _KB_RE.findall(str(f.extra.get("kb", ""))):
            kb.add(m)                      # solo il numero, senza "KB"
        for m in _KB_RE.findall(f.titolo):
            kb.add(m)
    return kb


def _indice_cvrf(doc: dict) -> dict[str, dict]:
    """Da un documento CVRF costruisce KB(numero) -> {cve -> info-grezze}."""
    per_kb: dict[str, dict] = {}
    for v in doc.get("Vulnerability", []) or []:
        cve = _val(v.get("CVE")) or v.get("CVE")
        if not isinstance(cve, str) or not cve.upper().startswith("CVE-"):
            continue
        titolo = _val(v.get("Title"))
        cvss = None
        for s in v.get("CVSSScoreSets", []) or []:
            if s.get("BaseScore") is not None:
                try:
                    cvss = float(s["BaseScore"]); break
                except (TypeError, ValueError):
                    pass
        exploited = False
        for t in v.get("Threats", []) or []:
            if t.get("Type") == 1:  # Exploit Status
                if "exploited:yes" in str(_val(t.get("Description"))).lower():
                    exploited = True
        kbs: set[str] = set()
        for r in v.get("Remediations", []) or []:
            desc = str(_val(r.get("Description"))).strip()
            if desc.isdigit():
                kbs.add(desc)
            else:
                for m in _KB_RE.findall(desc):
                    kbs.add(m)
        info = {"cve": cve.upper(), "titolo": titolo, "cvss": cvss, "exploited": exploited}
        for kb in kbs:
            per_kb.setdefault(kb, {})[cve.upper()] = info
    return per_kb


def _scarica_indice(oggi: date) -> dict[str, dict]:
    """Scarica gli ultimi mesi di CVRF e unisce gli indici KB -> CVE. {} se niente."""
    indice: dict[str, dict] = {}
    for id_mese in _mesi_da_coprire(oggi, config.MSRC_MESI_INDIETRO):
        url = f"{config.MSRC_URL}/{id_mese}?api-version={config.MSRC_API_VERSION}"
        try:
            doc = http_json(url, headers={"Accept": "application/json"}, timeout=config.MSRC_TIMEOUT_S)
        except Exception as exc:  # 404 (mese non ancora pubblicato), rete, formato
            log.info("MSRC %s non disponibile: %s", id_mese, str(exc)[:80])
            continue
        parziale = _indice_cvrf(doc)
        for kb, cvemap in parziale.items():
            indice.setdefault(kb, {}).update(cvemap)
    return indice


def arricchisci(finding: Iterable[Finding], dati: dict | None = None) -> list[Finding]:
    """Aggiunge ai finding dell'OS i CVE (con CVSS e stato sfruttato) mappati dalle loro KB."""
    finding = list(finding)
    kb_cercate = _kb_dei_finding(finding)
    if not kb_cercate:
        return finding  # nessuna KB da risolvere: niente da fare

    oggi = date.today()
    try:
        if dati:
            oggi = datetime.fromisoformat(str(dati.get("meta", {}).get("generato_il"))).date()
    except Exception:
        pass

    indice = _scarica_indice(oggi)
    if not indice:
        for f in finding:
            if f.extra.get("kb"):
                f.extra["msrc_disponibile"] = False
        return finding

    for f in finding:
        kb_finding = set(_KB_RE.findall(str(f.extra.get("kb", "")))) | set(_KB_RE.findall(f.titolo))
        if not kb_finding:
            continue
        gia = {i.cve_id.upper() for i in f.cve_info}
        trovati: list[str] = []
        for kb in kb_finding:
            for cve, info in indice.get(kb, {}).items():
                trovati.append(cve)
                if cve in gia:
                    # completa il CVSS se NVD non l'aveva dato
                    for ci in f.cve_info:
                        if ci.cve_id.upper() == cve:
                            if ci.cvss is None and info["cvss"] is not None:
                                ci.cvss = info["cvss"]; ci.fonte_cvss = "MSRC"
                            ci.msrc_exploited = ci.msrc_exploited or info["exploited"]
                    continue
                nuovo = CVEInfo(
                    cve_id=cve,
                    descrizione=info["titolo"] or "",
                    cvss=info["cvss"],
                    in_kev=False,
                    msrc_exploited=info["exploited"],
                    fonte_cvss="MSRC" if info["cvss"] is not None else "",
                    fix=f"KB{kb}",
                    riferimenti=[f"https://msrc.microsoft.com/update-guide/vulnerability/{cve}"],
                )
                f.cve_info.append(nuovo)
                gia.add(cve)
        if trovati:
            f.cve_ids = sorted(set(f.cve_ids) | set(trovati))
            f.fonti.add("msrc")
            f.extra["msrc_cve"] = sorted(set(trovati))
    return finding
