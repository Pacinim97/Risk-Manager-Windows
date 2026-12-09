"""Builder PDF multipagina condiviso dai report delle Fasi A e B (richiede reportlab).

    pip install reportlab

Interfaccia:  genera_pdf(percorso, titolo, sezioni)
  sezioni = [{"titolo": str, "blocchi": [blocco, ...]}, ...]   ogni sezione inizia su una nuova pagina
  blocco  = {"tipo": "paragrafo", "testo": str}
          | {"tipo": "elenco",    "voci": [str, ...]}
          | {"tipo": "tabella",   "intestazioni": [str, ...], "righe": [[str, ...], ...]}
Pagine A4 orizzontali (le griglie hanno molte colonne), intestazioni di tabella ripetute a ogni
pagina, celle P1-P4 colorate, numero di pagina nel piede.
"""
from __future__ import annotations

from datetime import datetime
from pathlib import Path
from xml.sax.saxutils import escape

from reportlab.lib import colors
from reportlab.lib.enums import TA_LEFT
from reportlab.lib.pagesizes import A4, landscape
from reportlab.lib.styles import ParagraphStyle, getSampleStyleSheet
from reportlab.lib.units import cm
from reportlab.platypus import PageBreak, Paragraph, SimpleDocTemplate, Spacer, Table, TableStyle

_PAGINA = landscape(A4)
_MARGINE = 1.5 * cm
_LARGHEZZA_UTILE = _PAGINA[0] - 2 * _MARGINE

_COLORE_PRIORITA = {
    "P1": colors.HexColor("#f4b6b6"),
    "P2": colors.HexColor("#f9d4a8"),
    "P3": colors.HexColor("#fbeea6"),
    "P4": colors.HexColor("#d5e8d4"),
}
_GRIGIO_INTESTAZIONE = colors.HexColor("#d9dee5")


def _stili() -> dict[str, ParagraphStyle]:
    base = getSampleStyleSheet()
    return {
        "titolo": ParagraphStyle("titolo", parent=base["Title"], fontSize=18, alignment=TA_LEFT, spaceAfter=4),
        "sottotitolo": ParagraphStyle("sottotitolo", parent=base["Normal"], textColor=colors.grey, spaceAfter=10),
        "sezione": ParagraphStyle("sezione", parent=base["Heading1"], fontSize=15, spaceAfter=8),
        "testo": ParagraphStyle("testo", parent=base["Normal"], fontSize=9.5, leading=13, spaceAfter=5),
        "voce": ParagraphStyle("voce", parent=base["Normal"], fontSize=9.5, leading=13,
                               leftIndent=14, bulletIndent=2, spaceAfter=2),
        # wordWrap CJK: spezza anche le stringhe lunghe senza spazi (URL, percorsi) nelle celle
        "cella": ParagraphStyle("cella", parent=base["Normal"], fontSize=8, leading=10, wordWrap="CJK"),
        "intestazione": ParagraphStyle("intestazione", parent=base["Normal"], fontSize=8, leading=10,
                                       fontName="Helvetica-Bold", wordWrap="CJK"),
    }


def _pulisci(testo: object) -> str:
    """Testo sicuro per i font base di PDF: escape XML, a capo, caratteri non Latin-1 sostituiti."""
    t = str(testo).encode("cp1252", errors="replace").decode("cp1252")
    return escape(t).replace("\n", "<br/>")


def _larghezze(intestazioni: list[str], righe: list[list[str]]) -> list[float]:
    """Larghezze proporzionali al contenuto (con minimo e massimo), sull'intera larghezza utile."""
    pesi = []
    for i, intest in enumerate(intestazioni):
        piu_lungo = max([len(str(intest))] + [len(str(r[i])) for r in righe if i < len(r)])
        minimo = len(str(intest)) + 3  # l'intestazione deve stare su una riga senza spezzarsi
        pesi.append(min(max(piu_lungo, minimo), 45))
    totale = sum(pesi)
    return [_LARGHEZZA_UTILE * p / totale for p in pesi]


def _tabella(blocco: dict, stili: dict[str, ParagraphStyle]) -> list:
    intestazioni = [str(h) for h in blocco["intestazioni"]]
    righe = [list(map(str, r)) for r in blocco.get("righe", [])]
    if not righe:
        return [Paragraph("Nessun dato.", stili["testo"])]

    dati = [[Paragraph(_pulisci(h), stili["intestazione"]) for h in intestazioni]]
    dati += [[Paragraph(_pulisci(c), stili["cella"]) for c in riga] for riga in righe]

    stile = [
        ("BACKGROUND", (0, 0), (-1, 0), _GRIGIO_INTESTAZIONE),
        ("GRID", (0, 0), (-1, -1), 0.4, colors.HexColor("#9aa3ad")),
        ("VALIGN", (0, 0), (-1, -1), "TOP"),
        ("LEFTPADDING", (0, 0), (-1, -1), 4), ("RIGHTPADDING", (0, 0), (-1, -1), 4),
        ("TOPPADDING", (0, 0), (-1, -1), 3), ("BOTTOMPADDING", (0, 0), (-1, -1), 3),
    ]
    for n, riga in enumerate(righe, start=1):  # colora la prima colonna se e' una priorita' (P1-P4)
        colore = _COLORE_PRIORITA.get(riga[0][:2]) if riga and riga[0][:1] == "P" else None
        if colore is not None:
            stile.append(("BACKGROUND", (0, n), (0, n), colore))

    tabella = Table(dati, colWidths=_larghezze(intestazioni, righe), repeatRows=1)
    tabella.setStyle(TableStyle(stile))
    return [tabella, Spacer(1, 8)]


def _blocco(blocco: dict, stili: dict[str, ParagraphStyle]) -> list:
    tipo = blocco.get("tipo")
    if tipo == "paragrafo":
        return [Paragraph(_pulisci(blocco.get("testo", "")), stili["testo"])]
    if tipo == "elenco":
        return [Paragraph(_pulisci(v), stili["voce"], bulletText="\u2022") for v in blocco.get("voci", [])] + [Spacer(1, 6)]
    if tipo == "tabella":
        return _tabella(blocco, stili)
    raise ValueError(f"Tipo di blocco sconosciuto: {tipo!r}")


def genera_pdf(percorso: Path, titolo: str, sezioni: list[dict]) -> Path:
    """Scrive il PDF in `percorso` (la cartella deve esistere: la crea core/paths.py)."""
    stili = _stili()
    generato = datetime.now().strftime("%d/%m/%Y %H:%M")
    titolo_pulito = titolo.encode("cp1252", errors="replace").decode("cp1252")

    def piede(canvas, doc) -> None:
        canvas.saveState()
        canvas.setFont("Helvetica", 8)
        canvas.setFillColor(colors.grey)
        canvas.drawString(_MARGINE, 0.8 * cm, titolo_pulito[:110])
        canvas.drawRightString(_PAGINA[0] - _MARGINE, 0.8 * cm, f"Pagina {doc.page}")
        canvas.restoreState()

    documento = SimpleDocTemplate(
        str(percorso), pagesize=_PAGINA, leftMargin=_MARGINE, rightMargin=_MARGINE,
        topMargin=_MARGINE, bottomMargin=1.6 * cm, title=titolo_pulito, author="risk-assessment",
    )

    storia: list = [
        Paragraph(_pulisci(titolo), stili["titolo"]),
        Paragraph(f"Generato il {generato}", stili["sottotitolo"]),
    ]
    for i, sezione in enumerate(sezioni):
        if i > 0:
            storia.append(PageBreak())
        storia.append(Paragraph(_pulisci(sezione.get("titolo", "")), stili["sezione"]))
        for blocco in sezione.get("blocchi", []):
            storia += _blocco(blocco, stili)

    documento.build(storia, onFirstPage=piede, onLaterPages=piede)
    return Path(percorso)
