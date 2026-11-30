"""Rapport client PDF (Qt, sans dépendance externe) et export JSON.

Structure : page de garde (dessinée) · synthèse (notes, chiffres clés) · plan
d'action (UN tableau, une ligne par problème, case à cocher et suivi) · pour
information · points conformes · points non vérifiés · fiche du pare-feu ·
règles analysées · tests réels · méthodologie. Chaque page de contenu porte un
en-tête (logo, poste, client) et un pied de page numéroté.
"""
from __future__ import annotations

import html
import json
import time
from pathlib import Path

from .analyze.engine import Analysis
from .analyze.model import CRIT, DOMAINS, DOMAIN_SHORT, INFO, MAJOR, MINOR, NOT_CHECKED, OK, SEVERITY, Finding
from .config import APP_NAME, APP_VERSION, AUTHOR, AUTHOR_URL
from .followup import color as fu_color, is_closed, label as fu_label

SEV_COLOR = {CRIT: "#c92a2a", MAJOR: "#e8590c", MINOR: "#d49a00", INFO: "#5b6879", OK: "#2b8a3e", NOT_CHECKED: "#868e96"}
SEV_TINT = {CRIT: "#fdf0f0", MAJOR: "#fef4ec", MINOR: "#fdf8e8", INFO: "#f3f5f8", OK: "#eef7f0", NOT_CHECKED: "#f3f5f8"}
NAVY = "#14233b"
ACCENT = "#f47c48"      # orange SCHMOCK
INK = "#1d2733"
MUTED = "#5b6879"
LINE = "#e3e8ee"


def _e(s) -> str:
    return html.escape(str(s or ""))


def score_color(sc: int) -> str:
    return "#2b8a3e" if sc >= 80 else "#e8590c" if sc >= 55 else "#c92a2a"


def verdict(sc: int) -> str:
    if sc >= 85:
        return "Bon état général"
    if sc >= 70:
        return "État correct, quelques points à corriger"
    if sc >= 50:
        return "Plusieurs problèmes à traiter"
    return "Protection insuffisante : intervention recommandée"


def diff(cur: Analysis, prev: Analysis | None) -> tuple[list, list]:
    """(nouveaux problèmes, problèmes résolus) par rapport à l'analyse précédente."""
    if not prev:
        return [], []
    a = {f.id: f for f in cur.problems}
    b = {f.id: f for f in prev.problems}
    return [a[k] for k in a if k not in b], [b[k] for k in b if k not in a]


def _plural(n: int, one: str, many: str) -> str:
    return f"{n} {one if n <= 1 else many}"


# ------------------------------------------------------------------ dessin
def _ring(p, cx: float, cy: float, r: float, width: float, value: int, color: str, font_px: float,
          track: str = "#e6ebf2", text_color: str | None = None, suffix_px: float = 0):
    """Jauge circulaire : piste + arc proportionnel à la note, note au centre."""
    from PySide6.QtCore import QPointF, QRectF, Qt
    from PySide6.QtGui import QColor, QFont, QPen

    p.save()
    p.setBrush(Qt.NoBrush)
    pen = QPen(QColor(track), width)
    p.setPen(pen)
    p.drawEllipse(QPointF(cx, cy), r, r)
    pen = QPen(QColor(color), width)
    pen.setCapStyle(Qt.RoundCap)
    p.setPen(pen)
    span = int(-360 * 16 * max(0, min(100, value)) / 100)
    if span:
        p.drawArc(QRectF(cx - r, cy - r, 2 * r, 2 * r), 90 * 16, span)
    f = QFont("Segoe UI")
    f.setPixelSize(max(1, int(font_px)))
    f.setWeight(QFont.Bold)
    p.setFont(f)
    p.setPen(QColor(text_color or color))
    if suffix_px:
        box = QRectF(cx - r, cy - r, 2 * r, 2 * r - suffix_px * 0.9)
        p.drawText(box, Qt.AlignCenter, str(value))
        f2 = QFont("Segoe UI")
        f2.setPixelSize(max(1, int(suffix_px)))
        p.setFont(f2)
        p.setPen(QColor(MUTED))
        p.drawText(QRectF(cx - r, cy + font_px * 0.32, 2 * r, suffix_px * 1.6), Qt.AlignHCenter | Qt.AlignTop, "/ 100")
    else:
        p.drawText(QRectF(cx - r, cy - r, 2 * r, 2 * r), Qt.AlignCenter, str(value))
    p.restore()


def _domains(analysis: Analysis) -> list[tuple[str, str]]:
    """Domaines notés dans cette analyse."""
    return [(d, label) for d, label in DOMAINS.items() if d in analysis.scores]


def _domain_rings_image(analysis: Analysis):
    """Image des trois jauges de domaine (insérée dans la synthèse)."""
    from PySide6.QtCore import QRectF, Qt
    from PySide6.QtGui import QColor, QFont, QImage, QPainter

    doms = _domains(analysis)
    W, H = 420 * len(doms), 420
    img = QImage(W, H, QImage.Format_ARGB32_Premultiplied)
    img.fill(Qt.transparent)
    p = QPainter(img)
    p.setRenderHint(QPainter.Antialiasing)
    col_w = W / len(doms)
    for i, (d, label) in enumerate(doms):
        s = int(analysis.scores.get(d, 0))
        cx = col_w * i + col_w / 2
        _ring(p, cx, 150, 112, 22, s, score_color(s), 92)
        f = QFont("Segoe UI")
        f.setPixelSize(36)
        f.setWeight(QFont.DemiBold)
        p.setFont(f)
        p.setPen(QColor(INK))
        p.drawText(QRectF(col_w * i, 290, col_w, 56), Qt.AlignCenter, label)
        fs = [x for x in analysis.findings if x.domain == d]
        parts = [f"{n} {lbl}" for n, lbl in ((sum(1 for x in fs if x.severity == CRIT), "crit."),
                                               (sum(1 for x in fs if x.severity == MAJOR), "maj."),
                                               (sum(1 for x in fs if x.severity == MINOR), "min.")) if n]
        f.setPixelSize(32)
        f.setWeight(QFont.Normal)
        p.setFont(f)
        p.setPen(QColor(MUTED))
        p.drawText(QRectF(col_w * i, 345, col_w, 50), Qt.AlignCenter, " · ".join(parts) or "aucun problème")
    p.end()
    return img


# ------------------------------------------------------------------ HTML
CSS = f"""
  body {{ font-family: 'Segoe UI'; font-size: 9pt; color: {INK}; }}
  p {{ margin: 0; }}
  h2 {{ font-size: 15pt; color: {NAVY}; font-weight: 600; margin: 0 0 2px 0; }}
  h3 {{ font-size: 11pt; color: {NAVY}; font-weight: 600; margin: 18px 0 6px 0; }}
  .muted {{ color: {MUTED}; }}
  .small {{ font-size: 8pt; }}
  .ev {{ font-family: 'Consolas'; font-size: 7.5pt; color: #6b7785; }}
  table.grid td {{ padding: 5px 8px; border-bottom: 1px solid {LINE}; vertical-align: top; }}
  td.lbl {{ color: {MUTED}; }}
  table.plan th {{ font-size: 7.5pt; color: {MUTED}; font-weight: 600; padding: 4px 6px; border-bottom: 1.5px solid {NAVY}; }}
  table.plan td {{ padding: 6px 6px; border-bottom: 1px solid {LINE}; vertical-align: top; }}
  table.planrow td {{ padding: 6px 6px; vertical-align: top; }}
"""


def _section(num: int, title: str, right: str = "", page_break: bool = False) -> str:
    """Titre de section (numéro, titre, note éventuelle à droite, filet) : un seul bloc
    de premier niveau pour que _keep_together le garde avec la suite."""
    pb = "page-break-before: always; " if page_break else ""
    tail = f"<td align='right' valign='bottom'>{right}</td>" if right else ""
    return (f"<table width='100%' cellspacing='0' cellpadding='0' style='{pb}margin-top:{0 if page_break else 22}px'><tr><td>"
            f"<table width='100%' cellspacing='0' cellpadding='0'><tr>"
            f"<td valign='bottom'><h2><span style='color:{ACCENT}'>{num:02d}</span>&nbsp;&nbsp;{_e(title)}</h2></td>{tail}</tr></table>"
            f"<table width='100%' cellspacing='0' cellpadding='0' style='margin-bottom:12px'><tr>"
            f"<td bgcolor='{NAVY}' width='12%' style='font-size:1.6pt'>&nbsp;</td><td bgcolor='{LINE}' style='font-size:1.6pt'>&nbsp;</td></tr></table>"
            f"</td></tr></table>")


H3_MARK = "\u2060"   # caractère invisible : repère des intertitres pour _keep_together


def _h3(title: str) -> str:
    """Intertitre dans son propre cadre, pour ne jamais rester seul en bas de page."""
    return (f"<table width='100%' cellspacing='0' cellpadding='0' style='margin-top:16px'><tr><td>"
            f"<p style='font-size:11pt; color:{NAVY}; font-weight:600; margin-bottom:6px'>{H3_MARK}{_e(title)}</p></td></tr></table>")


def _keep_together(doc, page_h: float, min_gap: float) -> None:
    """QTextDocument ne gère pas « page-break-inside: avoid » : une fiche coupée en bas
    de page (ou un titre seul en bas de page) est renvoyée en haut de la page suivante."""
    import re

    from PySide6.QtGui import QTextFormat

    lay = doc.documentLayout()
    brk = QTextFormat.PageBreak_AlwaysBefore

    def is_heading(fr) -> bool:
        inner = fr.childFrames()
        txt = fr.firstCursorPosition().block().text() or (inner[0].firstCursorPosition().block().text() if inner else "")
        return bool((txt or "").startswith(H3_MARK) or re.match(r"^\d\d\W", txt or ""))

    def set_break(fr, on: bool):
        fmt = fr.frameFormat()
        fmt.setPageBreakPolicy(brk if on else QTextFormat.PageBreak_Auto)
        fr.setFrameFormat(fmt)

    for _ in range(300):
        lay.documentSize()   # force la mise en page
        changed = False
        frames = doc.rootFrame().childFrames()
        for i, fr in enumerate(frames):
            r = lay.frameBoundingRect(fr)
            has_break = bool(fr.frameFormat().pageBreakPolicy() & brk)
            if has_break:
                # titre resté seul en bas de la page précédente : il part avec ce qui le suit
                if i and is_heading(frames[i - 1]) and not frames[i - 1].frameFormat().pageBreakPolicy() & brk:
                    pr = lay.frameBoundingRect(frames[i - 1])
                    if pr.top() % page_h >= 1 and int(pr.top() // page_h) < int(r.top() // page_h):
                        set_break(frames[i - 1], True)
                        set_break(fr, False)
                        changed = True
                        break
                continue
            if r.height() > page_h * 0.6 or r.top() % page_h < 1:   # trop grand, ou déjà en haut de page
                continue
            first, last = int(r.top() // page_h), int((r.bottom() - 1) // page_h)
            if first != last or (is_heading(fr) and (first + 1) * page_h - r.bottom() < min_gap):
                set_break(fr, True)
                changed = True
                break
        if not changed:
            return


def _group_head(grp) -> str:
    """Titre commun d'un groupe de constats (« Sortie sans restriction depuis 10.33.43.0/24 : #1 » … -> « Sortie sans
    restriction »)."""
    import os
    common = os.path.commonprefix([g.title for g in grp])
    if " : " in common:
        common = common.split(" : ", 1)[0]
    elif not common.endswith(" "):
        common = common.rsplit(" ", 1)[0]
    words = common.strip().rstrip(":").split()
    while words and words[-1].lower() in ("depuis", "vers", "à", "de", "du", "des", "sur", "pour", "le", "la", "les", "«"):
        words.pop()
    return " ".join(words) or grp[0].title.split(" : ", 1)[0]


def _group_item(g) -> str:
    """Ligne d'un constat dans un groupe : le détail s'il reprend déjà le nom de la règle, sinon titre spécifique + détail."""
    spec = g.title.split(" : ", 1)[1] if " : " in g.title else g.title
    det = (g.detail or "").strip()
    if det.startswith(spec) or (spec.split(" ")[0] and det.startswith(spec.split(" ")[0])):
        return det
    return spec + (f" — {det}" if det else "")


def _pill(text: str, bg: str, fg: str = "#ffffff") -> str:
    return (f"<span style='background-color:{bg}; color:{fg}; font-size:7.5pt; font-weight:600'>"
            f"&nbsp;&nbsp;{_e(text.upper())}&nbsp;&nbsp;</span>")


def _build_html(rec: dict, analysis: Analysis, rep: dict, prev: Analysis | None, add_img) -> str:
    m = analysis.machine
    sc = int(analysis.scores.get("global", 0))
    counts = analysis.counts()
    h = [f"<html><head><style>{CSS}</style></head><body>"]
    n = 1

    # --------------------------------------------------------------- synthèse
    h.append(_section(n, "Synthèse", page_break=False).replace("margin-top:22px", "margin-top:0px"))
    n += 1
    h.append(f"<p style='font-size:10pt'>Note globale <b style='color:{score_color(sc)}'>{sc} / 100</b> — "
             f"<span style='color:{score_color(sc)}'>{verdict(sc)}</span>.</p>")
    risks = analysis.risks
    kpis = [(counts[CRIT], "critique" if counts[CRIT] <= 1 else "critiques", SEV_COLOR[CRIT], SEV_TINT[CRIT]),
            (counts[MAJOR], "majeur" if counts[MAJOR] <= 1 else "majeurs", SEV_COLOR[MAJOR], SEV_TINT[MAJOR]),
            (counts[MINOR], "mineur" if counts[MINOR] <= 1 else "mineurs", SEV_COLOR[MINOR], SEV_TINT[MINOR]),
            (len(risks), "risque à venir" if len(risks) <= 1 else "risques à venir", "#8a5a00", "#fff8e1")]
    h.append("<table width='100%' cellspacing='6' cellpadding='0' style='margin-top:10px'><tr>")
    for val, lbl, c, tint in kpis:
        h.append(f"<td width='25%' bgcolor='{tint}' align='center' style='padding:10px 4px'>"
                 f"<p style='font-size:20pt; font-weight:700; color:{c if val else '#9aa5b1'}'>{val}</p>"
                 f"<p style='font-size:8.5pt; color:{MUTED}'>{lbl}</p></td>")
    h.append("</tr></table>")

    if prev:
        new, solved = diff(analysis, prev)
        ps = int(prev.scores.get("global", 0))
        delta = sc - ps
        dcol = "#2b8a3e" if delta > 0 else "#c92a2a" if delta < 0 else MUTED
        h.append(_h3("Évolution depuis le diagnostic précédent"))
        h.append(f"<p>Note : {ps} → <b>{sc} / 100</b> <b style='color:{dcol}'>({delta:+d})</b> · "
                 f"{_plural(len(solved), 'problème résolu', 'problèmes résolus')} · {_plural(len(new), 'nouveau', 'nouveaux')}</p>")
        if solved:
            h.append(f"<p class='small' style='margin-top:4px'><b style='color:#2b8a3e'>Résolus :</b> "
                     + "; ".join(_e(f.title) for f in solved[:15]) + "</p>")
        if new:
            h.append(f"<p class='small' style='margin-top:4px'><b style='color:#c92a2a'>Nouveaux :</b> "
                     + "; ".join(_e(f.title) for f in new[:15]) + "</p>")

    # ------------------------------------------------------- plan d'action
    # un seul tableau, une ligne par problème : on coche, on note l'échéance
    fus = rec.get("followup") or {}
    probs = sorted(analysis.problems, key=lambda f: (-f.severity, f.domain, f.title))
    infos = sorted((f for f in analysis.findings if f.severity == INFO), key=lambda f: (f.domain, f.title))
    with_fix = [f for f in probs + infos if getattr(f, "remedy", "")] if rep.get("include_remedies", True) else []
    fix_code = {f.id: f"C{i + 1}" for i, f in enumerate(with_fix)}
    if not probs:
        h.append(f"<p style='margin-top:14px; color:{SEV_COLOR[OK]}; font-size:10.5pt'><b>✓ Aucun problème détecté sur les points contrôlés.</b></p>")
    else:
        h.append(_section(n, "Plan d'action"))
        n += 1
        closed = sum(1 for f in probs if is_closed(fus.get(f.id)))
        planned = sum(1 for f in probs if (fus.get(f.id) or {}).get("status") == "planned")
        h.append(f"<p class='muted'>{_plural(len(probs), 'point à traiter', 'points à traiter')}, du plus urgent au moins urgent"
                 + (f" · suivi au {time.strftime('%d/%m/%Y')} : {closed} traité(s)" + (f", {planned} prévu(s)" if planned else "") if fus else "")
                 + ". ⚠ = risque à venir.</p>")
        # une ligne = un tableau indépendant : une ligne n'est jamais coupée entre deux pages (_keep_together) ;
        # les éléments de preuve vont sous le constat (texte normal, 3 au plus), la colonne Action ne garde que l'action
        cols = "<col width='4%'><col width='10%'><col width='50%'><col width='26%'><col width='10%'>"
        h.append("<table width='100%' cellspacing='0' cellpadding='0' class='plan' style='margin-top:8px'>"
                 "<tr><th width='4%'></th><th width='10%' align='left'>Gravité</th><th width='50%' align='left'>Problème constaté</th>"
                 "<th width='26%' align='left'>Action à mener</th><th width='10%' align='left'>Suivi</th></tr></table>")
        rows = []
        for f in probs:
            key = (f.id.rsplit(".", 1)[0], f.severity, f.fix, f.domain)
            same = [g for g in probs if (g.id.rsplit(".", 1)[0], g.severity, g.fix, g.domain) == key]
            if len(same) >= 3 and " : " in f.title:
                if same[0] is f:
                    rows.append(same)
            else:
                rows.append([f])
        for grp in rows:
            f = grp[0]
            codes = [fix_code[g.id] for g in grp if g.id in fix_code]
            if len(grp) > 1:
                ids = [g.id for g in grp]
                f = Finding(id=f.id, domain=f.domain, severity=f.severity, title=f"{_group_head(grp)} ({len(grp)})", detail="",
                            impact=f.impact, fix=f.fix, predictive=any(g.predictive for g in grp),
                            evidence=[_group_item(g) for g in grp])
                fl = [fus.get(i) for i in ids]
                fu = fl[0] if all(x and x.get("status") == (fl[0] or {}).get("status") for x in fl) else None
            else:
                fu = fus.get(f.id)
            done = (fu or {}).get("status") == "done"
            shut = is_closed(fu)
            ink = "#9aa5b1" if shut else INK
            sub = "#b0b8c2" if shut else MUTED
            box = (f"<span style='font-size:12pt; color:{SEV_COLOR[OK]}'>☑</span>" if done
                   else f"<span style='font-size:12pt; color:#8a96a6'>☐</span>")
            det = (f.detail or "").strip()
            if len(det) > 180:
                det = det[:177].rsplit(" ", 1)[0] + "…"
            dom = DOMAIN_SHORT.get(f.domain, DOMAINS.get(f.domain, ""))
            st = fu_label(fu) if fu else ""
            stc = fu_color(fu) or MUTED
            note = (fu or {}).get("note") or ""
            ev = ""
            if f.evidence:
                items = []
                lim = 8 if len(grp) > 1 else 3
                for x in f.evidence[:lim]:
                    x = str(x)
                    items.append(_e(x if len(x) <= 140 else x[:137].rsplit(" ", 1)[0] + "…"))
                more = len(f.evidence) - lim
                ev = (f"<p class='small' style='color:{sub}; margin-top:3px'>• " + "<br>• ".join(items)
                      + (f"<br><i>… et {more} autre(s)</i>" if more > 0 else "") + "</p>")
            h.append(
                f"<table width='100%' cellspacing='0' cellpadding='0' class='planrow'>{cols}<tr>"
                f"<td width='4%' align='center'>{box}</td>"
                f"<td width='10%'>{_pill(SEVERITY[f.severity], '#b9c1cb' if shut else SEV_COLOR[f.severity])}</td>"
                f"<td width='50%'><p style='color:{ink}; font-weight:600'>{'⚠ ' if f.predictive else ''}{_e(f.title)}</p>"
                f"<p class='small' style='color:{sub}'>{_e(dom)}{(' · ' + _e(det)) if det else ''}</p>{ev}</td>"
                f"<td width='26%' class='small' style='color:{'#9aa5b1' if shut else '#2d3a48'}'>{_e(f.fix)}"
                + (f"<br><span style='color:{NAVY}'><b>Correction détaillée : {', '.join(codes[:6])}"
                   f"{' …' if len(codes) > 6 else ''}</b> (annexe)</span>" if codes else "") + "</td>"
                f"<td width='10%' class='small'><p style='color:{stc}; font-weight:600'>{_e(st) or '&nbsp;'}</p>"
                + (f"<p style='color:{MUTED}'>{_e(note)}</p>" if note else "")
                + "</td></tr>"
                f"<tr><td colspan='5' bgcolor='{LINE}' height='1' style='padding:0; font-size:1pt'></td></tr></table>")
    if infos:
        h.append(_h3("Pour information"))
        h.append("<table width='100%' cellspacing='0' cellpadding='0' class='grid'>")
        for f in infos:
            det = (f.detail or "").strip()
            if len(det) > 180:
                det = det[:177].rsplit(" ", 1)[0] + "…"
            h.append(f"<tr><td width='22' style='color:{MUTED}'>i</td><td><b>{_e(f.title)}</b>"
                     + (f"<br><span class='muted'>{_e(det)}</span>" if det else "")
                     + f"</td><td width='22%' class='lbl' align='right'>{_e(DOMAINS.get(f.domain, ''))}</td></tr>")
        h.append("</table>")

    # --------------------------------------------------- conformes / non vérifiés
    oks = sorted((f for f in analysis.findings if f.severity == OK), key=lambda f: (f.domain, f.title))
    ncs = [f for f in analysis.findings if f.severity == NOT_CHECKED]
    first = True
    if oks and rep.get("include_ok", True):
        h.append(_section(n, "Points contrôlés conformes"))
        n += 1
        first = False
        h.append("<table width='100%' cellspacing='0' cellpadding='0' class='grid'>")
        for f in oks:
            h.append(f"<tr><td width='22' style='color:{SEV_COLOR[OK]}; font-weight:700'>✓</td>"
                     f"<td><b>{_e(f.title)}</b>" + (f"<br><span class='muted'>{_e(f.detail)}</span>" if f.detail else "")
                     + f"</td><td width='26%' class='lbl' align='right'>{_e(DOMAINS.get(f.domain, ''))}</td></tr>")
        h.append("</table>")
    if ncs:
        h.append(_section(n, "Points non vérifiés", page_break=first))
        n += 1
        h.append("<p>Ces contrôles n'ont pas pu être réalisés (accès non fournis, mode discret ou équipement muet) :</p>")
        h.append("<table width='100%' cellspacing='0' cellpadding='0' class='grid' style='margin-top:6px'>")
        for f in ncs:
            h.append(f"<tr><td width='22' style='color:{SEV_COLOR[NOT_CHECKED]}'>○</td><td>{_e(f.title)}"
                     + (f"<br><span class='muted'>{_e(f.detail)}</span>" if f.detail else "") + "</td></tr>")
        h.append("</table>")

    # ----------------------------------------------------------- fiche du pare-feu
    snap = rec.get("snapshot") or {}
    tests = snap.get("tests") or {}
    if rep.get("include_inventory", True):
        from .fw.model import ROLE_LABELS
        ifs = "<br>".join(_e(f"{x[0]} — {ROLE_LABELS.get(x[1], x[1])}" + (f" — {x[2]}" if x[2] else "")
                             + ("" if len(x) < 4 or x[3] else " (désactivée)"))
                          for x in (m.get("interfaces") or [])[:16])
        done = {"egress": "filtrage sortant", "segmentation": "cloisonnement", "external": "exposition vue d'Internet"}
        rows = [("Pare-feu", " ".join(x for x in (m.get("vendor"), m.get("model")) if x), None), ("Nom", m.get("name"), None),
                ("Version du système", m.get("version") or "non indiquée", None), ("N° de série", m.get("serial"), None),
                ("Source analysée", m.get("source"), None),
                ("Règles", f"{m.get('rules', 0)} dont {m.get('active_rules', 0)} active(s)", None),
                ("Publications (NAT)", str(m.get("nat", 0)), None), ("VPN", str(m.get("vpn", 0)), None),
                ("Administrateurs", str(m.get("admins", 0)), None), ("Interfaces / zones", None, ifs or "—"),
                ("IP publiques", ", ".join(m.get("public_ips") or []) or "—", None),
                ("Tests réels", ", ".join(done[t] for t in m.get("tests") or [] if t in done) or "aucun", None)]
        h.append(_section(n, "Fiche du pare-feu"))
        n += 1
        h.append("<table width='100%' cellspacing='0' cellpadding='0' class='grid'>")
        for i, (k, v, raw) in enumerate(rows):
            bg = " bgcolor='#f7f9fc'" if i % 2 == 0 else ""
            h.append(f"<tr{bg}><td class='lbl' width='28%'>{_e(k)}</td><td>{raw if raw is not None else (_e(v) or '—')}</td></tr>")
        h.append("</table>")
        view = analysis.rules_view or []
        if view:
            h.append(_section(n, "Règles analysées", page_break=True))
            n += 1
            big = len(view) > 120
            shown = [r for r in view if r.get("flags")] if big else view
            if big:
                h.append(f"<p class='muted'>{len(view)} règles au total : seules les {len(shown)} règle(s) concernées par un "
                         "constat sont listées ici, dans l'ordre d'évaluation (liste complète dans l'application et l'export "
                         "des données). Les adresses sont celles résolues à partir des objets de la configuration.</p>")
            else:
                h.append(f"<p class='muted'>{len(view)} règle(s), dans l'ordre d'évaluation. Les règles concernées par un constat sont "
                         "signalées (●). Les adresses sont celles résolues à partir des objets de la configuration.</p>")
            h.append("<table width='100%' cellspacing='0' cellpadding='0' class='plan' style='margin-top:6px'><thead><tr>"
                     "<th align='left' width='5%'>#</th><th align='left' width='17%'>Nom</th><th align='left' width='8%'>Action</th>"
                     "<th align='left' width='17%'>Zones</th><th align='left' width='17%'>Source</th><th align='left' width='17%'>Destination</th>"
                     "<th align='left' width='19%'>Services</th></tr></thead>")
            for r in shown[:400]:
                flags = r.get("flags") or []
                col = SEV_COLOR[max(f[0] for f in flags)] if flags else INK
                ink = "#9aa5b1" if not r.get("enabled") else INK
                act = ("autorise" if r["action"] == "allow" else "bloque") + ("" if r.get("enabled") else " (inactive)")
                zones = f"{', '.join(r.get('src_zones') or []) or 'toutes'} → {', '.join(r.get('dst_zones') or []) or 'toutes'}"
                h.append(f"<tr><td class='small' style='color:{ink}'>{_e(str(r['id']))}</td>"
                         f"<td class='small' style='color:{col if flags else ink}'>{'● ' if flags else ''}{_e(r.get('name') or '—')}</td>"
                         f"<td class='small' style='color:{ink}'>{_e(act)}</td><td class='small' style='color:{ink}'>{_e(zones)}</td>"
                         f"<td class='small' style='color:{ink}'>{_e(r['src'])}</td><td class='small' style='color:{ink}'>{_e(r['dst'])}</td>"
                         f"<td class='small' style='color:{ink}'>{_e(r['svc'])}"
                         + "".join(f"<br><i>{_e(x if len(x) <= 70 else x[:68] + '…')}</i>" for x in (r.get('conds') or [])[:3])
                         + "</td></tr>")
            h.append("</table>")
    # tests réels
    eg = tests.get("egress") or {}
    if eg.get("tcp"):
        from .scan.probes import EGRESS_PORTS
        opened = [int(p) for p, v in eg["tcp"].items() if (v.get("open") if isinstance(v, dict) else v)]
        h.append(_h3("Test du filtrage sortant"))
        h.append(f"<p>{len(opened)} port(s) sur {len(eg['tcp'])} joignables vers Internet depuis le réseau d'audit"
                 + (" : " + ", ".join(f"{p} ({EGRESS_PORTS.get(p, '')})" for p in sorted(opened)) if opened else "") + ".</p>")
    seg = tests.get("segmentation") or {}
    if seg:
        h.append(_h3("Test du cloisonnement"))
        h.append("<table width='100%' cellspacing='0' cellpadding='0' class='grid'>")
        for net, r in seg.items():
            h.append(f"<tr><td width='26%'><b>{_e(net)}</b><br><span class='muted'>{_e(r.get('name') or '')}</span></td>"
                     f"<td>{r.get('reachable', 0)} appareil(s) joignable(s) sur {r.get('scanned', 0)} adresses testées</td></tr>")
        h.append("</table>")
    ext = tests.get("external") or {}
    if ext.get("targets"):
        h.append(_h3("Exposition vue d'Internet"))
        h.append(f"<p class='muted'>Scan réalisé depuis {_e(ext.get('from_ip') or 'une connexion extérieure')}, "
                 f"{ext.get('ports_tested', 0)} ports TCP testés.</p>")
        h.append("<table width='100%' cellspacing='0' cellpadding='0' class='grid'>")
        for ip, t in ext["targets"].items():
            h.append(f"<tr><td width='26%'><b>{_e(ip)}</b></td><td>{_e(', '.join(map(str, t.get('open') or [])) or 'aucun port ouvert')}</td></tr>")
        h.append("</table>")
    if rec.get("notes"):
        h.append(_h3("Notes de l'intervenant") +
                 f"<table width='100%' cellspacing='0' cellpadding='0'><tr><td width='4' bgcolor='{NAVY}'></td>"
                 f"<td bgcolor='#f7f9fc' style='padding:9px 12px'><p>{_e(rec['notes']).replace(chr(10), '<br>')}</p></td></tr></table>")

    if with_fix:
        from .analyze.remedy import CAUTION, KIND_LABEL
        h.append(_section(n, "Annexe — corrections proposées", page_break=True))
        n += 1
        h.append(f"<p class='muted'>Modifications à apporter, dans la syntaxe de l'équipement, calculées à partir de la configuration "
                 f"analysée. {_e(CAUTION)} L'outil d'audit n'applique jamais ces modifications.</p>")
        for f in with_fix:
            code = fix_code[f.id]
            h.append(f"<table width='100%' cellspacing='0' cellpadding='0' class='planrow' style='margin-top:8px'><tr>"
                     f"<td width='7%' valign='top'><p style='font-weight:700; color:{NAVY}'>{code}</p></td>"
                     f"<td width='93%'><p style='font-weight:600; color:{INK}'>{_pill(SEVERITY[f.severity], SEV_COLOR[f.severity])} "
                     f"{_e(f.title)}</p><p class='small' style='color:{MUTED}'>{_e(KIND_LABEL.get(f.remedy_kind, ''))}</p>"
                     + "".join(f"<p class='small' style='color:#2d3a48; margin-top:1px'>• <b>{_e(nt.split(' : ', 1)[0])}</b> : "
                               f"{_e(nt.split(' : ', 1)[-1])}</p>" for nt in (getattr(f, 'remedy_notes', None) or []))
                     + f"<p style='font-family:Consolas; font-size:7.5pt; color:#1f2933; white-space:pre-wrap; background:#f4f6f9; "
                     f"margin-top:3px'>{_e(f.remedy)}</p></td></tr></table>")

    h.append(_section(n, "Méthodologie et limites", page_break=not rep.get("include_inventory", True)))
    h.append(f"""<p style='line-height:140%'>Audit réalisé avec {APP_NAME}, en lecture seule : la configuration a été lue
    (fichier de sauvegarde, API ou SSH) sans aucune modification, puis normalisée (zones, objets, services résolus) pour
    rechercher les règles trop larges, masquées ou redondantes, les services publiés, l'administration exposée, le
    chiffrement des VPN et le durcissement du système. Les tests réels mesurent ce que le pare-feu laisse effectivement
    passer : connexions sortantes vers un serveur de test public, joignabilité des autres réseaux depuis le point de
    branchement, et, si réalisé, scan des adresses publiques depuis une connexion extérieure.</p>
    <p style='margin-top:8px; line-height:140%'>Limites : l'analyse porte sur la configuration fournie à la date de l'audit ;
    les règles dépendant d'utilisateurs, d'applications, de pays ou d'objets dynamiques ne sont pas toujours résolubles et sont
    alors traitées avec prudence (jamais déclarées masquées sans certitude). Les tests réels ne valent que depuis les réseaux où
    ils ont été lancés. Cet audit ne remplace pas un test d'intrusion.</p>
    <p style='margin-top:8px; line-height:140%'><b>Échelle de gravité.</b>
    {_pill('Critique', SEV_COLOR[CRIT])} à traiter immédiatement ·
    {_pill('Majeur', SEV_COLOR[MAJOR])} à planifier rapidement ·
    {_pill('Mineur', SEV_COLOR[MINOR])} amélioration recommandée ·
    {_pill('Information', SEV_COLOR[INFO])} pour mémoire.</p></body></html>""")
    return "".join(h)


# ------------------------------------------------------------------ PDF
def export_pdf(path: str | Path, rec: dict, analysis: Analysis, settings, prev: Analysis | None = None) -> Path:
    from PySide6.QtCore import QMarginsF, QPointF, QRectF, QSizeF, Qt, QUrl
    from PySide6.QtGui import (QColor, QFont, QFontMetricsF, QImage, QPageLayout, QPageSize, QPainter, QPdfWriter,
                               QPen, QTextDocument)

    from .ui.theme import asset_path

    path = Path(path)
    rep = settings.get("report", {}) or {}
    m = analysis.machine
    sc = int(analysis.scores.get("global", 0))
    counts = analysis.counts()
    when = time.strftime("%d/%m/%Y à %H:%M", time.localtime(rec.get("ts") or time.time()))
    day = time.strftime("%d/%m/%Y", time.localtime(rec.get("ts") or time.time()))
    client = rec.get("client") or ""
    site = rec.get("site") or ""

    writer = QPdfWriter(str(path))
    writer.setPageSize(QPageSize(QPageSize.A4))
    writer.setPageMargins(QMarginsF(0, 0, 0, 0), QPageLayout.Millimeter)
    writer.setResolution(300)
    writer.setTitle(f"Audit de pare-feu — {site or m.get('name')}" + (f" — {client}" if client else ""))
    writer.setCreator(f"{APP_NAME} {APP_VERSION} — {AUTHOR}")
    res = writer.resolution()

    def mm(x: float) -> float:
        return x * res / 25.4

    def pt(x: float) -> int:
        return max(1, round(x * res / 72))

    def font(size_pt: float, weight=QFont.Normal, family="Segoe UI") -> QFont:
        f = QFont(family)
        f.setPixelSize(pt(size_pt))
        f.setWeight(weight)
        return f

    W, H = mm(210), mm(297)

    # logo (personnalisable dans les paramètres)
    logo_path = rep.get("logo") or ""
    if not (logo_path and Path(logo_path).exists()):
        logo_path = str(asset_path("schmock.png"))
    logo = QImage(logo_path)

    def draw_logo(p, x, y, h_mm):
        if logo.isNull():
            return
        hh = mm(h_mm)
        ww = hh * logo.width() / max(1, logo.height())
        p.drawImage(QRectF(x, y, ww, hh), logo)

    def text(p, rect, s, f, color, flags=Qt.AlignLeft | Qt.AlignVCenter):
        p.setFont(f)
        p.setPen(QColor(color))
        p.drawText(rect, flags, s)

    def elide(s, f, width):
        return QFontMetricsF(f).elidedText(s, Qt.ElideRight, width)

    # ---------------------------------------------------------------- contenu
    doc = QTextDocument()
    doc.documentLayout().setPaintDevice(writer)
    doc.setDefaultFont(QFont("Segoe UI", 9))
    doc.setDocumentMargin(0)

    def add_img(img: QImage) -> str:
        name = f"img://{id(img)}"
        doc.addResource(QTextDocument.ImageResource, QUrl(name), img)
        return name

    doc.setHtml(_build_html(rec, analysis, rep, prev, add_img))
    left, right, top, bottom = mm(10), mm(10), mm(17), mm(14)      # marges réduites (demande : plus de contenu par page)
    body = QSizeF(W - left - right, H - top - bottom)
    doc.setPageSize(body)
    _keep_together(doc, body.height(), mm(35))
    n_pages = 1 + doc.pageCount()

    p = QPainter(writer)
    p.setRenderHint(QPainter.Antialiasing)
    p.setRenderHint(QPainter.TextAntialiasing)
    p.setRenderHint(QPainter.SmoothPixmapTransform)

    # ----------------------------------------------------------- page de garde
    band = mm(128)
    p.fillRect(QRectF(0, 0, W, band), QColor(NAVY))
    p.fillRect(QRectF(0, band, W, mm(1.6)), QColor(ACCENT))
    draw_logo(p, mm(18), mm(18), 7.5)
    f_k = font(9.5, QFont.DemiBold)
    f_k.setLetterSpacing(QFont.AbsoluteSpacing, pt(2.2))
    text(p, QRectF(mm(18), mm(48), mm(170), mm(6)), "AUDIT DE PARE-FEU", f_k, "#9fb3cf")
    p.fillRect(QRectF(mm(18), mm(56), mm(14), mm(0.9)), QColor(ACCENT))
    f_name = font(30, QFont.Bold)
    title = site or client or str(m.get("name") or "—")
    text(p, QRectF(mm(18), mm(60), mm(174), mm(16)), elide(title, f_name, mm(174)), f_name, "#ffffff")
    f_os = font(11.5)
    text(p, QRectF(mm(18), mm(76), mm(174), mm(8)),
         elide(" · ".join(x for x in (" ".join(y for y in (m.get("vendor"), m.get("model"), m.get("version")) if y),
                                     f"{m.get('rules', 0)} règles") if x), f_os, mm(174)), f_os, "#c9d4e3")
    if client and site:
        text(p, QRectF(mm(18), mm(95), mm(174), mm(5)), "CLIENT", font(7.5, QFont.DemiBold), "#7f93b0")
        f_cl = font(16, QFont.DemiBold)
        text(p, QRectF(mm(18), mm(100), mm(174), mm(10)), elide(client, f_cl, mm(174)), f_cl, "#ffffff")

    # note globale
    cy = mm(170)
    _ring(p, mm(52), cy, mm(25), mm(4.2), sc, score_color(sc), pt(38), suffix_px=pt(10))
    x0 = mm(92)
    text(p, QRectF(x0, cy - mm(22), mm(100), mm(6)), "NOTE GLOBALE", f_k, MUTED)
    f_v = font(17, QFont.Bold)
    p.setFont(f_v)
    vr = QRectF(x0, cy - mm(15), mm(100), mm(22))
    text(p, vr, verdict(sc), f_v, score_color(sc), Qt.AlignLeft | Qt.AlignTop | Qt.TextWordWrap)
    lines = QFontMetricsF(f_v).boundingRect(vr, Qt.AlignLeft | Qt.AlignTop | Qt.TextWordWrap, verdict(sc)).height()
    yy = cy - mm(15) + lines + mm(3)
    f_c = font(10)
    xx = x0
    for val, lbl, col in ((counts[CRIT], "critique" if counts[CRIT] <= 1 else "critiques", SEV_COLOR[CRIT]),
                          (counts[MAJOR], "majeur" if counts[MAJOR] <= 1 else "majeurs", SEV_COLOR[MAJOR]),
                          (counts[MINOR], "mineur" if counts[MINOR] <= 1 else "mineurs", SEV_COLOR[MINOR])):
        p.setBrush(QColor(col if val else "#c3cbd6"))
        p.setPen(Qt.NoPen)
        p.drawEllipse(QPointF(xx + mm(1.3), yy + mm(3)), mm(1.3), mm(1.3))
        s = f"{val} {lbl}"
        text(p, QRectF(xx + mm(4), yy, mm(40), mm(6)), s, f_c, INK)
        xx += mm(4) + QFontMetricsF(f_c).horizontalAdvance(s) + mm(6)
    if analysis.risks:
        text(p, QRectF(x0, yy + mm(7), mm(100), mm(6)),
             f"⚠  {_plural(len(analysis.risks), 'risque à venir', 'risques à venir')} à anticiper", f_c, "#8a5a00")

    # notes par domaine
    # notes par domaine : jauge centrée, libellé dessous (3 ou 4 domaines)
    y_d = mm(206)
    p.setPen(QPen(QColor(LINE), mm(0.3)))
    p.drawLine(QPointF(mm(18), y_d - mm(8)), QPointF(mm(192), y_d - mm(8)))
    doms = _domains(analysis)
    dw = mm(174) / max(1, len(doms))
    f_dl = font(9, QFont.DemiBold)
    for i, (d, label) in enumerate(doms):
        s = int(analysis.scores.get(d, 0))
        x = mm(18) + dw * i
        _ring(p, x + dw / 2, y_d + mm(9), mm(8.5), mm(2), s, score_color(s), pt(13))
        text(p, QRectF(x + mm(2), y_d + mm(20), dw - mm(4), mm(10)), label, f_dl, INK, Qt.AlignHCenter | Qt.AlignTop | Qt.TextWordWrap)
    col_w = mm(174) / 3

    # informations
    y_i = mm(248)
    p.setPen(QPen(QColor(LINE), mm(0.3)))
    p.drawLine(QPointF(mm(18), y_i - mm(6)), QPointF(mm(192), y_i - mm(6)))
    auditor = rec.get("auditor") or rep.get("auditor") or ""
    contact = " · ".join(str(x) for x in (rep.get("phone"), rep.get("email")) if x)
    infos = [("DATE DE L'AUDIT", when), ("INTERVENANT", auditor or rep.get("company") or AUTHOR),
             ("CONTACT", contact or (rep.get("website") or AUTHOR_URL).removeprefix("https://"))]
    f_l = font(7.5, QFont.DemiBold)
    f_val = font(10)
    for i, (k, v) in enumerate(infos):
        x = mm(18) + col_w * i
        text(p, QRectF(x, y_i, col_w - mm(4), mm(5)), k, f_l, "#8a96a6")
        text(p, QRectF(x, y_i + mm(5), col_w - mm(4), mm(7)), elide(str(v), f_val, col_w - mm(4)), f_val, INK)
    if rep.get("company") and auditor:
        text(p, QRectF(mm(18) + col_w, y_i + mm(11), col_w - mm(4), mm(6)), rep["company"], font(9), MUTED)

    # pied de garde
    p.fillRect(QRectF(0, H - mm(16), W, mm(16)), QColor("#f3f5f8"))
    f_f = font(7.5)
    text(p, QRectF(mm(18), H - mm(16), mm(120), mm(16)),
         f"Généré par {APP_NAME} {APP_VERSION} — {AUTHOR} · {AUTHOR_URL.removeprefix('https://')}", f_f, MUTED)
    text(p, QRectF(mm(100), H - mm(16), mm(92), mm(16)), "Document confidentiel destiné au client",
         f_f, MUTED, Qt.AlignRight | Qt.AlignVCenter)

    # ------------------------------------------------------ pages de contenu
    head = " · ".join(str(x) for x in (site or m.get("name"), client) if x)
    for i in range(doc.pageCount()):
        writer.newPage()
        # en-tête
        draw_logo(p, left, mm(6), 3.6)
        f_h = font(7.5)
        text(p, QRectF(W / 2 - mm(10), mm(5), W / 2 - right + mm(10), mm(6)), elide(f"Audit de pare-feu · {head}", f_h, W / 2),
             f_h, MUTED, Qt.AlignRight | Qt.AlignVCenter)
        p.setPen(QPen(QColor(LINE), mm(0.25)))
        p.drawLine(QPointF(left, mm(12.5)), QPointF(W - right, mm(12.5)))
        # pied
        p.drawLine(QPointF(left, H - mm(10)), QPointF(W - right, H - mm(10)))
        text(p, QRectF(left, H - mm(9), mm(120), mm(6)), f"{APP_NAME} · {AUTHOR} · audit du {day}", f_h, "#8a96a6")
        text(p, QRectF(W - right - mm(40), H - mm(9), mm(40), mm(6)), f"Page {i + 2} / {n_pages}", font(7.5, QFont.DemiBold),
             MUTED, Qt.AlignRight | Qt.AlignVCenter)
        # corps
        p.save()
        p.translate(left, top - i * body.height())
        doc.drawContents(p, QRectF(0, i * body.height(), body.width(), body.height()))
        p.restore()
    p.end()
    return path


def export_json(path: str | Path, rec: dict) -> Path:
    """Données brutes + résultat (support, archivage, ré-analyse)."""
    path = Path(path)
    out = {"application": f"{APP_NAME} {APP_VERSION}", "client": rec.get("client"), "site": rec.get("site"),
           "notes": rec.get("notes"), "analysis": rec.get("analysis"), "snapshot": rec.get("snapshot")}
    path.write_text(json.dumps(out, ensure_ascii=False, indent=1), encoding="utf-8")
    return path
