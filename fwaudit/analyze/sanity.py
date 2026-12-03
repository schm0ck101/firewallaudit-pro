"""Contrôle de cohérence de l'analyse : repère les constats qui reposent probablement
sur une lecture incomplète ou erronée de la configuration (objet non résolu, zone
sans réseau, adresses privées jugées « Internet »…).

Destiné à l'auditeur uniquement : affiché sur la page Résultats, jamais dans le
rapport PDF remis au client. Ne modifie ni les constats ni la note.
"""
from __future__ import annotations

import ipaddress
import re

from ..fw.model import ALLOW, LAN, WAN
from .context import Ctx
from .model import MINOR, Finding

_RULE_IN_TITLE = re.compile(r"#(\S+) «")
_FQDN = re.compile(r"^(\*\.)?([a-z0-9-]+\.)+[a-z]{2,}$", re.I)
# libellés d'objets internes de lecteurs (alias enveloppés, membres sans adresse lisible)
_INTERNAL_OBJ = re.compile(r"(\.\d+\.(alm|from|to|snat|pcy)$)|(^[^:]*[a-z][^:]*:\d{1,2}$)", re.I)
_INTERNET_PREFIX = ("pol.inbound.", "pol.anyany.", "expo.admin.", "expo.nat")


def _rule_of(c: Ctx, f: Finding):
    rid = str((f.refs or {}).get("rule") or "")
    if not rid:
        m = _RULE_IN_TITLE.search(f.title)
        rid = m.group(1) if m else ""
    return next((r for r in c.cfg.rules if str(r.id) == rid), None) if rid else None


def _private_only(a) -> bool:
    return not a.is_any and not a.negate and bool(a.iv) and not a.opaque and not a.is_public()


def check(c: Ctx, findings: list[Finding]) -> list[dict]:
    out: list[dict] = []

    def add(key, title, detail, items=None):
        out.append({"id": key, "title": title, "detail": detail, "items": list(items or [])[:12]})

    cfg = c.cfg
    if not cfg.rules:
        add("chk.norules", "Aucune règle lue",
            "La configuration n'a donné aucune règle : format non reconnu, export partiel ou mauvais fichier ?")
    if not [i for i in cfg.interfaces if i.enabled]:
        add("chk.noitf", "Aucune interface lue",
            "Sans interfaces, les zones (Internet / interne) ne peuvent pas être déterminées : les constats sont peu fiables.")

    serious = [f for f in findings if f.severity >= MINOR]

    # 1. constat « depuis Internet » dont toutes les sources sont des adresses privées
    items = []
    for f in serious:
        if not f.id.startswith(_INTERNET_PREFIX):
            continue
        r = _rule_of(c, f)
        if r is not None and _private_only(r.src_set):
            items.append(f"{f.title} — sources : {r.src_set.describe(4)}")
    if items:
        add("chk.internet_private", "Constat « depuis Internet » avec des sources uniquement privées",
            "Ces règles sont jugées ouvertes depuis Internet alors que leurs sources sont des adresses internes : "
            "vérifier les zones de la règle (zone « toutes » déduite d'un objet sans interface ?).", items)

    # 1 bis. jugé « depuis Internet » avec source « tout », alors que la règle cite des zones internes nommées et
    # aucune zone Internet : la zone « toutes » vient sans doute d'un objet sans interface
    items = []
    internal = {LAN, "dmz", "guest", "iot", "mgmt"}
    for f in serious:
        if not f.id.startswith(_INTERNET_PREFIX):
            continue
        r = _rule_of(c, f)
        if r is None or not r.src_set.is_any:
            continue
        roles = c.roles(r.src_zones)
        if roles & internal and WAN not in roles:
            items.append(f"{f.title} — zones source : {', '.join(r.src_zones)}")
    if items:
        add("chk.internet_internal", "Constat « depuis Internet » sur une règle qui part de zones internes",
            "La source est comptée comme « toute adresse » alors que la règle ne cite que des zones internes (plus une "
            "zone « toutes » déduite d'un objet sans interface) : vérifier les objets source dans la configuration.", items)

    # 2. règle citée par un constat, source « tout » alors qu'elle ne part que de zones internes
    # (WatchGuard seulement : le lecteur traduit les zones en réseaux ; ailleurs, « all » + zone est l'écriture normale)
    items = []
    for f in serious if "watchguard" in (cfg.vendor or "").lower() else []:
        r = _rule_of(c, f)
        if r is None or r.action != ALLOW or not r.src_set.is_any or not r.src_zones:
            continue
        roles = c.roles(r.src_zones)
        if roles and roles <= {LAN, "dmz", "guest", "iot", "mgmt"}:
            items.append(f"{f.title} — zones source : {', '.join(r.src_zones)}")
    if items:
        add("chk.zone_any", "Source « tout » pour des zones internes",
            "Les réseaux de ces zones n'ont pas pu être lus (interface sans adresse, désactivée ou en DHCP) : la source "
            "est comptée comme « toute adresse ». Vérifier dans la configuration ce que couvrent réellement ces zones.", items)

    # 3. objets non résolus dans des règles citées par un constat
    items, seen = [], set()
    for f in serious:
        r = _rule_of(c, f)
        if r is None:
            continue
        for a in (r.src_set, r.dst_set):
            for o in a.opaque:
                o = str(o)
                if o in seen or _FQDN.match(o):
                    continue
                if _INTERNAL_OBJ.search(o):            # libellé technique du lecteur = objet introuvable
                    seen.add(o)
                    items.append(f"« {o} » dans {c.rlabel(r)}")
    if items:
        add("chk.unresolved", "Objets d'adresse non résolus",
            "Ces objets n'ont pas pu être traduits en adresses : les constats des règles concernées sont à vérifier.", items)

    # 4. IP publiques retenues pour le client absentes de la configuration
    known = set()
    for i in cfg.interfaces:
        for cidr in i.ips:
            known.add(cidr.split("/")[0])
    for n in cfg.nat:
        if n.ext_ip:
            known.add(str(n.ext_ip).split(",")[0].strip())
    extra = []
    for ip in c.tests.get("public_ips") or []:
        try:
            if ip not in known and ipaddress.IPv4Address(ip).is_global:
                extra.append(ip)
        except ValueError:
            continue
    if extra:
        add("chk.pubip", "IP publique absente de la configuration",
            "Ces adresses ont été mesurées depuis le poste d'audit ou saisies, mais n'apparaissent pas dans la configuration "
            "(WAN en DHCP/PPPoE, box en amont, autre sortie…). Vérifier qu'il s'agit bien d'adresses du client avant le "
            "test externe.", extra)

    # 4 bis. même constat grave répété en masse : souvent une erreur de lecture systématique plutôt que N vrais problèmes
    from collections import Counter
    from .model import MAJOR
    grave = [f for f in findings if f.severity >= MAJOR]
    rep = Counter(f.title for f in grave)
    many = [(t, n) for t, n in rep.items() if n >= 8]
    if many:
        add("chk.repeated", "Même constat grave répété de nombreuses fois",
            "Un constat identique revient en masse : vérifier sur deux ou trois cas dans la configuration qu'il ne s'agit "
            "pas d'une mauvaise interprétation systématique (type d'objet, mode de publication…).",
            [f"{n} × « {t} »" for t, n in sorted(many, key=lambda x: -x[1])])

    # 5. publication (NAT) vers une adresse hors de tout réseau interne connu
    internal_nets = _internal_nets(c)
    if internal_nets.iv:
        items = []
        for n in cfg.nat:
            if not n.enabled or not n.int_ip:
                continue
            ip = str(n.int_ip).split(",")[0].split("-")[0].strip()
            try:
                if ipaddress.IPv4Address(ip).is_private and not internal_nets.contains_ip(ip):
                    off = next((i.name for i in cfg.interfaces if not i.enabled and any(
                        ipaddress.IPv4Address(ip) in ipaddress.IPv4Interface(x).network for x in i.ips)), "")
                    items.append(f"« {n.name or n.id} » → {ip}" + (f" (interface « {off} » désactivée)" if off else ""))
            except ValueError:
                continue
        if items:
            add("chk.nat_unknown", "Publication vers une adresse hors des réseaux du pare-feu",
                "Ces redirections visent une adresse qui n'appartient à aucun réseau interne lu : objet mal résolu, "
                "réseau derrière un routeur interne, ou serveur décommissionné ?", items)

    # 6. zones citées par des règles mais introuvables dans la configuration
    known = set(cfg.zones) | {i.name for i in cfg.interfaces} | {getattr(i, "zone", "") for i in cfg.interfaces}
    unknown: dict[str, list[str]] = {}
    for r in c.active:
        for z in list(r.src_zones) + list(r.dst_zones):
            if z and z not in known and z.lower() not in ("any", "all", "*", "toutes"):
                unknown.setdefault(z, []).append(f"#{r.id}")
    if unknown:
        add("chk.zone_unknown", "Zones ou interfaces inconnues",
            "Ces noms sont utilisés par des règles mais ne correspondent à aucune interface ou zone lue : leur rôle "
            "(interne, Internet, VPN) a été deviné d'après le nom.",
            [f"« {z} » (règles {', '.join(ids[:6])}{'…' if len(ids) > 6 else ''})" for z, ids in unknown.items()])

    # 7. lecture partielle : beaucoup de règles avec objets introuvables, ou beaucoup d'éléments non reconnus
    if c.active:
        bad = [r for r in c.active if any(_INTERNAL_OBJ.search(str(o)) for o in r.src_set.opaque | r.dst_set.opaque)]
        ratio = len(bad) / len(c.active)
        if ratio >= 0.1 or len(cfg.notes) >= 10:
            add("chk.partial", "Lecture de la configuration peut-être partielle",
                f"{len(bad)} règle(s) active(s) sur {len(c.active)} ({ratio:.0%}) contiennent des objets introuvables"
                + (f", {len(cfg.notes)} remarque(s) de lecture" if cfg.notes else "")
                + " : la note et les constats sont moins fiables qu'à l'habitude.",
                [c.rlabel(r) for r in bad[:8]] + list(cfg.notes[:4]))

    # 7b. règle d'entrée vers des publications à ports précis, mais jugée sur « tous les services »
    pf = {n.name for n in cfg.nat if n.ext_ports} | {n.id for n in cfg.nat if n.ext_ports}
    wide = [r for r in c.active if r.vips and r.svc_set.is_any and all(v in pf for v in r.vips)]
    if wide:
        add("chk.vip_ports", "Règle vers des redirections de ports analysée comme « tous les services »",
            "Ces règles ne visent que des publications à ports précis : seuls ces ports sont réellement ouverts. "
            "Un constat « tous les services » sur elles est probablement exagéré.",
            [c.rlabel(r) for r in wide[:8]])

    # 8. tests réels lancés depuis un réseau qui ne correspond à aucune interface du pare-feu
    here = c.tests.get("audit_network") or {}
    ran = [k for k in ("egress", "segmentation") if c.tests.get(k)]
    if ran and here and not here.get("interface"):
        add("chk.audit_net", "Poste d'audit hors des réseaux du pare-feu",
            f"Les tests réels ({', '.join(ran)}) ont été lancés depuis {here.get('network') or 'un réseau inconnu'}, "
            "qui ne correspond à aucune interface lue (VPN, partage 4G, autre site…) : leurs résultats ne décrivent "
            "pas forcément ce pare-feu.")
    return out


def _internal_nets(c: Ctx):
    from ..fw.sets import AddrSet, parse_addr
    s = AddrSet()
    for i in c.cfg.interfaces:
        if not i.enabled or i.role in (WAN, "vpn"):
            continue
        for cidr in i.ips:
            try:
                r0 = parse_addr(str(ipaddress.IPv4Interface(cidr).network))
            except ValueError:
                continue
            if r0:
                s = s.union(AddrSet([r0]))
    for net in c.cfg.routed_nets or []:          # réseaux d'autres sites joints par route statique
        r0 = parse_addr(net)
        if r0:
            s = s.union(AddrSet([r0]))
    return s


def diff(old, new) -> dict | None:
    """Constats apparus / disparus / changés de gravité entre deux analyses du MÊME audit
    (après « Ré-analyser » avec une nouvelle version) : repère les effets de bord d'une mise à jour."""
    def key(a):
        return {f.id: f for f in a.findings if f.severity >= MINOR}
    o, n = key(old), key(new)
    items = []
    from .model import SEVERITY
    for fid in sorted(set(o) - set(n)):
        items.append(f"disparu : {o[fid].title} ({SEVERITY[o[fid].severity].lower()})")
    for fid in sorted(set(n) - set(o)):
        items.append(f"nouveau : {n[fid].title} ({SEVERITY[n[fid].severity].lower()})")
    for fid in sorted(set(o) & set(n)):
        if o[fid].severity != n[fid].severity:
            items.append(f"gravité {SEVERITY[o[fid].severity].lower()} → {SEVERITY[n[fid].severity].lower()} : "
                         f"{n[fid].title}")
    if not items:
        return None
    was, now = (old.site or {}).get("analyzer") or "?", (new.site or {}).get("analyzer") or "?"
    return {"id": "chk.reanalysis", "title": "Changements après ré-analyse",
            "detail": f"Même configuration, analysée par la version {was} puis {now} : vérifier que chaque changement "
                      f"est une correction voulue (note {old.scores.get('global')} → {new.scores.get('global')}).",
            "items": items[:20]}
