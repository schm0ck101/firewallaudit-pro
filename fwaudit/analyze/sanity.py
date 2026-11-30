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
_INTERNAL_OBJ = re.compile(r"(\.\d+\.(alm|from|to|snat|pcy)$)|(:\d+$)", re.I)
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

    return out
