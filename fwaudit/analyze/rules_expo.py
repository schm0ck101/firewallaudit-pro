"""Règles « Exposition Internet » : services publiés (redirections / VIP /
NAT), administration du pare-feu joignable depuis Internet, VPN d'accès
distant exposés, UPnP, résolveur DNS ouvert. Calcule aussi la liste des
ports qu'on DEVRAIT trouver ouverts de l'extérieur (comparée au scan externe)."""
from __future__ import annotations

import re

from ..fw.model import ALLOW, DENY, IOT, WAN
from ..fw.sets import AddrSet
from .context import SENSITIVE, Ctx
from .model import CRIT, EXPO, INFO, MAJOR, MINOR

R = []
ADMIN_LABELS = {"http": ("administration web non chiffrée (HTTP)", CRIT), "telnet": ("Telnet", CRIT),
                "https": ("administration web (HTTPS)", MAJOR), "ssh": ("SSH", MAJOR), "winbox": ("Winbox", CRIT),
                "www": ("administration web non chiffrée (HTTP)", CRIT), "www-ssl": ("administration web (HTTPS)", MAJOR),
                "api": ("API RouterOS non chiffrée", CRIT), "api-ssl": ("API RouterOS", MAJOR), "ftp": ("FTP", CRIT),
                "snmp": ("SNMP", MAJOR), "fgfm": ("gestion FortiManager", MINOR), "radius-acct": ("RADIUS", MINOR),
                "userportal": ("portail utilisateur", MINOR), "webadminsettings": ("administration web", MAJOR)}


def rule(fn):
    R.append(fn)
    return fn


def _fz(d: dict) -> tuple:
    """dict -> tuple hachable (les constats sont dédoublonnés par set())."""
    return tuple(sorted((k, tuple(v) if isinstance(v, list) else v) for k, v in d.items()))


def _unfz(t: tuple) -> dict:
    return {k: list(v) if isinstance(v, tuple) else v for k, v in t}


def _stable(s) -> str:
    """Identifiant stable d'une chaîne (hash() de Python change à chaque lancement : suivi et comparaisons perdus)."""
    import zlib
    return str(zlib.crc32(str(s).encode("utf-8")))


def _ports(spec: str) -> list[tuple[int, int]]:
    out = []
    for part in str(spec or "").replace(" ", "").split(","):
        lo, _, hi = part.partition("-")
        if lo.isdigit():
            out.append((int(lo), int(hi) if hi.isdigit() else int(lo)))
    return out


def expected_exposure(c: Ctx) -> list[dict]:
    """Ports publics attendus d'après la configuration : [{port, proto, why, sensitive}]."""
    exp = []
    allowed = [r for r in c.active if r.action == ALLOW and c.from_wan(r)]
    for n in c.cfg.nat:
        if not n.enabled:
            continue
        if "Fortinet" in c.cfg.vendor and not any((n.name in r.vips or n.id in r.vips) if any(x.vips for x in c.cfg.rules)
                                                  else r.dst_set.contains_ip(n.int_ip) for r in allowed):
            continue
        for lo, hi in _ports(n.ext_ports) or [(0, 0)]:
            for p in range(lo, min(hi, lo + 50) + 1) if lo else [0]:
                exp.append({"port": p, "proto": n.proto, "why": f"publication « {n.name or n.id} » → {n.int_ip}:{n.int_port or p}",
                            "restricted": bool(n.src_restrict)})
    wan_ifs = [i for i in c.cfg.interfaces if i.role == WAN]
    for i in wan_ifs:
        for a in i.admin:
            port = {"https": int(c.cfg.services.get("admin_https_port") or 443), "http": 80, "ssh": int(c.cfg.services.get("admin_ssh_port") or 22),
                    "telnet": 23, "www": 80, "www-ssl": 443, "winbox": 8291, "api": 8728, "api-ssl": 8729, "ftp": 21}.get(a)
            if port:
                exp.append({"port": port, "proto": "tcp", "why": f"administration {a} sur {i.name}", "restricted": False})
    for v in c.cfg.vpn:
        if v.kind == "ssl" and v.enabled:
            p = int(str(v.peer).split()[-1]) if str(v.peer).split() and str(v.peer).split()[-1].isdigit() else 443
            exp.append({"port": p, "proto": "tcp", "why": "VPN SSL", "restricted": False})
        if v.kind == "pptp":
            exp.append({"port": 1723, "proto": "tcp", "why": "VPN PPTP", "restricted": False})
    return exp


@rule
def published_services(c: Ctx):
    if c.is_windows:
        return
    allowed_targets = [r for r in c.active if r.action == ALLOW and c.from_wan(r)]
    by_vip = any(r.vips for r in c.cfg.rules)        # FortiGate : seules les règles qui CITENT la VIP la traduisent

    def targets(n):
        if by_vip:
            return [r for r in allowed_targets if n.name in r.vips or n.id in r.vips]
        return [r for r in allowed_targets if n.int_ip and r.dst_set.contains_ip(n.int_ip)]
    crit, info = [], []
    for n in c.cfg.nat:
        if not n.enabled:
            continue
        # FortiGate : une VIP n'est exposée que si une règle l'autorise
        if "Fortinet" in c.cfg.vendor and not targets(n):
            continue
        ports = _ports(n.int_port or n.ext_ports) or _ports(n.ext_ports)
        geo = []
        if not n.src_restrict and n.int_ip:
            # sources réellement autorisées : celles des règles qui laissent passer vers l'adresse publiée
            allow = targets(n)
            geo = sorted({g for r in allow for g in r.src_set.geo})
            if allow and not any(r.src_set.is_any or r.src_set.is_internet or r.src_set.negate or r.src_set.geo for r in allow):
                srcs = []
                for r in allow:
                    d = r.src_set.describe(3)
                    if d not in srcs:
                        srcs.append(d)
                n.src_restrict = srcs[:3]
        all_ports_rules = ""
        if not ports and "Fortinet" in c.cfg.vendor and n.int_ip:
            # VIP 1:1 (tous les ports traduits) : ce qui est réellement ouvert = services des règles qui l'autorisent,
            # depuis des sources non restreintes (tout Internet, pays) ; les règles à sources limitées ne l'ouvrent pas à tous
            allow = targets(n)
            open_rules = [r for r in allow if r.src_set.is_any or r.src_set.is_internet or r.src_set.negate or r.src_set.geo]
            if open_rules and not any(r.svc_set.is_any for r in open_rules):
                for r in open_rules:
                    ports += r.svc_set.ports(6) + r.svc_set.ports(17)
                all_ports_rules = " ; ouverts à tous par les règles : " + ", ".join(
                    f"{r.label()} ({r.svc_set.describe(4)})" for r in open_rules[:4])
            elif not open_rules and allow:
                all_ports_rules = " ; règles : " + ", ".join(f"{r.label()} ({r.svc_set.describe(3)})" for r in allow[:3])
                ports = [(-1, -1)]                 # ports gérés par des règles à sources limitées : pas « tous les ports »
        sens = sorted({(p, SENSITIVE[p]) for lo, hi in ports for p in SENSITIVE if lo <= p <= hi and SENSITIVE[p][1] >= 3})
        if not sens and ports and not n.src_restrict and any(IOT in c.roles(r.dst_zones) for r in targets(n)):
            # objet connecté / caméra publié sans restriction d'adresses : micrologiciels rarement à jour
            p0 = next((lo for lo, _hi in ports if lo > 0), 0)
            sens = [(p0, ("Objet connecté (réseau caméras / IoT)", 3))]
        dest = (f"port public {n.ext_ports} ({n.proto}) → {n.int_ip}:{n.int_port or n.ext_ports}" if n.ext_ports else
                f"NAT 1:1{' ' + n.ext_ip if n.ext_ip else ''} → {n.int_ip} (tous les ports traduits)")
        line = (f"« {n.name or n.id} » : {dest}"
                + all_ports_rules
                + (f", limité à {', '.join(n.src_restrict)}" if n.src_restrict else
                   f", depuis tout le pays {', '.join(geo)}" if geo else ", depuis tout Internet"))
        nref = {"nat": n.id, "nat_name": n.name, "int_ip": n.int_ip, "ports": n.ext_ports, "geo": geo,
                "rules": [r.id for r in targets(n)],
                "open_rules": [r.id for r in targets(n) if r.src_set.is_any or r.src_set.is_internet or r.src_set.negate
                               or r.src_set.geo]}
        if sens and not n.src_restrict:
            crit.append((line, sens if not geo else [(p, (lab, min(sv, 3))) for p, (lab, sv) in sens], nref))
        else:
            info.append(line)
        if not ports and not n.src_restrict:
            crit.append((line + " (TOUS les ports)", [(0, ("tous les ports", 4))], nref))
    groups: dict[tuple, list] = {}
    for line, sens, nref in crit:
        sev = CRIT if any(s[1] >= 4 for _p, s in sens) else MAJOR
        names = ", ".join(sorted({s[0] for _p, s in sens}))
        title = (f"{names} publié sur Internet "
                 + ("(filtré par pays seulement)" if ", depuis tout le pays" in line else "sans restriction"))
        # déjà signalé par la règle qui l'ouvre (pol.inbound.<règle>, même gravité ou plus) : on complète ce constat
        opened = nref.get("open_rules") or []
        same = [f for f in c.findings if opened and any(f.id == f"pol.inbound.{rid}" for rid in opened) and f.severity >= sev]
        if opened and len({f.id for f in same}) == len(set(opened)):
            for f in same:
                if line not in f.evidence:
                    f.evidence.append(f"Publication : {line}")
            continue
        key = tuple(sorted(opened)) if opened else ("nat", nref["nat"])      # regroupe seulement par règles connues
        groups.setdefault((title, sev, key), []).append((line, nref))
    for (title, sev, _opened), items in groups.items():
        first = items[0][1]
        nref = dict(first)
        if len(items) > 1:
            nref["nats"] = [x[1]["nat"] for x in items]
        c.add(f"expo.nat.{_stable(first['nat'])}", EXPO, sev,
              title + (f" ({len(items)} publications)" if len(items) > 1 else ""),
              items[0][0] if len(items) == 1 else f"{len(items)} publications ouvertes par les mêmes règles.",
              "Service directement attaquable depuis Internet : force brute, failles connues, rançongiciels.",
              "Supprimer la redirection et passer par un VPN avec MFA ; à défaut, restreindre aux adresses sources connues "
              "et activer IPS + journalisation.", [x[0] for x in items] if len(items) > 1 else None, refs=nref)
    if info:
        c.add("expo.nat.list", EXPO, INFO, f"{len(info)} autre(s) service(s) publié(s) sur Internet", "", "",
              "Vérifier que chaque publication est encore nécessaire et maintenue à jour.", info)
    if not c.cfg.nat:
        c.ok("expo.nat", EXPO, "Aucune redirection de port vers l'intérieur")


@rule
def admin_from_wan(c: Ctx):
    cfg = c.cfg
    hits = []
    if "MikroTik" in cfg.vendor:
        # sans blocage final sur « input », tous les services actifs sont joignables depuis Internet
        exposed = not c.has_final_drop("input")
        state = cfg.services.get("mikrotik_services_state") or {}
        addr = cfg.services.get("mikrotik_services_addr") or {}
        explicit = [r for r in c.active if r.layer == "input" and r.action == ALLOW and r.src_set.is_any and not r.extra_conditions]
        for name, on in state.items():
            if not on or name in addr:
                continue
            port = {"telnet": 23, "ftp": 21, "www": 80, "ssh": 22, "www-ssl": 443, "api": 8728, "winbox": 8291, "api-ssl": 8729}[name]
            if exposed or any(r.svc_set.has_port(port) and (not r.src_zones or any(cfg.zone_role(z) == WAN for z in r.src_zones))
                              for r in explicit):
                lab, sev = ADMIN_LABELS.get(name, (name, MAJOR))
                hits.append((sev, f"{lab} (port {port}) joignable depuis Internet", _fz({"svc": name, "port": port})))
    else:
        for i in cfg.interfaces:
            if i.role != WAN or not i.enabled:
                continue
            for a in i.admin:
                if a in ("ping", "fgfm", "probe-response", "dns", "ping6", "capwap"):
                    continue
                lab, sev = ADMIN_LABELS.get(a, (a, MINOR))
                svc = cfg.services
                port = {"https": int(svc.get("admin_https_port") or 443), "http": 80,
                        "ssh": int(svc.get("admin_ssh_port") or 22), "telnet": 23, "snmp": 161}.get(a)
                if a == "http" and "Fortinet" in cfg.vendor and "https" in i.admin and svc.get("admin_https_redirect") is not False:
                    # FortiOS redirige HTTP vers HTTPS par défaut : aucun mot de passe en clair, seul le port 80 répond
                    lab, sev = ("HTTP (redirection vers HTTPS" + (", réglage par défaut non vérifié)" if svc.get("admin_https_redirect") is None
                                                                  else ")"), MINOR)
                # refus « tout sauf ces adresses » sur l'accès au pare-feu (local-in FortiGate) : accès limité
                proto = 17 if port == 161 else 6
                lim = next((r for r in c.active if r.layer == "input" and r.action == DENY and r.src_set.negate and port
                            and r.svc_set.has_port(port, proto)
                            and c.itf_in_zones(i.name, r.src_zones)), None)
                if lim is not None:
                    allowed = AddrSet(lim.src_set.iv, lim.src_set.opaque)
                    geo = sorted(o for o in allowed.opaque if "geography" in o or "pays" in o.lower())
                    ref = {"iface": i.name, "svc": a, "port": port, "limit": lim.id, "limit_src": lim.src_names}
                    if geo:
                        # un pays entier n'est pas une « adresse de confiance »
                        sev = min(sev, MAJOR)
                        hits.append((sev, f"{lab} activé(e) sur l'interface Internet « {i.name} », ouvert(e) à tout le pays "
                                          f"{', '.join(geo)} (+ {AddrSet(allowed.iv).describe(3)}) ({lim.label()})",
                                     _fz({**ref, "geo": geo})))
                    else:
                        sev = min(sev, MINOR)
                        hits.append((sev, f"{lab} activé(e) sur l'interface Internet « {i.name} », limité(e) à "
                                          f"{allowed.describe(3)} ({lim.label()})", _fz(ref)))
                else:
                    why = ""
                    near = next((r for r in c.active if r.layer == "input" and r.action == DENY and port
                                 and c.itf_in_zones(i.name, r.src_zones) and r.svc_set.has_port(port, 23 - proto)), None)
                    if near is not None:
                        # ex. service « SNMP » redéfini en TCP 161 : le vrai SNMP (UDP) passe à côté du refus
                        why = (f" : {near.label()} vise le port {port} en {'TCP' if proto == 17 else 'UDP'} seulement, "
                               f"le service réel ({'UDP' if proto == 17 else 'TCP'} {port}) n'est pas filtré")
                    hits.append((sev, f"{lab} activé(e) sur l'interface Internet « {i.name} »{why}",
                                 _fz({"iface": i.name, "svc": a, "port": port, "near": near.id if near is not None else "",
                                      "near_svc": list(near.svc_names) if near is not None else []})))
        for r in c.active:
            if any("vpn" in n.lower() for n in r.svc_names):
                continue                       # portail / service VPN (SSL VPN, OpenVPN) : exposition attendue
            if (r.action == ALLOW and c.to_firewall(r) and c.from_wan(r) and not c.is_default(r)
                    and not (r.users or r.schedule or [a for a in r.apps if not a.startswith("géolocalisation")])):
                for p in (443, 80, 22, 23, 8443, 4444, 10443, 8291, 1300, 4433, 8080, 4117, 4105, 4118):
                    if r.svc_set.has_port(p):
                        sev = MAJOR if r.src_set.is_any else MINOR
                        hits.append((sev, f"règle {r.label()} : accès au pare-feu (port {p}) depuis {r.src_set.public_part().describe(3)}",
                                     _fz({"rule": r.id, "port": p})))
                        break
    # hôtes de confiance sur TOUS les comptes : le pare-feu ne répond pas aux autres adresses (sauf SNMP, réglé à part).
    # Sauvegarde d'un seul VDOM : les comptes globaux n'y figurent pas, on ne peut pas conclure.
    admins_trusted = (all(a.trusted for a in cfg.admins if a.enabled and a.name != "(comptes Windows)") and cfg.admins
                      and not cfg.services.get("global_missing"))
    for sev, line, ref in sorted(set(hits), key=lambda x: -x[0]):
        if admins_trusted and sev == MAJOR and not line.startswith("SNMP"):
            sev = MINOR
        key = re.sub(r"[^a-z0-9]+", "-", line.split(", limité")[0].split(" depuis ")[0].lower()).strip("-")[:80]
        c.add(f"expo.admin.{key}", EXPO, sev, f"Administration du pare-feu exposée : {line}",
              "L'interface d'administration du pare-feu est joignable depuis Internet.",
              "Les interfaces d'administration de pare-feu (Fortinet, Sophos, MikroTik…) font l'objet de failles critiques "
              "régulières, exploitées en masse dans les heures qui suivent leur publication.",
              "Désactiver l'administration sur l'interface WAN ; administrer depuis le LAN ou le VPN, ou via la console cloud "
              "du constructeur avec MFA. À défaut, restreindre aux adresses de confiance.", refs=_unfz(ref))
    if not hits and not c.is_windows:
        c.ok("expo.admin", EXPO, "Administration du pare-feu non exposée sur Internet (d'après la configuration)")


@rule
def remote_access(c: Ctx):
    for v in c.cfg.vpn:
        if not v.enabled:
            continue
        if v.kind == "ssl" and any(t in ("ssl3", "tls1-0", "tls1-1", "tls1.0", "tls1.1") for t in v.enc):
            c.add(f"expo.ssl.tls.{v.name}", EXPO, MINOR, f"VPN SSL : protocole obsolète accepté ({', '.join(v.enc)} minimum)",
                  "Version TLS minimale inférieure à 1.2.", "TLS 1.0 / 1.1 sont dépréciés (attaques connues, algorithmes faibles).",
                  "config vpn ssl settings › set ssl-min-proto-ver tls1-2 (ou tls1-3).")
        if v.kind == "ssl" and "Fortinet" in c.cfg.vendor:
            c.add("expo.sslvpn", EXPO, MAJOR, "VPN SSL FortiGate activé sur Internet",
                  f"Portail VPN SSL ({v.peer}).",
                  "Le VPN SSL de FortiOS a connu plusieurs failles critiques exploitées massivement (2018-2025) ; Fortinet le "
                  "retire au profit d'IPsec / ZTNA à partir de FortiOS 7.6.3.",
                  "Migrer vers le VPN IPsec (IKEv2) avec MFA ; en attendant : firmware à jour, MFA obligatoire, restriction "
                  "géographique, surveillance des journaux.")
        elif v.kind == "ssl":
            c.add(f"expo.ssl.{v.name}", EXPO, INFO, f"Portail VPN / utilisateur exposé : {v.name}", "",
                  "Point d'entrée exposé : il doit être à jour et protégé par MFA.", "Vérifier MFA et mises à jour.")


@rule
def upnp_and_dns(c: Ctx):
    s = c.cfg.services
    if s.get("upnp"):
        c.add("expo.upnp", EXPO, MAJOR, "UPnP activé sur le pare-feu",
              "Les appareils du réseau peuvent ouvrir eux-mêmes des ports vers Internet, sans validation.",
              "Un appareil compromis (caméra, objet connecté, poste) s'expose lui-même sur Internet.",
              "Désactiver UPnP et créer à la main les redirections nécessaires.")
    if s.get("dns_open_resolver") and not c.has_final_drop("input"):
        c.add("expo.dns", EXPO, MAJOR, "Résolveur DNS du routeur ouvert sur Internet",
              "Le routeur répond aux requêtes DNS et sa chaîne input ne bloque pas le WAN.",
              "Le routeur sert à des attaques par amplification DNS (et peut être placé sur liste noire).",
              "Bloquer le port 53 depuis le WAN (règle drop finale sur input).")


@rule
def exposure_summary(c: Ctx):
    exp = expected_exposure(c)
    c.snap["_expected_exposure"] = exp
    if exp:
        groups: dict[tuple, list[int]] = {}
        for e in exp:
            groups.setdefault((e["why"].split(" → ")[0], e["proto"], e["restricted"]), []).append(e["port"])

        def ranges(ps):
            ps, out = sorted(set(ps)), []
            for x in ps:
                if out and x == out[-1][1] + 1:
                    out[-1][1] = x
                else:
                    out.append([x, x])
            return ",".join("tous" if a == 0 else str(a) if a == b else f"{a}-{b}" for a, b in out)
        c.add("expo.expected", EXPO, INFO, f"{len(groups)} accès attendu(s) depuis Internet d'après la configuration",
              "Liste comparée au scan externe s'il a été réalisé.", "", "",
              [f"{proto}/{ranges(ps)} : {why}" + (" (sources restreintes)" if rst else "")
               for (why, proto, rst), ps in list(groups.items())[:40]])

RULES = R


_ = MINOR


# outils de télémaintenance / RMM : leur console pilote tous les postes gérés (souvent de plusieurs clients)
_RMM = re.compile(r"n-?able|n-?central|n-?sight|ninja ?(one|rmm)|datto|screen ?connect|connectwise|kaseya|atera|syncro|"
                  r"teamviewer|anydesk|splashtop|rustdesk|meshcentral|pulseway|naverisk|tactical ?rmm|goto ?resolve", re.I)
_RMM_PORTS = {8040: "ScreenConnect", 8041: "ScreenConnect", 5721: "Kaseya", 5938: "TeamViewer", 7070: "AnyDesk",
              21115: "RustDesk", 21116: "RustDesk", 21117: "RustDesk"}


def _rmm_name(s: str) -> str:
    k = re.sub(r"[^a-z]", "", s.lower())
    names = {"nable": "N-able", "ncentral": "N-able N-central", "nsight": "N-able N-sight", "ninjaone": "NinjaOne",
             "ninjarmm": "NinjaOne", "datto": "Datto RMM", "screenconnect": "ConnectWise ScreenConnect",
             "connectwise": "ConnectWise", "kaseya": "Kaseya", "atera": "Atera", "syncro": "Syncro", "teamviewer": "TeamViewer",
             "anydesk": "AnyDesk", "splashtop": "Splashtop", "rustdesk": "RustDesk", "meshcentral": "MeshCentral",
             "pulseway": "Pulseway", "naverisk": "Naverisk", "tacticalrmm": "Tactical RMM", "gotoresolve": "GoTo Resolve"}
    return names.get(k, s)


@rule
def rmm_exposed(c: Ctx):
    if c.is_windows:
        return
    for r in c.active:
        if r.action != ALLOW or not c.from_wan(r):
            continue
        text = " ".join([r.name or ""] + list(r.dst_names or []) + list(getattr(r, "vips", []) or []))
        m = _RMM.search(text)
        port_hit = sorted({lab for p, lab in _RMM_PORTS.items() if not r.svc_set.is_any and r.svc_set.has_port(p)}
                          | {lab for p, lab in _RMM_PORTS.items() if not r.svc_set.is_any and r.svc_set.has_port(p, 17)})
        if not m and not port_hit:
            continue
        product = _rmm_name(m.group(0)) if m else ", ".join(port_hit)
        open_src = r.src_set.is_any or r.src_set.is_internet or r.src_set.negate
        sev = (CRIT if open_src and r.svc_set.is_any else MAJOR if open_src or r.src_set.geo else MINOR)
        title = f"Outil de télémaintenance (RMM « {product} ») joignable depuis Internet : {r.label()}"
        impact = ("La console d'un outil de télémaintenance pilote tous les postes qu'il gère : sa compromission donne la main "
                  "sur l'ensemble du parc (et des clients gérés). Ces produits font régulièrement l'objet de failles "
                  "critiques exploitées en masse.")
        fix = ("Limiter l'accès Internet aux seuls ports nécessaires aux agents ; console d'administration accessible "
               "uniquement par VPN ou adresses de confiance ; MFA obligatoire ; mises à jour de sécurité appliquées sans délai.")
        prev = next((f for f in c.findings if f.id == f"pol.inbound.{r.id}"), None)
        if prev is not None:                              # même règle déjà signalée : on la requalifie, sans doublon
            prev.title, prev.severity = title, max(prev.severity, sev)
            prev.impact, prev.fix = impact, fix
            continue
        c.add(f"expo.rmm.{r.id}", EXPO, sev, title, c.describe(r), impact, fix, refs={"rule": r.id})
