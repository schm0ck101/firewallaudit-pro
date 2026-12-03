"""Règles d'analyse : chaque défaut piégé dans les configurations de test est
détecté, sans faux positif sur une configuration saine ; logique des tests
réels (sortie, cloisonnement, exposition externe)."""
import os
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
os.environ.setdefault("FWAUDIT_DATA_DIR", str(Path(os.environ.get("TEMP", "/tmp")) / "fwaudit-tests"))

from fwaudit.analyze.engine import analyze  # noqa: E402
from fwaudit.analyze.model import CRIT, INFO, MAJOR, MINOR, NOT_CHECKED  # noqa: E402
from fwaudit.fw import forti, load  # noqa: E402

from test_readers import stormshield_zip  # noqa: E402

CFG = ROOT / "tests" / "configs"


def run(cfg, tests=None):
    a = analyze({"config": cfg.to_dict(), "meta": {}, "tests": tests or {}})
    assert not a.rule_errors, a.rule_errors
    return a


def sev(a, prefix):
    fs = [f for f in a.findings if f.id.startswith(prefix)]
    return max((f.severity for f in fs), default=None)


def test_fortigate_findings():
    a = run(load.from_file(CFG / "forti_siege.conf")[0])
    assert sev(a, "pol.inbound.2") == CRIT                    # RDP publié depuis tout Internet
    # la publication (VIP) est rattachée au constat de la règle qui l'ouvre, sans constat en double
    f2 = next(f for f in a.findings if f.id == "pol.inbound.2")
    assert any(e.startswith("Publication :") for e in f2.evidence)
    assert not [f for f in a.findings if f.id.startswith("expo.nat.") and f.refs.get("open_rules") == ["2"]]
    assert sev(a, "pol.shadow.6") == MAJOR                    # « Bloquer SMB sortant » masquée par la règle 1
    assert sev(a, "pol.wide.5") == MAJOR                      # caméras -> tout
    assert sev(a, "pol.egress.1") == MINOR
    assert sev(a, "pol.inbound.8") == MINOR                   # RDP/Telnet mais source restreinte (prestataire)
    assert sev(a, "expo.admin") == MAJOR                      # HTTPS sur wan1 (HTTP redirigé vers HTTPS par défaut)
    assert any(f.id.startswith("expo.admin.http-redirection") and f.severity == MINOR for f in a.findings)
    assert sev(a, "expo.sslvpn") == MAJOR and sev(a, "sys.vpn.VPN-AGENCE") == MAJOR
    assert sev(a, "sys.fw") == MAJOR and sev(a, "sys.admin.trust") == MAJOR and sev(a, "sys.snmp.public") == MAJOR
    assert sev(a, "pol.redundant") == MINOR                   # règle 4 couverte par la règle 1
    assert a.scores["global"] <= 49


def test_mikrotik_findings():
    a = run(load.from_file(CFG / "mikrotik_agence.rsc")[0])
    assert sev(a, "pol.default.input") == CRIT                # pas de drop sur input -> routeur ouvert
    assert sev(a, "pol.default.filter") is None or sev(a, "pol.default.filter") == 0   # forward : drop WAN présent
    titles = " ".join(f.title for f in a.findings)
    assert "Winbox (port 8291) joignable depuis Internet" in titles and "Telnet (port 23)" in titles
    assert sev(a, "sys.vpn.pptp") == CRIT and sev(a, "expo.upnp") == MAJOR and sev(a, "expo.dns") == MAJOR
    assert sev(a, "sys.fw") == MAJOR                          # RouterOS v6


def test_mikrotik_hardened_is_quiet():
    txt = (CFG / "mikrotik_agence.rsc").read_text(encoding="utf-8")
    txt = txt.replace('add action=accept chain=input comment="winbox depuis partout" dst-port=8291 protocol=tcp\n',
                      'add action=drop chain=input in-interface-list=!LAN\n')
    txt = txt.replace("/ip upnp\nset enabled=yes", "/ip upnp\nset enabled=no").replace("set enabled=yes\n/ip ipsec", "set enabled=no\n/ip ipsec")
    from fwaudit.fw import mikrotik
    a = run(mikrotik.to_model(txt))
    assert sev(a, "pol.default.input") == 0
    assert not [f for f in a.findings if f.id.startswith("expo.admin") and f.severity >= MAJOR]
    assert sev(a, "expo.dns") is None


def test_sophos_stormshield_watchguard_unifi(tmp_path):
    s = run(load.from_file(CFG / "sophos_entities.xml")[0])
    assert sev(s, "pol.inbound.3") == CRIT and sev(s, "pol.shadow.4") == MAJOR and sev(s, "pol.wide.2") == MAJOR
    assert sev(s, "sys.fw") == MAJOR and sev(s, "sys.vpn.Agence") == MAJOR
    st = run(load.from_file(stormshield_zip(tmp_path))[0])
    assert sev(st, "pol.inbound.3") == CRIT and [f for f in st.findings if f.id.startswith("expo.admin") and f.severity >= MAJOR]
    assert sev(st, "pol.anyany") is None                       # la règle « tout ouvert » est désactivée
    wg = run(load.from_file(CFG / "watchguard.xml")[0])
    assert sev(wg, "pol.anyany.4") == CRIT and sev(wg, "sys.vpn.BOVPN-Agence") == MAJOR
    assert [f for f in wg.findings if f.id == "sys.admin.clear"]       # Telnet vers le boîtier
    u = run(load.from_file(CFG / "unifi_api.json", "unifi")[0])
    assert sev(u, "expo.nat") == CRIT and sev(u, "expo.upnp") == MAJOR and sev(u, "pol.redundant") == MINOR
    assert [f for f in u.findings if f.id.startswith("expo.admin") and f.severity == MAJOR]


def test_unifi_network11_real_structure():
    """Structure type d'une console UniFi OS / Network 11 : règles prédéfinies, retours, portail invités,
    politiques par défaut des paires de zones, règles par client, redirection limitée par groupe d'adresses."""
    import json

    from fwaudit.fw import unifi
    data = json.loads((CFG / "unifi_network11.json").read_text(encoding="utf-8"))
    cfg = unifi.to_model(data)
    raw = unifi.sanitize(data)
    assert "SECRET" not in json.dumps(raw) and "zone_key" in json.dumps(raw) and "x_ssh_password_auth" in json.dumps(raw)
    assert len({r.id for r in cfg.rules}) == len(cfg.rules)                       # identifiants uniques
    dsm = next(n for n in cfg.nat if n.name.startswith("DSMS"))
    assert dsm.src_restrict and "198.51.100.4" in dsm.src_restrict
    a = analyze({"config": cfg.to_dict(), "meta": {"raw_api": raw}, "tests": {}})
    assert not a.rule_errors
    crit_or_major = [(f.id, f.title) for f in a.findings if f.severity >= MAJOR]
    # seul vrai problème : le réseau Caméras n'est bloqué vers Bureau par aucune règle (IoT, lui, l'est)
    assert len(crit_or_major) == 1 and "Caméras" in crit_or_major[0][1], crit_or_major
    assert not [f for f in a.findings if f.id.startswith(("pol.shadow", "pol.redundant", "pol.anyany", "pol.wide"))]
    assert not [f for f in a.findings if "Return" in f.title or "Guest" in f.title or "10.30.40" in f.title]
    assert sev(a, "expo.nat") != CRIT and sev(a, "sys.unifi.ssh") is None


def test_clean_fortigate_has_no_major():
    txt = '''#config-version=FGT40F-7.4.5-FW-build2702:opmode=0:vdom=0
config system global
    set hostname "FGT-OK"
    set admintimeout 10
end
config system interface
    edit "wan1"
        set ip 203.0.113.2 255.255.255.248
        set allowaccess ping
        set role wan
    next
    edit "lan"
        set ip 192.168.1.254 255.255.255.0
        set allowaccess ping https ssh
        set role lan
    next
end
config system admin
    edit "jdupont"
        set accprofile "super_admin"
        set trusthost1 192.168.1.0 255.255.255.0
        set two-factor fortitoken
    next
end
config log syslogd setting
    set status enable
end
config firewall address
    edit "LAN"
        set subnet 192.168.1.0 255.255.255.0
    next
end
config firewall service group
    edit "Web"
        set member "HTTP" "HTTPS" "DNS"
    next
end
config firewall policy
    edit 1
        set name "Web sortant"
        set srcintf "lan"
        set dstintf "wan1"
        set action accept
        set srcaddr "LAN"
        set dstaddr "all"
        set service "Web"
        set utm-status enable
        set ips-sensor "default"
        set webfilter-profile "default"
        set av-profile "default"
        set logtraffic all
    next
end
'''
    a = run(forti.to_model(txt))
    bad = [(f.id, f.title) for f in a.findings if f.severity >= MAJOR]
    assert not bad, bad
    assert a.scores["global"] >= 85


def test_windows_semantics_no_shadow():
    from fwaudit.fw import windows
    data = {"profiles": [{"name": n, "enabled": "True", "inbound": "Block", "outbound": "Allow", "log_blocked": "True"}
                         for n in ("Domain", "Private", "Public")],
            "rules": [{"n": "Tout", "e": True, "d": 1, "a": 1, "p": 256, "lp": "*", "ra": "*", "pr": 7},
                      {"n": "RDP", "e": True, "d": 1, "a": 1, "p": 6, "lp": "3389", "ra": "*", "pr": 7},
                      {"n": "Python", "e": True, "d": 1, "a": 1, "p": 6, "lp": "*", "ra": "*", "pr": 4, "app": "C:\\python.exe"},
                      {"n": "Store", "e": True, "d": 1, "a": 1, "p": 256, "lp": "*", "ra": "*", "pr": 7, "owner": "S-1-5-21-1-1001"}],
            "host": {"name": "PC1", "os": "Windows 11", "build": "26100", "server": False},
            "connections": {"alias": "Ethernet", "category": "Public"}}
    a = run(windows.to_model(data))
    ids = {f.id: f.severity for f in a.findings}
    assert ids.get("pol.win.anyport") == MAJOR and ids.get("pol.win.3389") == MAJOR and ids.get("pol.win.prog") == MINOR
    assert "pol.redundant" not in ids and not any(i.startswith("pol.shadow") for i in ids)    # pas d'ordre sous Windows
    prog = next(f for f in a.findings if f.id == "pol.win.prog")
    assert len(prog.evidence) == 1                                                            # la règle du Store n'y figure pas
    data["profiles"][2]["enabled"] = "False"
    assert {f.id: f.severity for f in run(windows.to_model(data)).findings}.get("sys.win.off.Public") == CRIT


def test_real_tests_logic():
    cfg = load.from_file(CFG / "forti_siege.conf")[0]
    tests = {"egress": {"tcp": {"445": {"open": True}, "25": {"open": True}, "443": {"open": True}, "22": {"open": False}},
                        "dns_direct": {"8.8.8.8": {"provider": "Google", "ok": True}}, "dot": True, "doh": False},
             "audit_network": {"network": "10.20.40.0/24", "role": "guest"},
             "segmentation": {"192.168.1.0/24": {"name": "internal", "role": "lan", "scanned": 254, "reachable": 3,
                                                 "hosts": {"192.168.1.10": {"ports": [445, 3389]}}, "gateway": "192.168.1.254"}},
             "external": {"from_ip": "198.51.100.200", "ports_tested": 200,
                          "targets": {"203.0.113.3": {"open": [3389, 8443, 5900], "web": [{"port": 8443, "title": "FortiGate", "status": 200}],
                                                      "banners": {}, "udp": {"dns_53": False, "snmp_public": True}}}}}
    a = run(cfg, tests)
    got = {f.id: f.severity for f in a.findings}
    assert got["test.egress.mismatch.445"] == MAJOR          # la règle 6 devait bloquer SMB… mais elle est masquée
    assert got["test.egress.25"] == MAJOR and got["test.dns.direct"] == MINOR
    assert got["test.seg.192.168.1.0/24"] == CRIT            # depuis le réseau invités, un serveur SMB/RDP est joignable
    assert got["test.ext.sens.203.0.113.3"] == CRIT and got["test.ext.admin.203.0.113.3"] == MAJOR
    assert got["test.ext.unexp.203.0.113.3"] == MAJOR        # 5900 n'est prévu nulle part dans la config
    assert got["test.ext.snmp.203.0.113.3"] == CRIT


def test_partial_and_empty_inputs():
    for snap in ({}, {"config": {"vendor": "X"}}, {"config": {"vendor": "X", "rules": [], "interfaces": []}, "tests": {"egress": {"error": "x"}}}):
        a = analyze(snap)
        assert not a.rule_errors, a.rule_errors


def test_watchguard_real_structure():
    """Structure type d'un config.xml Fireware : proxys (firewall 4) qui laissent passer, politiques système
    (property 32), NAT porté par la politique, alias enveloppés et imbriqués, géolocalisation, VLAN, agrégat 0.0.0.0."""
    cfg = load.from_file(CFG / "watchguard_fireware.xml")[0]
    roles = {i.name: (i.role, i.ips) for i in cfg.interfaces}
    assert "Any-External" not in roles                                                # zones intégrées : pas des interfaces
    assert roles["OPERATEUR"] == ("wan", ["203.0.113.77/29"]) and roles["vlan-invite"][0] == "guest"
    assert roles["VOIP"][0] == "lan" and roles["TUNNEL-SECOND"][0] == "vpn"
    assert roles["AGGR-LAN"][1] == [] and roles["LA-1"][1] == []                     # 0.0.0.0 : pas de réseau « tout »
    by = {r.name: r for r in cfg.rules}
    assert by["SMTP-proxy Sortant-00"].action == "allow" and "IPS" in by["SMTP-proxy Sortant-00"].profiles
    assert by["Unhandled External Packet-00"].action == "deny" and by["Any From Firebox-00"].comment == "prédéfinie"
    assert by["WatchGuard-00"].layer == "input"
    nat = {n.id: n for n in cfg.nat}
    assert nat["VIP-FTP"].int_ip == "192.168.1.15" and "RESTRICTION_FRANCE" in nat["VIP-FTP"].src_restrict[0]
    assert nat["VIP-RDP"].src_restrict == ["198.51.100.10"]                            # alias enveloppé + imbriqué résolu
    v = cfg.vpn[0]
    assert len(cfg.vpn) == 1 and v.ike == 2 and v.enc == ["AES-256"] and v.auth == ["SHA2-256"] and v.dh == [14]
    assert cfg.services["log_remote"] is False and not cfg.services["snmp_communities"]
    a = run(cfg, {"egress": {"tcp": {"25": {"open": True}, "80": {"open": True}}}})
    got = {f.id: f.severity for f in a.findings}
    assert not [i for i in got if i.startswith("test.egress.mismatch")], got        # le proxy SMTP laisse passer
    assert got.get("pol.inbound.3") == MAJOR                                          # FTP ouvert (France seulement)
    assert got.get("pol.wide.8") == MINOR                                             # tout autorisé dans le tunnel
    assert not [i for i in got if i.endswith(".2") or i.startswith("pol.redundant")], got
    assert [f for f in a.findings if f.id.startswith("expo.admin.") and "#7" in f.title and f.severity == MINOR]
    assert got.get("sys.vpn.SITE-SECOND") == 0 and got.get("sys.log") == MINOR
    # IP publique vue depuis le réseau d'audit hors des interfaces Internet du pare-feu : autre chemin de sortie
    a2 = run(cfg, {"egress": {"tcp": {"25": {"open": True}}}, "public_measured": "198.51.100.225"})
    assert {f.id: f.severity for f in a2.findings}.get("test.path") == MAJOR
    assert "test.path" not in got
    a3 = run(cfg, {"egress": {"tcp": {"25": {"open": True}, "4444": {"open": True}, "22": {"open": False}}},
                   "audit_network": {"network": "192.168.1.0/24", "interface": "LAN", "role": "lan"}})
    assert {f.id: f.severity for f in a3.findings}.get("test.egress.unexpected") == MAJOR   # 4444 sort sans règle
    a4 = run(cfg, {"egress": {"tcp": {"25": {"open": True}, "22": {"open": False}}},
                   "audit_network": {"network": "192.168.1.0/24", "interface": "LAN", "role": "lan"}})
    assert [f for f in a4.findings if f.id == "test.egress.match"]
    eg = next(f for f in a.findings if f.id == "test.egress.25")
    assert eg.severity == MINOR and "#4" in eg.detail                                  # prévu par le proxy SMTP, inspecté
    adm = next(f for f in a.findings if f.id.startswith("expo.admin.") and "#7" in f.title)
    assert "192.168." not in adm.title                                                # seules les sources publiques sont citées


def test_probes_proxy_and_interception(monkeypatch):
    """Pare-feu qui répond à la place des appareils (proxy DNS transparent) et serveur de test vu à travers un proxy."""
    from fwaudit.scan import probes

    class R:
        def __init__(self, ok):
            self.reached = ok
    alive = {"192.168.20.10", "192.168.20.11", "192.168.20.12"}
    monkeypatch.setattr(probes.icmp, "probe", lambda h, timeout_ms=0: R(h in alive))

    def scan(hosts, plist, timeout=0, workers=0, cancel=None):
        out = {}
        for h in hosts:
            ps = [53] if 53 in plist else []                 # le pare-feu « ouvre » 53 partout
            if h == "192.168.20.10" and 445 in plist:
                ps.append(445)
            out[h] = ps
        return out
    monkeypatch.setattr(probes.ports, "scan", scan)
    res = probes.segmentation([{"name": "invites", "network": "192.168.20.0/24", "role": "guest", "gateway": "192.168.20.1"}], [])
    r = res["192.168.20.0/24"]
    assert r["intercepted_ports"] == [53]
    assert r["hosts"]["192.168.20.10"]["ports"] == [445] and r["hosts"]["192.168.20.11"]["ports"] == []
    a = analyze({"config": {"vendor": "X", "rules": [], "interfaces": []}, "meta": {}, "tests": {"segmentation": res}})
    assert [f for f in a.findings if f.id.startswith("test.seg.proxy.")]

    monkeypatch.setattr(probes.socket, "gethostbyname", lambda h: "203.0.113.9")
    monkeypatch.setattr(probes, "_probe_port", lambda host, ip, port, expect, timeout=4.0:
                        "intercepted" if port in (80, 443) else "closed")
    monkeypatch.setattr(probes.dnsmsg, "query", lambda *a, **k: {"ok": False})
    monkeypatch.setattr(probes.tests, "tcp_connect_ms", lambda *a, **k: None)
    monkeypatch.setattr(probes.tests, "sntp_offset", lambda *a, **k: {"ok": False})
    monkeypatch.setattr(probes.urllib.request, "urlopen", lambda *a, **k: (_ for _ in ()).throw(OSError()))
    e = probes.egress()
    assert not e.get("error") and e.get("proxied") and e["tcp"]["443"]["open"] and not e["tcp"]["22"]["open"]



FORTI_REAL = """#config-version=FGT60F-7.4.0-FW-build2000-250101:opmode=0:vdom=0:user=admin
config system global
    set hostname "FW-SITE"
    set admin-https-redirect enable
end
config system interface
    edit "wan1"
        set ip 203.0.113.154 255.255.255.252
        set allowaccess ping https ssh
        set role wan
    next
    edit "LAN_SITE"
        set ip 10.90.43.254 255.255.255.0
        set allowaccess ping https ssh http
        set role lan
        set interface "internal1"
        set vlanid 43
    next
    edit "WIFI-INVITE"
        set ip 10.90.45.254 255.255.255.0
        set role lan
        set interface "internal1"
        set vlanid 45
    next
    edit "naf.root"
        set type tunnel
    next
    edit "internal3"
        set type physical
    next
end
config system sdwan
    set status enable
    config zone
        edit "virtual-wan-link"
        next
        edit "WAN_SITE"
        next
    end
    config members
        edit 1
            set interface "wan1"
            set zone "WAN_SITE"
        next
    end
end
config firewall address
    edit "LAN_43"
        set subnet 10.90.43.0 255.255.255.0
    next
    edit "PRESTA"
        set subnet 198.51.100.224 255.255.255.240
    next
    edit "CYBER"
        set subnet 5.61.56.7 255.255.255.255
    next
end
config firewall vip
    edit "VIP_RDP_DC"
        set extip 203.0.113.154
        set mappedip "10.90.43.199"
        set extintf "wan1"
        set portforward enable
        set extport 3389
        set mappedport 3389
    next
end
config firewall policy
    edit 39
        set name "Blocage Cyber"
        set srcintf "LAN_SITE"
        set dstintf "WAN_SITE"
        set srcaddr "LAN_43"
        set dstaddr "CYBER"
        set schedule "always"
        set service "ALL"
    next
    edit 4
        set name "O365"
        set srcintf "LAN_SITE"
        set dstintf "WAN_SITE"
        set action accept
        set srcaddr "LAN_43"
        set internet-service enable
        set internet-service-name "Microsoft-Office365"
        set schedule "always"
    next
    edit 16
        set name "TELEMAINTENANCE"
        set srcintf "WAN_SITE"
        set dstintf "LAN_SITE"
        set action accept
        set srcaddr "PRESTA"
        set dstaddr "VIP_RDP_DC"
        set schedule "always"
        set service "ALL"
    next
    edit 13
        set name "AD_to_WIFI-INVITE"
        set srcintf "LAN_SITE"
        set dstintf "WIFI-INVITE"
        set action accept
        set srcaddr "all"
        set dstaddr "all"
        set schedule "always"
        set service "ALL"
    next
end
config firewall local-in-policy
    edit 1
        set intf "WAN_SITE"
        set srcaddr "PRESTA"
        set srcaddr-negate enable
        set dstaddr "all"
        set service "SSH" "HTTPS"
        set schedule "always"
    next
end
"""


def test_fortigate_real_structure():
    """Structure relevée sur un vrai FortiGate 80F (FortiOS 7.4) : identifiants de règles hors ordre, destination
    « Internet Service », VIP dont la source est restreinte par la RÈGLE, local-in « tout sauf le prestataire »."""
    cfg = forti.to_model(FORTI_REAL)
    o365 = next(r for r in cfg.rules if r.name == "O365")
    assert o365.dst_set.opaque == frozenset(["Microsoft-Office365"])
    li = next(r for r in cfg.rules if r.id == "local-in 1")
    assert li.action == "deny" and li.src_set.negate and li.layer == "input"
    a = run(cfg)
    got = {f.id: f for f in a.findings}
    assert not [i for i in got if i.startswith("pol.shadow")], [f.title for f in a.findings]   # O365 n'est pas masquée
    assert not [f for f in a.findings if f.id.startswith("expo.nat.") and f.severity >= MAJOR]  # RDP limité par la règle 16
    assert "198.51.100.224/28" in " ".join(got["expo.nat.list"].evidence)
    # « ALL » vers une VIP à redirection de port = seul le port publié (RDP), pas « tous les services »
    assert got["pol.inbound.16"].title.startswith("Accès depuis Internet à Bureau à distance (RDP)")
    assert got["pol.wide.13"].severity == MINOR                                       # LAN -> invités
    adm = [f.title for f in a.findings if f.id.startswith("expo.admin.")]
    assert adm and all("limité" in t and "198.51.100.224/28" in t for t in adm), adm         # local-in « sauf prestataire »
    assert "sys.admin.clear" not in got                                               # HTTP redirigé vers HTTPS
    names = {i.name for i in cfg.interfaces}
    assert "naf.root" not in names and "internal3" not in names and "wan1" in names     # ports inutilisés retirés
    assert next(i for i in cfg.interfaces if i.name == "wan1").zone == "WAN_SITE"      # membre SD-WAN


def test_egress_zone_and_vpn_audit_network():
    """UniFi (paires de zones) : la règle « External -> External » ne s'applique pas au poste d'audit ; poste raccordé
    par le VPN d'accès distant : sortie non évaluée (tunnel partagé), aucun constat de sortie."""
    import json

    from fwaudit.fw import unifi
    data = json.loads((CFG / "unifi_network11.json").read_text(encoding="utf-8"))
    cfg = unifi.to_model(data)
    tcp = {str(p): {"open": True} for p in (22, 25, 445, 4444)} | {"9001": {"open": False}}
    base = {"config": cfg.to_dict(), "meta": {"raw_api": unifi.sanitize(data)}}
    lan = analyze(base | {"tests": {"egress": {"tcp": tcp}, "audit_network": {
        "network": "10.30.10.0/24", "interface": "Bureau", "role": "lan", "ip": "10.30.10.20"}}})
    assert "test.egress.unexpected" not in {f.id for f in lan.findings}
    vpn = analyze(base | {"tests": {"egress": {"tcp": tcp}, "audit_network": {
        "network": "192.168.1.0/24", "interface": "Serveur OpenVPN", "role": "vpn", "ip": "192.168.1.5"}}})
    eg = [f for f in vpn.findings if f.id.startswith("test.egress")]
    assert [f.id for f in eg] == ["test.egress.vpn"] and eg[0].severity == INFO


def test_fortigate_vdom_only_mpls_geo_snmp():
    """Sauvegarde d'un seul VDOM (FortiOS 7.4, données fictives) : lien MPLS en PPPoE « role wan »,
    tunnels IPsec, administration limitée par local-in à un groupe contenant un PAYS, service SNMP redéfini en TCP."""
    cfg = load.from_file(CFG / "forti_vdom_mpls.conf")[0]
    roles = {i.name: i.role for i in cfg.interfaces}
    assert roles["wan100"] == "wan" and roles["op200"] == "mpls" and roles["PARTENAIRE"] == "vpn"
    assert cfg.hostname == "VDOM CLIENT" and cfg.services["admin_https_port"] == "10443" and cfg.services["log_remote"] is None
    a = run(cfg)
    ids = {f.id: f for f in a.findings}
    assert not any("op200" in f.title for f in a.findings if f.id.startswith("expo.admin"))     # MPLS : pas Internet
    assert not any(f.id.startswith("pol.inbound") and "[op200" in f.detail for f in a.findings)
    https = next(f for f in a.findings if f.id.startswith("expo.admin.administration-web-https"))
    assert https.severity == MAJOR and "tout le pays" in https.title                          # pays entier ≠ adresses de confiance
    snmp = next(f for f in a.findings if f.id.startswith("expo.admin.snmp"))
    assert snmp.severity == MAJOR and "UDP 161" in snmp.title
    assert ids["sys.log"].severity == NOT_CHECKED and "sys.global" in ids
    assert any(f.id.startswith("expo.ssl.tls") for f in a.findings)
    assert ids["pol.inbound.4"].severity == MAJOR and "pays" in ids["pol.inbound.4"].detail       # caméra ouverte à tout le pays
    assert any(e.startswith("Publication :") and "pays" in e for e in ids["pol.inbound.4"].evidence)   # VIP rattachée à la règle


WG_DISABLED_OPTIONAL = """<profile><for-version>12.12.4</for-version>
<address-group-list>
 <address-group><name>WatchGuard.1.from.1.pcy</name><addr-group-member><member><type>1</type>
  <host-ip-addr>203.0.113.7</host-ip-addr></member></addr-group-member></address-group>
</address-group-list>
<service-list><service><name>WG-Firebox-Mgmt</name><service-item><member><type>1</type><protocol>6</protocol>
 <server-port>4117</server-port></member></service-item></service></service-list>
<policy-list>
 <policy><name>WatchGuard-00</name><property>0</property><service>WG-Firebox-Mgmt</service><firewall>1</firewall>
  <from-alias-list><alias>WatchGuard.1.from</alias></from-alias-list>
  <to-alias-list><alias>Firebox</alias></to-alias-list><log>0</log><enable>1</enable></policy>
</policy-list>
<alias-list>
 <alias><name>WatchGuard.1.from</name><property>16</property><alias-member-list>
  <alias-member><type>2</type><alias-name>Any-Trusted</alias-name></alias-member>
  <alias-member><type>2</type><alias-name>Any-Optional</alias-name></alias-member>
  <alias-member><type>1</type><user>Any</user><address>WatchGuard.1.from.1.pcy</address><interface>Any</interface></alias-member>
 </alias-member-list></alias>
</alias-list>
<interface-list>
 <interface><name>WAN</name><if-item-list><item><physical-if><if-num>0</if-num><enabled>1</enabled><if-property>2</if-property>
  <ip>198.51.100.2</ip><netmask>255.255.255.248</netmask></physical-if></item></if-item-list></interface>
 <interface><name>LAN</name><if-item-list><item><physical-if><if-num>1</if-num><enabled>1</enabled><if-property>1</if-property>
  <ip>192.168.0.1</ip><netmask>255.255.255.0</netmask></physical-if></item></if-item-list></interface>
 <interface><name>Optional-1</name><if-item-list><item><physical-if><if-num>2</if-num><enabled>0</enabled><if-property>3</if-property>
  <ip>0.0.0.0</ip></physical-if></item></if-item-list></interface>
</interface-list>
</profile>"""


def test_watchguard_any_optional_without_interface(tmp_path):
    """Any-Optional sans interface Optional active ne désigne personne : la règle n'est pas « depuis tout »."""
    p = tmp_path / "wg.xml"
    p.write_text(WG_DISABLED_OPTIONAL, encoding="utf-8")
    cfg = load.from_file(p)[0]
    r = next(x for x in cfg.rules if x.name == "WatchGuard-00")
    assert not r.src_set.is_any
    a = run(cfg)
    adm = [f for f in a.findings if f.id.startswith("expo.admin")]
    assert adm and max(f.severity for f in adm) == MINOR and "203.0.113.7" in adm[0].title


WG_ITF_ALIAS = """<profile><for-version>12.12.4</for-version>
<address-group-list>
 <address-group><name>APS.1.alm</name><addr-group-member><member><type>1</type>
  <host-ip-addr>192.168.2.82</host-ip-addr></member></addr-group-member></address-group>
 <address-group><name>SRV.1.alm</name><addr-group-member><member><type>1</type>
  <host-ip-addr>192.168.2.3</host-ip-addr></member></addr-group-member></address-group>
</address-group-list>
<policy-list>
 <policy><name>ZONEC-to-SRV-00</name><property>0</property><service>Any</service><firewall>1</firewall>
  <from-alias-list><alias>ZONEC-to-SRV.1.from</alias></from-alias-list>
  <to-alias-list><alias>SRV</alias></to-alias-list><log>0</log><enable>1</enable></policy>
 <policy><name>LAN-to-ZONEB-00</name><property>0</property><service>Any</service><firewall>1</firewall>
  <from-alias-list><alias>LAN</alias></from-alias-list>
  <to-alias-list><alias>ZONEB</alias></to-alias-list><log>1</log><enable>1</enable></policy>
</policy-list>
<alias-list>
 <alias><name>ZONEC-to-SRV.1.from</name><property>16</property><alias-member-list>
  <alias-member><type>2</type><alias-name>ZONEC</alias-name></alias-member>
  <alias-member><type>2</type><alias-name>APS</alias-name></alias-member></alias-member-list></alias>
 <alias><name>APS</name><property>0</property><alias-member-list>
  <alias-member><type>1</type><user>Any</user><address>APS.1.alm</address><interface>Any</interface></alias-member>
 </alias-member-list></alias>
 <alias><name>SRV</name><property>0</property><alias-member-list>
  <alias-member><type>1</type><user>Any</user><address>SRV.1.alm</address><interface>Any</interface></alias-member>
 </alias-member-list></alias>
 <alias><name>ZONEC</name><property>2</property><alias-member-list>
  <alias-member><type>1</type><user>Any</user><address>Any</address><interface>ZONEC</interface></alias-member></alias-member-list></alias>
 <alias><name>LAN</name><property>2</property><alias-member-list>
  <alias-member><type>1</type><user>Any</user><address>Any</address><interface>LAN</interface></alias-member></alias-member-list></alias>
 <alias><name>ZONEB</name><property>2</property><alias-member-list>
  <alias-member><type>1</type><user>Any</user><address>Any</address><interface>ZONEB</interface></alias-member></alias-member-list></alias>
</alias-list>
<interface-list>
 <interface><name>WAN</name><if-item-list><item><physical-if><enabled>1</enabled><if-property>2</if-property>
  <ip>198.51.100.2</ip><netmask>255.255.255.248</netmask></physical-if></item></if-item-list></interface>
 <interface><name>LAN</name><if-item-list><item><physical-if><enabled>1</enabled><if-property>1</if-property>
  <ip>192.168.2.1</ip><netmask>255.255.255.0</netmask></physical-if></item></if-item-list></interface>
 <interface><name>ZONEB</name><if-item-list><item><physical-if><enabled>1</enabled><if-property>1</if-property>
  <ip>192.168.1.1</ip><netmask>255.255.255.0</netmask></physical-if></item></if-item-list></interface>
 <interface><name>ZONEC</name><if-item-list><item><physical-if><enabled>1</enabled><if-property>1</if-property>
  <ip>192.168.10.1</ip><netmask>255.255.255.0</netmask></physical-if></item></if-item-list></interface>
</interface-list>
</profile>"""


def test_watchguard_interface_alias_and_private_zoneless(tmp_path):
    """Alias d'interface = réseau de l'interface ; IP internes sans zone = zone de leur réseau (pas « Internet »).
    Une règle tout un réseau -> tout un réseau reste « tout autoriser entre zones internes »."""
    p = tmp_path / "wg.xml"
    p.write_text(WG_ITF_ALIAS, encoding="utf-8")
    cfg = load.from_file(p)[0]
    r = next(x for x in cfg.rules if x.name == "ZONEC-to-SRV-00")
    assert not r.src_set.is_any and "Any" not in r.src_zones and "LAN" in r.src_zones
    a = run(cfg)
    ids = {f.id: f.severity for f in a.findings}
    assert not [i for i in ids if i.startswith("pol.inbound")], ids
    assert ids.get("pol.wide.2") == MAJOR, ids


def test_sanity_flags_internet_finding_from_internal_zones(tmp_path):
    """Contrôle de cohérence : un constat « depuis Internet » sur une règle qui ne cite que des zones internes
    (source « tout » faute de réseaux lus) est signalé à l'intervenant ; une config saine n'a aucun point à vérifier."""
    from fwaudit.fw.sets import AddrSet
    p = tmp_path / "wg.xml"
    p.write_text(WG_ITF_ALIAS, encoding="utf-8")
    cfg = load.from_file(p)[0]
    assert not run(cfg).checks                                   # lecture correcte : rien à vérifier
    r = next(x for x in cfg.rules if x.name == "ZONEC-to-SRV-00")
    r.set_src(AddrSet.any())                                     # simule une mauvaise lecture des objets source
    r.src_zones = ["Any", "ZONEC"]
    a = run(cfg)
    assert any(f.id.startswith("pol.inbound") for f in a.findings)
    assert "chk.internet_internal" in {ch["id"] for ch in a.checks}
    # jamais dans le rapport PDF : le générateur n'utilise pas les points à vérifier
    from fwaudit import report
    assert ".checks" not in Path(report.__file__).read_text(encoding="utf-8")


def test_sanity_nat_zone_audit_network_and_reanalysis_diff(tmp_path):
    """Contrôles : publication vers une adresse hors réseaux, zone inconnue, poste d'audit hors réseaux du pare-feu,
    et changements entre deux analyses du même audit (effets d'une mise à jour)."""
    from fwaudit.analyze import sanity
    from fwaudit.fw.model import Nat
    p = tmp_path / "wg.xml"
    p.write_text(WG_ITF_ALIAS, encoding="utf-8")
    cfg = load.from_file(p)[0]
    before = run(cfg)
    cfg.nat.append(Nat(id="n1", name="CAM", int_ip="10.99.0.5", ext_ports="8000"))
    cfg.rules[1].dst_zones = ["ZONE-INTROUVABLE"]
    a = run(cfg, {"egress": {"tcp": {"443": {"open": True}}},
                  "audit_network": {"network": "10.200.0.0/24", "interface": "", "role": "", "ip": "10.200.0.5"}})
    ids = {ch["id"] for ch in a.checks}
    assert {"chk.nat_unknown", "chk.zone_unknown", "chk.audit_net"} <= ids, ids
    d = sanity.diff(before, a)
    assert d and d["id"] == "chk.reanalysis" and d["items"]
    assert sanity.diff(before, before) is None


FORTI_DC = '''#config-version=FG60F-7.4.0-FW-build2000-250101:opmode=0:vdom=1
config global
config system interface
    edit "wan1"
        set vdom "DATA"
        set ip 198.51.100.2 255.255.255.0
        set role wan
    next
    edit "dmz1"
        set vdom "DATA"
        set ip 10.30.1.254 255.255.255.0
        set role lan
    next
    edit "dmz-off"
        set vdom "DATA"
        set ip 10.30.6.254 255.255.255.0
        set role lan
        set status down
    next
    edit "link1"
        set vdom "DATA"
        set ip 10.255.255.2 255.255.255.252
        set type vdom-link
    next
    edit "link0"
        set vdom "CLIENT"
        set ip 10.255.255.1 255.255.255.252
        set type vdom-link
    next
    edit "lan-c"
        set vdom "CLIENT"
        set ip 192.168.199.254 255.255.255.0
        set role lan
    next
end
end
config vdom
edit DATA
config firewall vip
    edit "VIP-SRV"
        set extip 198.51.100.10
        set mappedip "10.30.1.1"
        set extintf "wan1"
    next
    edit "VIP-OFF"
        set extip 198.51.100.11
        set mappedip "10.30.6.1"
        set extintf "wan1"
    next
end
config firewall policy
    edit 2
        set name "SRV-HTTPS"
        set srcintf "wan1"
        set dstintf "dmz1"
        set action accept
        set srcaddr "all"
        set dstaddr "VIP-SRV"
        set service "HTTPS"
    next
    edit 3
        set name "SRV-SSH-LIMITE"
        set srcintf "wan1"
        set dstintf "dmz1"
        set action accept
        set srcaddr "all"
        set dstaddr "VIP-SRV"
        set service "SSH"
        set status disable
    next
    edit 4
        set name "OFF-TOUT"
        set srcintf "wan1"
        set dstintf "dmz-off"
        set action accept
        set srcaddr "all"
        set dstaddr "VIP-OFF"
        set service "ALL"
    next
    edit 5
        set name "CLIENT-INTERNET"
        set srcintf "link1"
        set dstintf "wan1"
        set action accept
        set srcaddr "all"
        set dstaddr "all"
        set service "ALL"
    next
end
config router static
    edit 1
        set gateway 198.51.100.1
        set device "wan1"
    next
    edit 2
        set dst 192.168.199.0 255.255.255.0
        set gateway 10.255.255.1
        set device "link1"
    next
end
end
config vdom
edit CLIENT
config firewall policy
    edit 2
        set name "VERS-DATA"
        set srcintf "lan-c"
        set dstintf "link0"
        set action accept
        set srcaddr "all"
        set dstaddr "all"
        set service "ALL"
    next
end
config router static
    edit 1
        set gateway 10.255.255.2
        set device "link0"
    next
end
end
'''


def test_fortigate_datacenter_vip_vdomlink_dead_rules():
    """VIP 1:1 : ports ouverts = services des règles qui la citent (pas « tous les ports ») ; liaison inter-VDOM :
    WAN du côté de la route par défaut, interne de l'autre ; règle vers une interface désactivée = sans effet ;
    extrait brut tiré de la bonne section et du bon VDOM."""
    from fwaudit.fw import forti
    cfg = forti.to_model(FORTI_DC)
    roles = {i.name: i.role for i in cfg.interfaces}
    assert roles["link1"] == "lan" and roles["link0"] == "wan", roles
    r2 = next(r for r in cfg.rules if r.id == "DATA:2")
    assert r2.vips == ["VIP-SRV"] and 'set name "SRV-HTTPS"' in r2.raw
    assert 'set name "VERS-DATA"' in next(r for r in cfg.rules if r.id == "CLIENT:2").raw
    a = run(cfg)
    titles = " | ".join(f.title for f in a.findings)
    assert "tous les ports" not in titles, titles
    assert any(f.id == "pol.dead" and "DATA:4" in f.refs.get("rules", []) for f in a.findings)
    assert not any(f.id.startswith(("pol.inbound.DATA:4", "pol.anyany.DATA:4")) for f in a.findings)
    assert not any(f.id.startswith("pol.inbound.DATA:5") for f in a.findings)          # trafic du VDOM client, pas Internet


def test_rules_stale_after_90_days():
    from fwaudit.fw import forti
    cfg = forti.to_model(FORTI_DC)
    r = next(x for x in cfg.rules if x.id == "DATA:2")
    r.hits, r.last_hit = 12, "01/01/2020"
    for x in cfg.rules:
        if x is not r:
            x.hits = 5
    a = run(cfg)
    assert any(f.id == "pol.stale" and "DATA:2" in f.refs["rules"] for f in a.findings)


def test_forti_api_hits_per_vdom(monkeypatch):
    """Mode API multi-VDOM : compteurs lus pour CHAQUE VDOM et rattachés à la règle du bon VDOM."""
    import io
    import json as _json
    import urllib.request
    from fwaudit.fw import load as ld

    answers = {"DATA": [{"policyid": 2, "hit_count": 0, "last_used": 0}, {"policyid": 4, "hit_count": 7, "last_used": 0}],
               "CLIENT": [{"policyid": 2, "hit_count": 99, "last_used": 1700000000}]}

    class Resp(io.BytesIO):
        def __enter__(self):
            return self

        def __exit__(self, *a):
            return False

    def fake(req, timeout=None, context=None):
        url = req.full_url
        if "config/backup" in url:
            return Resp(FORTI_DC.encode())
        if "firewall/policy" in url:
            vd = url.split("vdom=")[1]
            return Resp(_json.dumps({"results": answers.get(vd, [])}).encode())
        return Resp(b"{}")
    monkeypatch.setattr(urllib.request, "urlopen", fake)
    cfg, meta = ld.forti_api("192.0.2.1", "jeton")
    hits = {r.id: r.hits for r in cfg.rules}
    assert hits["DATA:2"] == 0 and hits["CLIENT:2"] == 99 and hits["DATA:4"] == 7 and meta["hits"]


def test_finding_ids_stable_across_processes():
    """Les identifiants de constats ne dépendent pas du lancement (hash() de Python est aléatoire par processus) :
    sinon le suivi (« Fait », commentaires) et les comparaisons entre analyses sont perdus."""
    import subprocess
    code = ("import sys; sys.path.insert(0, r'%s'); from fwaudit.fw import load; from fwaudit.analyze.engine import analyze; "
            "c, m = load.from_file(r'%s'); a = analyze({'config': c.to_dict(), 'meta': {}, 'tests': {}}); "
            "print(sorted(f.id for f in a.findings))") % (ROOT, CFG / "forti_siege.conf")
    outs = set()
    for seed in ("1", "2"):
        env = dict(os.environ, PYTHONHASHSEED=seed)
        outs.add(subprocess.run([sys.executable, "-c", code], env=env, capture_output=True, text=True, check=True).stdout)
    assert len(outs) == 1, outs


def test_rmm_exposed_and_vip_grouping():
    """Console de télémaintenance (RMM) joignable depuis Internet : constat dédié ; plusieurs VIP ouvertes par la
    même règle = un seul constat."""
    from fwaudit.fw import forti
    txt = FORTI_DC.replace('''    edit "VIP-OFF"''', '''    edit "VIP-NCENTRAL"
        set extip 198.51.100.20
        set mappedip "10.30.1.20"
        set extintf "wan1"
    next
    edit "VIP-SSH-A"
        set extip 198.51.100.21
        set mappedip "10.30.1.21"
        set extintf "wan1"
    next
    edit "VIP-SSH-B"
        set extip 198.51.100.22
        set mappedip "10.30.1.22"
        set extintf "wan1"
    next
    edit "VIP-OFF"''').replace('''    edit 3
        set name "SRV-SSH-LIMITE"''', '''    edit 6
        set name "RMM"
        set srcintf "wan1"
        set dstintf "dmz1"
        set action accept
        set srcaddr "all"
        set dstaddr "VIP-NCENTRAL"
        set service "HTTPS"
    next
    edit 7
        set name "SSH-SERVEURS"
        set srcintf "wan1"
        set dstintf "dmz1"
        set action accept
        set srcaddr "all"
        set dstaddr "VIP-SSH-A" "VIP-SSH-B"
        set service "SSH"
    next
    edit 3
        set name "SRV-SSH-LIMITE"''')
    a = run(forti.to_model(txt))
    ids = {f.id: f for f in a.findings}
    rmm = [f for f in a.findings if "télémaintenance" in f.title]
    assert rmm and rmm[0].severity == MAJOR and "N-able N-central" in rmm[0].title, [f.title for f in a.findings]
    ssh = [f for f in a.findings if f.id == "pol.inbound.DATA:7" or (f.id.startswith("expo.nat.") and "SSH" in f.title)]
    assert len(ssh) == 1, [f.id for f in ssh]
    assert sum("Publication :" in e for e in ssh[0].evidence) == 2 or len(ssh[0].evidence) >= 2
