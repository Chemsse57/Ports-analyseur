#!/usr/bin/env python3
"""
analyze_ports.py — Analyse un output netstat Windows et identifie les ports non standards.
Usage : python analyze_ports.py <fichier_netstat>
"""

import sys
import re
from pathlib import Path

# ─────────────────────────────────────────────────────────────────────────────
# Base de ports connus pour Windows Server / Domain Controller
# ─────────────────────────────────────────────────────────────────────────────

KNOWN_PORTS = {
    # ── Réseau de base Windows ──
    80:    ("HTTP", "Windows IIS / Web Server"),
    135:   ("MSRPC", "Microsoft RPC Endpoint Mapper"),
    139:   ("NetBIOS-SSN", "NetBIOS Session Service"),
    443:   ("HTTPS", "Windows IIS / Web sécurisé"),
    445:   ("SMB", "Server Message Block (partage de fichiers/AD)"),
    593:   ("HTTP-RPC-EPMAP", "RPC over HTTP"),
    3389:  ("RDP", "Remote Desktop Protocol"),
    5985:  ("WinRM-HTTP", "Windows Remote Management (HTTP)"),
    5986:  ("WinRM-HTTPS", "Windows Remote Management (HTTPS)"),
    47001: ("WinRM", "WinRM (port alternatif)"),

    # ── Active Directory / Domain Controller ──
    53:    ("DNS", "Domain Name System"),
    88:    ("Kerberos", "Authentification Kerberos"),
    389:   ("LDAP", "Lightweight Directory Access Protocol"),
    464:   ("Kerberos-PW", "Kerberos Password Change (kpasswd)"),
    636:   ("LDAPS", "LDAP over SSL/TLS"),
    3268:  ("GC-LDAP", "Global Catalog LDAP"),
    3269:  ("GC-LDAPS", "Global Catalog LDAP over SSL"),
    9389:  ("ADWS", "Active Directory Web Services"),

    # ── Ephemeral / RPC dynamique Windows (plage standard) ──
    # 49152–65535 : plage RPC dynamique par défaut sur Windows Vista+
    # On les marque comme "connus" dynamiquement dans le code.

    # ── Autres services Windows courants ──
    21:    ("FTP", "File Transfer Protocol"),
    22:    ("SSH", "Secure Shell"),
    25:    ("SMTP", "Simple Mail Transfer Protocol"),
    110:   ("POP3", "Post Office Protocol"),
    143:   ("IMAP", "Internet Message Access Protocol"),
    993:   ("IMAPS", "IMAP over SSL"),
    995:   ("POP3S", "POP3 over SSL"),
    1433:  ("MSSQL", "Microsoft SQL Server"),
    1434:  ("MSSQL-UDP", "SQL Server Browser"),
    3306:  ("MySQL", "MySQL Database"),
    8080:  ("HTTP-alt", "HTTP alternatif"),
    8443:  ("HTTPS-alt", "HTTPS alternatif"),
    49152: ("RPC-dyn", "RPC dynamique (début plage)"),
}

# Plage RPC dynamique Windows (Vista+)
RPC_DYNAMIC_RANGE = (49152, 65535)

# Niveau de criticité par port inhabituel
ANOMALY_HINTS = {
    23:    ("CRITIQUE", "Telnet — protocole non chiffré, très dangereux"),
    69:    ("ELEVÉ",    "TFTP — transfert non authentifié"),
    111:   ("MOYEN",    "rpcbind/portmapper — souvent ciblé"),
    512:   ("CRITIQUE", "rexec — exécution distante non chiffrée"),
    513:   ("CRITIQUE", "rlogin — accès distant non chiffré"),
    514:   ("CRITIQUE", "rsh / syslog — selon contexte"),
    1080:  ("ELEVÉ",    "SOCKS proxy — potentiel pivot"),
    1723:  ("MOYEN",    "PPTP VPN"),
    4444:  ("CRITIQUE", "Port Metasploit par défaut — reverse shell probable"),
    5900:  ("ELEVÉ",    "VNC — accès graphique distant"),
    6666:  ("CRITIQUE", "IRC / C2 — souvent utilisé par malwares"),
    6667:  ("CRITIQUE", "IRC / C2"),
    8888:  ("MOYEN",    "Port alternatif courant (Jupyter, proxies...)"),
    9090:  ("MOYEN",    "Cockpit / portails d'admin alternatifs"),
}

# ─────────────────────────────────────────────────────────────────────────────
# Parsing
# ─────────────────────────────────────────────────────────────────────────────

def parse_netstat(filepath: str) -> list[dict]:
    """Parse un fichier netstat Windows (format `netstat -ano`) et retourne les entrées LISTENING."""
    entries = []
    pattern = re.compile(
        r"^(TCP|UDP)\s+"
        r"([\d\.]+|\[[\da-fA-F:]+\]):(\d+)\s+"
        r"([\d\.]+|\[[\da-fA-F:]+\]|[\*]):(\d+|\*)\s+"
        r"(LISTENING|ESTABLISHED|TIME_WAIT|CLOSE_WAIT)?\s*"
        r"(\d+)?",
        re.IGNORECASE
    )
    with open(filepath, encoding="utf-8", errors="replace") as f:
        for line in f:
            line = line.strip()
            m = pattern.match(line)
            if not m:
                continue
            proto      = m.group(1).upper()
            local_ip   = m.group(2)
            local_port = int(m.group(3))
            state      = (m.group(6) or "").upper()
            pid        = m.group(7) or "?"

            # On ne s'intéresse qu'aux ports en écoute
            if state != "LISTENING":
                continue

            entries.append({
                "proto":      proto,
                "local_ip":   local_ip,
                "local_port": local_port,
                "state":      state,
                "pid":        pid,
            })
    return entries


# ─────────────────────────────────────────────────────────────────────────────
# Classification
# ─────────────────────────────────────────────────────────────────────────────

def is_rpc_dynamic(port: int) -> bool:
    return RPC_DYNAMIC_RANGE[0] <= port <= RPC_DYNAMIC_RANGE[1]


def classify(port: int) -> tuple[str, str, str]:
    """
    Retourne (catégorie, service, note) :
      catégorie : 'CONNU_DC', 'RPC_DYNAMIQUE', 'INHABITUEL', 'INCONNU'
    """
    if port in KNOWN_PORTS:
        svc, note = KNOWN_PORTS[port]
        return ("CONNU_DC", svc, note)
    if is_rpc_dynamic(port):
        return ("RPC_DYNAMIQUE", "RPC dyn.", "Plage RPC dynamique Windows (49152-65535) — normal pour un DC")
    return ("INHABITUEL", "?", "Port non répertorié pour un environnement Windows/DC standard")


# ─────────────────────────────────────────────────────────────────────────────
# Rapport
# ─────────────────────────────────────────────────────────────────────────────

def print_report(entries: list[dict]) -> None:
    # Dédoublonner par port (on garde toutes les IPs distinctes)
    port_map: dict[int, dict] = {}
    for e in entries:
        p = e["local_port"]
        if p not in port_map:
            port_map[p] = {"ips": set(), "pids": set(), "proto": e["proto"]}
        port_map[p]["ips"].add(e["local_ip"])
        port_map[p]["pids"].add(e["pid"])

    known    = {}
    rpc_dyn  = {}
    unusual  = {}

    for port, info in sorted(port_map.items()):
        cat, svc, note = classify(port)
        entry = {
            "port":  port,
            "proto": info["proto"],
            "ips":   sorted(info["ips"]),
            "pids":  sorted(info["pids"]),
            "svc":   svc,
            "note":  note,
            "cat":   cat,
        }
        if cat == "CONNU_DC":
            known[port] = entry
        elif cat == "RPC_DYNAMIQUE":
            rpc_dyn[port] = entry
        else:
            unusual[port] = entry

    W  = 80
    HL = "─" * W

    print()
    print("=" * W)
    print("  ANALYSE DES PORTS EN ÉCOUTE — Windows Server / Domain Controller")
    print("=" * W)
    print(f"  Ports LISTENING détectés : {len(port_map)}")
    print(f"  → Connus (DC/Windows)    : {len(known)}")
    print(f"  → RPC dynamique          : {len(rpc_dyn)}")
    print(f"  → ⚠  INHABITUELS         : {len(unusual)}")
    print("=" * W)

    # ── Section 1 : ports inhabituels ──────────────────────────────────────
    print()
    if unusual:
        print("┌─ ⚠  PORTS INHABITUELS / NON STANDARDS ─────────────────────────────────┐")
        for port, e in sorted(unusual.items()):
            hint_level, hint_msg = ANOMALY_HINTS.get(port, ("", ""))
            severity = f"[{hint_level}] " if hint_level else ""
            print(f"│  PORT {port}/{e['proto']}")
            print(f"│    Service attendu : {e['svc']}")
            print(f"│    {severity}{e['note']}")
            if hint_msg:
                print(f"│    ⚡ {hint_msg}")
            print(f"│    IP(s)  : {', '.join(e['ips'])}")
            print(f"│    PID(s) : {', '.join(e['pids'])}")
            print(f"│  {HL[:W-2]}")
        print("└" + "─" * (W - 1))
    else:
        print("  ✅ Aucun port inhabituel détecté.")

    # ── Section 2 : ports connus ───────────────────────────────────────────
    print()
    print("┌─ ✅ PORTS CONNUS (Windows Server / DC) ─────────────────────────────────┐")
    for port, e in sorted(known.items()):
        print(f"│  {port:>5}/{e['proto']:<4}  {e['svc']:<20}  {e['note']}")
    print("└" + "─" * (W - 1))

    # ── Section 3 : RPC dynamique ──────────────────────────────────────────
    if rpc_dyn:
        print()
        print("┌─ 🔵 PORTS RPC DYNAMIQUES (49152-65535) ─────────────────────────────────┐")
        for port, e in sorted(rpc_dyn.items()):
            print(f"│  {port:>5}/{e['proto']:<4}  PID(s): {', '.join(e['pids'])}")
        print("│")
        print("│  Ces ports sont attribués dynamiquement par le service RPC de Windows.")
        print("│  Ils sont normaux sur un DC mais peuvent varier à chaque redémarrage.")
        print("└" + "─" * (W - 1))

    if unusual:
        print()
        print("  💡 Commandes d'investigation — ports INHABITUELS")
        print("  " + "─" * (W - 2))

        # Regrouper les ports par PID pour éviter les doublons de commandes
        pid_to_ports: dict[str, list[int]] = {}
        for port, e in sorted(unusual.items()):
            for pid in e["pids"]:
                pid_to_ports.setdefault(pid, []).append(port)

        for pid, ports in sorted(pid_to_ports.items(), key=lambda x: int(x[0]) if x[0].isdigit() else 0):
            ports_str = ", ".join(str(p) for p in sorted(ports))
            print()
            print(f"  PID {pid}  ->  ports : {ports_str}")
            print(f"     [PS - cherche le service via ImagePath]")
            print(f"     $name = Get-Process -Id {pid} | Select-Object -ExpandProperty Name; Get-ChildItem \"HKLM:\\SYSTEM\\CurrentControlSet\\Services\" | ForEach-Object {{ Get-ItemProperty $_.PSPath }} | Where-Object {{ $_.ImagePath -like \"*$name*\" }} | Select-Object PSChildName, ImagePath")
            print()
            print(f"     [FALLBACK - si pas de resultat (svchost, java, python...)]")
            print(f"     tasklist /FI \"PID eq {pid}\" /SVC")
        print()


# ─────────────────────────────────────────────────────────────────────────────
# Main
# ─────────────────────────────────────────────────────────────────────────────

def main():
    if len(sys.argv) < 2:
        print(f"Usage : python {sys.argv[0]} <fichier_netstat>")
        print()
        print("  Le fichier doit contenir la sortie de : netstat -ano")
        print("  Exemple : netstat -ano | findstr LISTENING > ports.txt")
        sys.exit(1)

    filepath = sys.argv[1]
    if not Path(filepath).exists():
        print(f"[ERREUR] Fichier introuvable : {filepath}")
        sys.exit(1)

    entries = parse_netstat(filepath)
    if not entries:
        print("[AVERTISSEMENT] Aucune entrée LISTENING trouvée. Vérifiez le format du fichier.")
        sys.exit(0)

    print_report(entries)


if __name__ == "__main__":
    main()
