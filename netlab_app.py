"""
NetLab - Practical Networking Labs + 50 LAN / Client-Server Design Projects
Run:  pip install -r requirements.txt
      streamlit run netlab_app.py
Users database: netlab_users.db is created in the same folder as this file (override with env var NETLAB_DB).
"""
import io, json, math, random, socket, threading, zipfile, ipaddress
import os, re, time, hmac, hashlib, secrets, sqlite3, datetime
import numpy as np
import pandas as pd
import streamlit as st
import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt
import networkx as nx
from PIL import Image
from matplotlib.patches import FancyBboxPatch, Rectangle, Ellipse, Circle, Polygon, Arc
from matplotlib.offsetbox import OffsetImage, AnnotationBbox

st.set_page_config(page_title="NetLab", page_icon="🌐", layout="wide")

# ============================================================================
# 1. KNOWLEDGE BASE: protocols, security, hands-on exercises
# ============================================================================
CORE_PROTOCOLS = [
    ("Ethernet (802.3)", "Data link", "-", "Frames data on wired LANs using MAC addresses.", "Use port security and disable unused ports."),
    ("802.1Q VLAN", "Data link", "-", "Tags frames to split one switch into isolated broadcast domains.", "Never use VLAN 1 for user/management traffic; prune trunks."),
    ("STP/RSTP (802.1D/w)", "Data link", "-", "Prevents Layer-2 loops in redundant topologies.", "Enable BPDU guard and root guard."),
    ("ARP", "Network", "-", "Maps IPv4 addresses to MAC addresses.", "Enable Dynamic ARP Inspection to stop ARP spoofing."),
    ("IPv4 / ICMP", "Network", "-", "Addressing, routing and diagnostics (ping, traceroute).", "Rate-limit ICMP; filter at the edge."),
    ("TCP", "Transport", "-", "Reliable, ordered delivery (3-way handshake, windowing).", "SYN-flood protection / rate limits on servers."),
    ("UDP", "Transport", "-", "Connectionless, low-latency delivery (DNS, VoIP, DHCP).", "Filter unneeded UDP services; beware amplification."),
]
SERVICES = {
    "DHCP": ("Application", "UDP 67/68", "Automatic IP, mask, gateway, DNS leasing.", "DHCP snooping; limit rogue servers."),
    "DNS": ("Application", "UDP/TCP 53", "Resolves names to IP addresses.", "Disable recursion to outsiders; consider DNSSEC."),
    "NAT": ("Network", "-", "Translates private addresses to a public address (PAT/overload).", "Not a firewall; combine with ACLs/stateful rules."),
    "HTTP/HTTPS": ("Application", "TCP 80/443", "Web services and APIs.", "Force TLS 1.2+, HSTS, valid certificates."),
    "SFTP": ("Application", "TCP 22", "Encrypted file transfer over SSH (replaces FTP).", "Key-based auth, chroot users."),
    "SMTP/IMAP": ("Application", "TCP 25/587/993", "Mail transport and retrieval.", "STARTTLS/TLS, SPF/DKIM/DMARC."),
    "SSH": ("Application", "TCP 22", "Encrypted remote administration.", "Keys only, no root login, non-default ACL source."),
    "SNMP": ("Application", "UDP 161/162", "Monitoring and management of devices.", "Use SNMPv3 (auth+priv); never 'public'."),
    "NTP": ("Application", "UDP 123", "Clock synchronisation (needed for logs, certs).", "Restrict to internal clients; authenticate."),
    "Syslog": ("Application", "UDP 514", "Central logging.", "Forward over TLS; protect log server."),
    "IPsec VPN": ("Network", "UDP 500/4500, ESP", "Encrypted site-to-site / remote access tunnels.", "IKEv2, AES-GCM, strong PSK/certs."),
    "OSPF": ("Network", "IP proto 89", "Dynamic link-state routing between routers.", "Enable area authentication; passive interfaces."),
    "WPA3 Wi-Fi": ("Data link", "802.11", "Wireless access with strong encryption.", "WPA3-SAE/Enterprise; isolate guest clients."),
    "IPP Printing": ("Application", "TCP 631", "Network printing (also LPD 515 / RAW 9100).", "Put printers in own VLAN; ACL allow only print servers."),
    "802.1X/RADIUS": ("Data link", "UDP 1812/1813", "Port/Wi-Fi authentication of users and devices.", "EAP-TLS; dynamic VLAN assignment."),
    "SIP VoIP": ("Application", "UDP/TCP 5060, RTP", "IP telephony.", "Voice VLAN + QoS; SRTP/TLS."),
    "SMB File Share": ("Application", "TCP 445", "Windows/Samba file and print sharing.", "SMB3 encryption; block at the perimeter."),
    "SQL Database": ("Application", "TCP 1433/3306/5432", "Back-end data store for client-server apps.", "Only app servers may connect; encrypt in transit."),
    "RTSP CCTV": ("Application", "TCP/UDP 554", "IP camera streaming.", "Isolated camera VLAN; change default credentials."),
}
SECURITY_LEVELS = {
    "Basic": ["Change all default passwords; enable password encryption.",
              "Disable unused switch ports and unused services.",
              "Keep firmware/OS patched; back up configurations.",
              "Use WPA2/WPA3 with a strong passphrase for Wi-Fi."],
    "Standard": ["Segment the LAN with VLANs (users, servers, printers, guests, management).",
                 "Stateful firewall/ACLs between VLANs (default deny inter-VLAN).",
                 "SSH only (no Telnet); local AAA accounts with least privilege.",
                 "Port security (max MACs per port) and BPDU guard on access ports.",
                 "Central logging (Syslog) and time sync (NTP)."],
    "Hardened": ["DHCP snooping + Dynamic ARP Inspection + IP Source Guard.",
                 "802.1X port authentication with RADIUS; dynamic VLANs.",
                 "SNMPv3 only; management VLAN reachable only from admin hosts.",
                 "IDS/IPS or flow monitoring on the core uplink; DMZ for public servers.",
                 "Encrypted tunnels (IPsec/SSL VPN) for remote access; MFA for admins.",
                 "Regular configuration audits, vulnerability scans and offsite backups."],
}
SERVICE_EXERCISES = {
    "DHCP": "Configure a DHCP pool per VLAN, exclude gateway/server addresses, then run `ipconfig /renew` on a client and capture the DORA exchange in Wireshark.",
    "DNS": "Add A and CNAME records for the servers; verify with `nslookup`/`dig`; capture a query/response.",
    "NAT": "Enable PAT overload on the WAN interface; verify with `show ip nat translations` while pinging an external host.",
    "HTTP/HTTPS": "Deploy a web server, install a self-signed certificate, force HTTPS and inspect the TLS handshake.",
    "SFTP": "Create a restricted SFTP user and transfer a file; confirm the payload is unreadable in a capture.",
    "SMTP/IMAP": "Set up a mail relay between two clients; inspect SMTP commands with Wireshark.",
    "SSH": "Disable Telnet, enable SSH v2 with key login; test from a client in the management VLAN only.",
    "SNMP": "Enable SNMPv3, poll interface counters from the server and graph utilisation.",
    "NTP": "Make the server the NTP master; verify clients synchronise (`show ntp status`).",
    "Syslog": "Send switch/router logs to the server; trigger a link flap and locate the event.",
    "IPsec VPN": "Create a site-to-site tunnel between two routers; verify with `show crypto ipsec sa`.",
    "OSPF": "Enable OSPF area 0 on all routers; verify neighbours and break a link to observe convergence.",
    "WPA3 Wi-Fi": "Configure SSID with WPA3 and a separate guest SSID mapped to the guest VLAN.",
    "IPP Printing": "Add the printer by IP, restrict access to the print server, and test a print job from two VLANs.",
    "802.1X/RADIUS": "Authenticate a client against RADIUS; observe VLAN assignment on the switch port.",
    "SIP VoIP": "Register two softphones, place a call, and measure jitter/loss in a capture.",
    "SMB File Share": "Create shares with group permissions; test access from allowed and denied VLANs.",
    "SQL Database": "Install the DB on the server; allow only the app server via ACL; test from a blocked client.",
    "RTSP CCTV": "Place cameras in an isolated VLAN and permit only the recorder to reach them.",
}

# ============================================================================
# 2. THE 50 PROJECTS
# (name, clients, switches, routers, servers, printers, APs, vlans,
#  extra services, security, topology, firewall, dmz)
# ============================================================================
BASE = "DHCP,DNS,NAT,NTP"
STD = BASE + ",SSH,Syslog"
ENT = STD + ",SNMP,OSPF"
_RAW = [
 ("Home Office LAN", 4, 1, 1, 0, 1, 1, 1, BASE, "Basic", "Star / Tree", 0, 0),
 ("Small Office LAN", 10, 1, 1, 1, 1, 1, 2, STD + ",SMB File Share", "Standard", "Star / Tree", 0, 0),
 ("Internet Cafe", 30, 2, 1, 1, 1, 1, 2, STD + ",HTTP/HTTPS", "Standard", "Star / Tree", 1, 0),
 ("University Computer Lab", 40, 2, 1, 2, 1, 1, 2, STD + ",HTTP/HTTPS,SMB File Share", "Standard", "Star / Tree", 1, 0),
 ("Secondary School Network", 60, 3, 1, 2, 2, 2, 3, STD + ",HTTP/HTTPS,WPA3 Wi-Fi", "Standard", "Star / Tree", 1, 0),
 ("Primary School ICT Room", 25, 1, 1, 1, 1, 1, 1, BASE + ",HTTP/HTTPS", "Basic", "Star / Tree", 0, 0),
 ("Library Network", 35, 2, 1, 2, 2, 3, 3, STD + ",SQL Database,WPA3 Wi-Fi", "Standard", "Star / Tree", 1, 0),
 ("Medical Clinic", 15, 2, 1, 2, 2, 2, 3, STD + ",SQL Database,WPA3 Wi-Fi", "Hardened", "Star / Tree", 1, 0),
 ("Hospital Ward Network", 80, 4, 2, 4, 4, 6, 4, ENT + ",SQL Database,802.1X/RADIUS,WPA3 Wi-Fi", "Hardened", "Dual-homed (redundant)", 1, 1),
 ("Pharmacy Branch", 8, 1, 1, 1, 2, 1, 2, STD + ",SQL Database", "Standard", "Star / Tree", 1, 0),
 ("Law Firm Office", 25, 2, 1, 2, 3, 2, 2, STD + ",SMB File Share,IPsec VPN", "Hardened", "Star / Tree", 1, 0),
 ("Accounting Firm", 20, 2, 1, 2, 2, 2, 2, STD + ",SQL Database,IPsec VPN", "Hardened", "Star / Tree", 1, 0),
 ("Bank Branch", 40, 3, 2, 4, 3, 2, 4, ENT + ",SQL Database,IPsec VPN,802.1X/RADIUS", "Hardened", "Dual-homed (redundant)", 1, 1),
 ("Microfinance Office", 15, 1, 1, 1, 2, 1, 2, STD + ",SQL Database,IPsec VPN", "Standard", "Star / Tree", 1, 0),
 ("Retail Shop POS Network", 6, 1, 1, 1, 2, 1, 2, STD + ",SQL Database", "Standard", "Star / Tree", 1, 0),
 ("Supermarket", 30, 3, 1, 2, 3, 3, 3, STD + ",SQL Database,RTSP CCTV,WPA3 Wi-Fi", "Standard", "Star / Tree", 1, 0),
 ("Restaurant & POS", 10, 1, 1, 1, 3, 2, 2, STD + ",WPA3 Wi-Fi", "Standard", "Star / Tree", 0, 0),
 ("Hotel with Guest Wi-Fi", 50, 4, 1, 3, 3, 12, 4, STD + ",SIP VoIP,WPA3 Wi-Fi,SQL Database", "Standard", "Star / Tree", 1, 0),
 ("Church / Community Hall", 8, 1, 1, 1, 1, 2, 1, BASE + ",WPA3 Wi-Fi", "Basic", "Star / Tree", 0, 0),
 ("Call Centre", 100, 5, 2, 3, 2, 4, 4, ENT + ",SIP VoIP,SQL Database", "Standard", "Dual-homed (redundant)", 1, 0),
 ("Software Development Studio", 30, 2, 1, 4, 1, 3, 3, STD + ",HTTP/HTTPS,SQL Database,SFTP", "Standard", "Star / Tree", 1, 1),
 ("Media Production House", 25, 2, 1, 3, 2, 2, 2, STD + ",SMB File Share,SFTP", "Standard", "Star / Tree", 1, 0),
 ("Print Shop", 12, 1, 1, 1, 6, 1, 2, STD + ",IPP Printing,SMB File Share", "Standard", "Star / Tree", 0, 0),
 ("Engineering CAD Lab", 35, 2, 1, 2, 2, 1, 2, STD + ",SMB File Share,SFTP", "Standard", "Star / Tree", 1, 0),
 ("Research Laboratory", 30, 3, 1, 4, 2, 3, 3, ENT + ",SFTP,SQL Database", "Hardened", "Ring", 1, 0),
 ("Mini Data Centre", 10, 4, 2, 20, 0, 0, 2, ENT + ",HTTP/HTTPS,SQL Database,SFTP", "Hardened", "Dual-homed (redundant)", 1, 1),
 ("Web Hosting Server Room", 6, 3, 2, 15, 0, 0, 2, ENT + ",HTTP/HTTPS,SQL Database,SMTP/IMAP", "Hardened", "Dual-homed (redundant)", 1, 1),
 ("Campus Hostel Network", 120, 6, 1, 2, 1, 10, 4, STD + ",WPA3 Wi-Fi", "Standard", "Star / Tree", 1, 0),
 ("Government Local Office", 45, 3, 1, 3, 4, 3, 3, ENT + ",SQL Database,IPsec VPN", "Hardened", "Star / Tree", 1, 0),
 ("Police Station Network", 40, 3, 2, 4, 3, 3, 4, ENT + ",SQL Database,RTSP CCTV,IPsec VPN", "Hardened", "Dual-homed (redundant)", 1, 0),
 ("Airport Check-in Counters", 40, 3, 2, 3, 6, 4, 3, ENT + ",SQL Database,802.1X/RADIUS", "Hardened", "Dual-homed (redundant)", 1, 0),
 ("Port Terminal Office", 55, 4, 2, 4, 3, 4, 3, ENT + ",SQL Database,IPsec VPN", "Hardened", "Ring", 1, 0),
 ("Oil & Gas Field Office", 35, 3, 2, 3, 2, 3, 3, ENT + ",IPsec VPN,SQL Database", "Hardened", "Ring", 1, 0),
 ("Factory Floor Network", 40, 4, 1, 3, 2, 4, 3, ENT + ",SQL Database", "Hardened", "Ring", 1, 0),
 ("Warehouse & Inventory", 25, 3, 1, 2, 4, 5, 2, STD + ",SQL Database,WPA3 Wi-Fi", "Standard", "Star / Tree", 1, 0),
 ("Smart Home LAN", 12, 1, 1, 1, 1, 2, 2, BASE + ",WPA3 Wi-Fi,RTSP CCTV", "Standard", "Star / Tree", 1, 0),
 ("Smart Building (IoT)", 60, 4, 1, 3, 2, 8, 4, ENT + ",WPA3 Wi-Fi,RTSP CCTV", "Hardened", "Star / Tree", 1, 0),
 ("CCTV Surveillance Network", 8, 3, 1, 2, 0, 0, 2, STD + ",RTSP CCTV", "Hardened", "Star / Tree", 1, 0),
 ("Telecom Customer Care Centre", 70, 4, 2, 3, 2, 3, 3, ENT + ",SIP VoIP,SQL Database", "Standard", "Dual-homed (redundant)", 1, 0),
 ("E-Learning Centre", 50, 3, 1, 3, 2, 4, 3, STD + ",HTTP/HTTPS,SQL Database,WPA3 Wi-Fi", "Standard", "Star / Tree", 1, 1),
 ("Training Institute", 45, 3, 1, 2, 2, 3, 3, STD + ",HTTP/HTTPS,WPA3 Wi-Fi", "Standard", "Star / Tree", 1, 0),
 ("Co-working Space", 40, 3, 1, 2, 3, 6, 3, STD + ",WPA3 Wi-Fi,802.1X/RADIUS", "Standard", "Star / Tree", 1, 0),
 ("Startup Office", 15, 1, 1, 2, 1, 2, 2, STD + ",HTTP/HTTPS,SFTP", "Standard", "Star / Tree", 1, 0),
 ("Radio / TV Studio", 30, 3, 1, 3, 2, 2, 3, STD + ",SMB File Share,SIP VoIP", "Standard", "Star / Tree", 1, 0),
 ("Courier & Logistics Hub", 28, 2, 1, 2, 4, 3, 2, STD + ",SQL Database,IPsec VPN", "Standard", "Star / Tree", 1, 0),
 ("Multi-Branch Enterprise HQ", 200, 8, 3, 8, 8, 10, 6, ENT + ",SQL Database,IPsec VPN,802.1X/RADIUS,WPA3 Wi-Fi", "Hardened", "Dual-homed (redundant)", 1, 1),
 ("Branch Office with VPN", 20, 2, 1, 1, 2, 2, 2, STD + ",IPsec VPN,SMB File Share", "Standard", "Star / Tree", 1, 0),
 ("Disaster Recovery Site", 10, 3, 2, 10, 1, 1, 2, ENT + ",SQL Database,IPsec VPN,SFTP", "Hardened", "Dual-homed (redundant)", 1, 1),
 ("Exhibition / Conference Centre", 30, 3, 1, 2, 3, 15, 3, STD + ",WPA3 Wi-Fi", "Standard", "Star / Tree", 1, 0),
 ("Capstone: Campus LAN with DMZ", 80, 5, 2, 6, 3, 6, 4, ENT + ",HTTP/HTTPS,SQL Database,SMTP/IMAP,SFTP,WPA3 Wi-Fi", "Hardened", "Dual-homed (redundant)", 1, 1),
]
PROJECTS = []
for i, t in enumerate(_RAW, 1):
    PROJECTS.append(dict(id=i, name=t[0], clients=t[1], switches=t[2], routers=t[3], servers=t[4],
                         printers=t[5], aps=t[6], vlans=t[7], services=t[8].split(","),
                         security=t[9], topology=t[10], firewall=bool(t[11]), dmz=bool(t[12])))
assert len(PROJECTS) == 50

# ============================================================================
# 3. DESIGN ENGINE
# ============================================================================
def ip_plan(d):
    """VLSM allocation. Returns DataFrame; raises ValueError if base is too small."""
    groups, n, c = [], d["vlans"], d["clients"]
    for i in range(n):
        groups.append((f"Users-{i+1}", c // n + (1 if i < c % n else 0)))
    if d["servers"]: groups.append(("Servers", d["servers"]))
    if d["printers"]: groups.append(("Printers", d["printers"]))
    if d["aps"]: groups.append(("Guest-WiFi", max(10, d["aps"] * 20)))
    groups.append(("Management", d["switches"] + d["routers"] + d["aps"] + 2))
    if d["dmz"]: groups.append(("DMZ", max(2, d["servers"] // 2 + 1)))
    base = ipaddress.ip_network(d["base"], strict=False)
    cursor, nets = int(base.network_address), {}
    for i in sorted(range(len(groups)), key=lambda k: -groups[k][1]):
        bits = max(2, math.ceil(math.log2(max(groups[i][1], 1) + 3)))
        size = 2 ** bits
        cursor = (cursor + size - 1) // size * size
        net = ipaddress.ip_network((cursor, 32 - bits))
        cursor += size
        if not net.subnet_of(base):
            raise ValueError(f"Base network {base} is too small. Use a larger block (e.g. /16 or /20).")
        nets[i] = net
    rows = []
    for i, (name, h) in enumerate(groups):
        net = nets[i]
        dhcp = name.startswith("Users") or name == "Guest-WiFi"
        start = net[10] if net.num_addresses >= 32 else net[2]
        rows.append({"VLAN": 10 * (i + 1), "Name": name, "Hosts needed": h, "Subnet": str(net),
                     "Mask": str(net.netmask), "Gateway": str(net[1]), "Usable range": f"{net[2]} - {net[-2]}",
                     "Broadcast": str(net[-1]), "DHCP pool": f"{start} - {net[-2]}" if dhcp else "static",
                     "Capacity": net.num_addresses - 3})
    return pd.DataFrame(rows).sort_values("VLAN").reset_index(drop=True)


def build_graph(d):
    G = nx.Graph()
    G.add_node("Internet", kind="cloud", layer=4)
    top = "Internet"
    if d["firewall"]:
        G.add_node("FW1", kind="firewall", layer=3); G.add_edge("Internet", "FW1"); top = "FW1"
    routers = [f"R{i+1}" for i in range(d["routers"])]
    for r in routers:
        G.add_node(r, kind="router", layer=2); G.add_edge(top, r)
    for a, b in zip(routers, routers[1:]): G.add_edge(a, b)
    sws = [f"SW{i+1}" for i in range(d["switches"])]
    for s in sws: G.add_node(s, kind="switch", layer=1)
    core, access = sws[0], (sws[1:] or [sws[0]])
    for r in routers: G.add_edge(r, core)
    for s in sws[1:]: G.add_edge(core, s)
    if d["topology"] == "Ring" and len(access) > 1:
        for a, b in zip(access, access[1:]): G.add_edge(a, b)
        G.add_edge(access[-1], core)
    if d["topology"] == "Dual-homed (redundant)" and len(access) > 1:
        for k, a in enumerate(access): G.add_edge(a, access[(k + 1) % len(access)])
    # endpoints
    placement = {s: {"PC": 0, "Server": 0, "Printer": 0, "AP": 0} for s in sws}
    for k in range(d["clients"]): placement[access[k % len(access)]]["PC"] += 1
    for k in range(d["servers"]): placement[core]["Server"] += 1
    for k in range(d["printers"]): placement[access[k % len(access)]]["Printer"] += 1
    for k in range(d["aps"]): placement[access[k % len(access)]]["AP"] += 1
    aggregate = (d["clients"] + d["servers"] + d["printers"] + d["aps"]) > 30
    for s, kinds in placement.items():
        for kind, n in kinds.items():
            if n == 0: continue
            if aggregate or n > 8:
                nm = f"{kind}s x{n}\n({s})"; G.add_node(nm, kind=kind, layer=0); G.add_edge(s, nm)
            else:
                for j in range(n):
                    nm = f"{kind}{j+1}\n({s})"; G.add_node(nm, kind=kind, layer=0); G.add_edge(s, nm)
    return G, aggregate


ICON_KINDS = {"cloud": "Internet / WAN cloud", "firewall": "Firewall", "router": "Router", "switch": "Switch",
              "PC": "Client PC", "Server": "Server", "Printer": "Printer", "AP": "Wi-Fi access point"}
_ICON_CACHE = {}


def _canvas():
    fig = plt.figure(figsize=(1.6, 1.6), dpi=100)
    ax = fig.add_axes([0, 0, 1, 1]); ax.set_xlim(0, 100); ax.set_ylim(0, 100); ax.axis("off")
    fig.patch.set_alpha(0); ax.patch.set_alpha(0)
    ax.add_patch(Ellipse((50, 9), 66, 8, fc="black", alpha=.18, ec="none"))  # ground shadow
    return fig, ax


def _rbox(ax, x, y, w, h, fc, ec="#263238", r=3, lw=1.4):
    ax.add_patch(FancyBboxPatch((x, y), w, h, boxstyle=f"round,pad=0,rounding_size={r}", fc=fc, ec=ec, lw=lw))


def _draw_icon(kind, ax):
    if kind == "cloud":
        blobs = [(28, 46, 16), (46, 58, 21), (68, 50, 18), (50, 40, 19), (34, 38, 14)]
        for x, y, r in blobs: ax.add_patch(Circle((x, y), r, fc="#e3f2fd", ec="#1e88e5", lw=2))
        for x, y, r in blobs: ax.add_patch(Circle((x, y), r - 1, fc="#e3f2fd", ec="none"))
        ax.add_patch(Circle((50, 48), 15, fc="#1e88e5", ec="#0d47a1", lw=1.5))
        for rx in (6, 14): ax.add_patch(Ellipse((50, 48), rx * 2, 30, fc="none", ec="white", lw=1))
        ax.plot([35, 65], [48, 48], color="white", lw=1); ax.plot([50, 50], [33, 63], color="white", lw=1)
    elif kind == "router":
        ax.add_patch(Rectangle((15, 32), 70, 26, fc="#1976d2", ec="#0d47a1", lw=1.5))
        ax.add_patch(Ellipse((50, 32), 70, 16, fc="#1976d2", ec="#0d47a1", lw=1.5))
        ax.add_patch(Rectangle((16, 32), 68, 2, fc="#1976d2", ec="none"))
        ax.add_patch(Ellipse((50, 58), 70, 16, fc="#64b5f6", ec="#0d47a1", lw=1.5))
        for dx, dy in [(1, 0), (-1, 0), (0, 1), (0, -1)]:
            ax.annotate("", xy=(50 + dx * 24, 58 + dy * 5.5), xytext=(50 + dx * 6, 58 + dy * 1.2),
                        arrowprops=dict(arrowstyle="-|>", color="white", lw=2, mutation_scale=9))
        for i in range(3): ax.add_patch(Circle((28 + i * 6, 40), 1.6, fc="#76ff03"))
    elif kind == "switch":
        _rbox(ax, 7, 34, 86, 30, "#546e7a", r=4)
        ax.add_patch(Rectangle((9, 58), 82, 2.5, fc="#78909c", ec="none"))
        for i in range(8):
            ax.add_patch(Rectangle((13 + i * 9.7, 46), 7, 8, fc="#cfd8dc", ec="#102027", lw=.8))
            ax.add_patch(Rectangle((15 + i * 9.7, 47.5), 3, 3, fc="#102027", ec="none"))
            ax.add_patch(Circle((16.5 + i * 9.7, 40), 1.6, fc="#76ff03" if i % 3 else "#ffb300"))
        ax.add_patch(Circle((86, 59.5), 1.5, fc="#ff5252"))
    elif kind == "firewall":
        ax.add_patch(Rectangle((10, 20), 80, 58, fc="#bcaaa4", ec="none"))
        for r in range(4):
            y = 22 + r * 14
            if r % 2 == 0: xs = [(12 + i * 19, 18) for i in range(4)]
            else: xs = [(12, 9)] + [(22.5 + i * 19, 18) for i in range(3)] + [(79.5, 9)]
            for x, w in xs: ax.add_patch(Rectangle((x, y), w, 12, fc="#e64a19", ec="#bf360c", lw=1))
        ax.add_patch(Polygon([[50, 92], [40, 76], [60, 76]], fc="#ffab00", ec="#ff6f00", lw=1.2))
        ax.add_patch(Polygon([[50, 86], [45, 77], [55, 77]], fc="#ffee58", ec="none"))
    elif kind == "Server":
        for i in range(3):
            y = 16 + i * 25
            _rbox(ax, 20, y, 60, 21, "#37474f", "#102027", r=2)
            for j in range(4): ax.add_patch(Rectangle((26, y + 4 + j * 3.6), 30, 2, fc="#90a4ae", ec="none"))
            ax.add_patch(Circle((70, y + 14), 2, fc="#76ff03")); ax.add_patch(Circle((70, y + 7), 2, fc="#ff9100"))
            ax.add_patch(Rectangle((60, y + 4), 6, 3, fc="#cfd8dc", ec="none"))
    elif kind == "PC":
        _rbox(ax, 16, 42, 68, 46, "#263238", "#000", r=3)
        ax.add_patch(Rectangle((21, 47), 58, 36, fc="#29b6f6", ec="none"))
        ax.add_patch(Polygon([[21, 83], [21, 62], [48, 83]], fc="#b3e5fc", ec="none"))
        ax.add_patch(Rectangle((44, 34), 12, 8, fc="#78909c", ec="#455a64", lw=.8))
        ax.add_patch(Rectangle((32, 30), 36, 4.5, fc="#607d8b", ec="#37474f", lw=.8))
        _rbox(ax, 16, 13, 68, 14, "#cfd8dc", "#546e7a", r=2)
        for r_ in range(2):
            for k in range(11): ax.add_patch(Rectangle((19 + k * 5.6, 15.5 + r_ * 5.5), 4, 3, fc="#78909c", ec="none"))
    elif kind == "Printer":
        ax.add_patch(Rectangle((28, 60), 44, 28, fc="white", ec="#90a4ae", lw=1))
        for k in range(3): ax.plot([34, 66], [66 + k * 6] * 2, color="#cfd8dc", lw=1)
        ax.add_patch(Rectangle((26, 16), 48, 28, fc="white", ec="#90a4ae", lw=1))
        for k in range(2): ax.plot([32, 68], [22 + k * 6] * 2, color="#b0bec5", lw=1)
        _rbox(ax, 10, 36, 80, 30, "#eceff1", "#455a64", r=4)
        ax.add_patch(Rectangle((16, 52), 24, 8, fc="#37474f", ec="none"))
        ax.add_patch(Circle((74, 56), 2.2, fc="#76ff03")); ax.add_patch(Circle((82, 56), 2.2, fc="#ffb300"))
        ax.add_patch(Rectangle((14, 40), 72, 3, fc="#90a4ae", ec="none"))
    elif kind == "AP":
        for r in (13, 23, 33): ax.add_patch(Arc((50, 36), 2 * r, 2 * r, theta1=50, theta2=130, color="#039be5", lw=4))
        ax.add_patch(Circle((50, 38), 3.5, fc="#039be5", ec="none"))
        _rbox(ax, 16, 16, 68, 16, "#fafafa", "#455a64", r=6)
        ax.add_patch(Circle((50, 24), 2.4, fc="#76ff03"))
        for x in (28, 72): ax.add_patch(Circle((x, 24), 1.6, fc="#b0bec5"))


def get_icon(kind, custom_bytes=None):
    """RGBA float array for a device. A user-uploaded image overrides the built-in drawing."""
    if custom_bytes:
        try:
            im = Image.open(io.BytesIO(custom_bytes)).convert("RGBA"); im.thumbnail((200, 200))
            return np.asarray(im, dtype=np.float32) / 255.0
        except Exception:
            pass
    if kind not in _ICON_CACHE:
        fig, ax = _canvas(); _draw_icon(kind, ax)
        buf = io.BytesIO(); fig.savefig(buf, format="png", transparent=True, dpi=100); plt.close(fig); buf.seek(0)
        _ICON_CACHE[kind] = plt.imread(buf, format="png")
    return _ICON_CACHE[kind]


def draw_graph(G, custom=None):
    custom = custom or {}
    fig, ax = plt.subplots(figsize=(12, 7.5))
    layers = {}
    for n, a in G.nodes(data=True): layers.setdefault(a["layer"], []).append(n)
    pos = {}
    for L, nodes in layers.items():
        if L == 0: continue
        for k, n in enumerate(nodes): pos[n] = ((k + 1) / (len(nodes) + 1), L * 1.25)
    parents = {}
    for e in layers.get(0, []): parents.setdefault(next(iter(G.neighbors(e))), []).append(e)
    n_sw = max(len(layers.get(1, [1])), 1)
    for p_, kids in parents.items():
        slot = 0.9 / n_sw
        step = min(slot / max(len(kids), 1) * 1.6, 0.11)
        for k, e in enumerate(kids):
            pos[e] = (pos[p_][0] + (k - (len(kids) - 1) / 2) * step, -0.15 - 1.2 * (k % 2))
    nx.draw_networkx_edges(G, pos, ax=ax, edge_color="#78909c", width=1.6)
    zoom = {"cloud": .62, "firewall": .52, "router": .52, "switch": .52, "PC": .36, "Server": .42, "Printer": .38, "AP": .38}
    drop = {"cloud": .5, "firewall": .45, "router": .45, "switch": .38, "PC": .3, "Server": .32, "Printer": .3, "AP": .3}
    for n, a in G.nodes(data=True):
        k = a["kind"]
        ax.add_artist(AnnotationBbox(OffsetImage(get_icon(k, custom.get(k)), zoom=zoom[k]), pos[n], frameon=False, zorder=3))
        ax.text(pos[n][0], pos[n][1] - drop[k], n, ha="center", va="top", fontsize=7.5, zorder=4,
                bbox=dict(boxstyle="round,pad=0.15", fc="white", ec="none", alpha=.85))
    ax.set_xlim(-0.05, 1.05); ax.set_ylim(-3.0, 5.6); ax.axis("off")
    ax.set_title("Network topology (device images - upload your own in the sidebar to replace any icon)", fontsize=9)
    fig.tight_layout()
    return fig


def capacity(d):
    ports_needed = d["clients"] + d["servers"] + d["printers"] + d["aps"] + d["routers"] + 2 * max(d["switches"] - 1, 0)
    ports_have = d["switches"] * d["ports"]
    demand = d["clients"] * d["mbps"]
    uplink = d["uplink"] * 1000
    return ports_needed, ports_have, demand, uplink


def validate(d, df):
    w = []
    need, have, demand, uplink = capacity(d)
    if need > have: w.append(f"Not enough switch ports: need ~{need}, have {have}. Add switches or use higher-density models.")
    if need < have * 0.5 and d["switches"] > 1: w.append("Switch capacity is under 50% used - you may be over-provisioned.")
    if demand > uplink: w.append(f"Estimated peak demand {demand:.0f} Mbps exceeds uplink {uplink:.0f} Mbps - oversubscribed.")
    if d["routers"] == 1: w.append("Single router = single point of failure. Consider a second router with HSRP/VRRP or OSPF.")
    if d["servers"] and not d["dmz"] and any(s in d["services"] for s in ("HTTP/HTTPS", "SMTP/IMAP")):
        w.append("Public-facing services detected but no DMZ - consider enabling the DMZ option.")
    if d["security"] == "Basic" and d["servers"] > 3: w.append("Basic security with several servers is risky; choose Standard or Hardened.")
    if d["vlans"] > 1 and d["switches"] < 2 and d["routers"] < 1: w.append("VLANs need a Layer-3 device for inter-VLAN routing.")
    return w


def gen_router(d, df):
    L = ["! ===== Core router R1 (Cisco IOS style) =====", "hostname R1", "service password-encryption",
         "no ip domain-lookup", "ip domain-name lab.local", "username admin secret <CHANGE_ME>",
         "enable secret <CHANGE_ME>", "crypto key generate rsa modulus 2048", "ip ssh version 2",
         "line vty 0 4", " transport input ssh", " login local", "!", "interface GigabitEthernet0/0",
         " description LAN trunk to SW1", " no shutdown", "!"]
    for _, r in df.iterrows():
        L += [f"interface GigabitEthernet0/0.{r['VLAN']}", f" description {r['Name']}",
              f" encapsulation dot1Q {r['VLAN']}", f" ip address {r['Gateway']} {r['Mask']}"]
        if "NAT" in d["services"]: L.append(" ip nat inside")
        L.append("!")
    L += ["interface GigabitEthernet0/1", " description WAN/ISP"]
    L.append(" ip address dhcp" if d["wan"] == "DHCP (ISP)" else " ip address <ISP_IP> <ISP_MASK>")
    if "NAT" in d["services"]: L.append(" ip nat outside")
    L += [" no shutdown", "!"]
    if "DHCP" in d["services"]:
        for _, r in df[df["DHCP pool"] != "static"].iterrows():
            net = ipaddress.ip_network(r["Subnet"]); lo, hi = str(net[1]), str(net[9] if net.num_addresses >= 32 else net[2])
            L += [f"ip dhcp excluded-address {lo} {hi}", f"ip dhcp pool {r['Name']}",
                  f" network {net.network_address} {r['Mask']}", f" default-router {r['Gateway']}",
                  " dns-server 8.8.8.8 1.1.1.1", "!"]
    if "NAT" in d["services"]:
        L += ["access-list 1 permit " + str(ipaddress.ip_network(d["base"], strict=False).network_address) + " " +
              str(ipaddress.ip_network(d["base"], strict=False).hostmask),
              "ip nat inside source list 1 interface GigabitEthernet0/1 overload", "!"]
    if "OSPF" in d["services"] and d["routers"] > 1:
        L += ["router ospf 1", " router-id 1.1.1.1"] + [f" network {r['Subnet'].split('/')[0]} {ipaddress.ip_network(r['Subnet']).hostmask} area 0" for _, r in df.iterrows()] + [" passive-interface default", " no passive-interface GigabitEthernet0/0", "!"]
    if d["security"] != "Basic":
        guest = df[df["Name"] == "Guest-WiFi"]
        L += ["ip access-list extended INTER-VLAN-POLICY"]
        if len(guest):
            L.append(f" deny ip {guest.iloc[0]['Subnet'].split('/')[0]} {ipaddress.ip_network(guest.iloc[0]['Subnet']).hostmask} any 10.0.0.0 0.255.255.255 ! block guest -> internal")
        L += [" permit ip any any", "!"]
    if "NTP" in d["services"]: L.append("ntp server <NTP_SERVER_IP>")
    if "Syslog" in d["services"]: L.append("logging host <SYSLOG_SERVER_IP>")
    if "SNMP" in d["services"]: L += ["snmp-server group LABGRP v3 priv", "snmp-server user labuser LABGRP v3 auth sha <AUTH> priv aes 128 <PRIV>"]
    if d["security"] == "Hardened": L += ["no ip http server", "no cdp run", "banner motd # Authorised access only #"]
    return "\n".join(L)


def gen_switch(d, df):
    vl = "\n".join(f"vlan {r['VLAN']}\n name {r['Name']}" for _, r in df.iterrows())
    users = df[df["Name"].str.startswith("Users")].iloc[0]["VLAN"]
    s = f"""! ===== Core switch SW1 =====
hostname SW1
spanning-tree mode rapid-pvst
spanning-tree vlan 1-4094 priority 4096
{vl}
interface range GigabitEthernet1/0/1-{max(d['switches']+d['routers'],2)}
 switchport trunk encapsulation dot1q
 switchport mode trunk
 switchport trunk native vlan 999
!
! ===== Access switch template (SW2..SWn) =====
interface range FastEthernet0/1-{d['ports']-2}
 switchport mode access
 switchport access vlan {users}
 spanning-tree portfast
 spanning-tree bpduguard enable
"""
    if d["security"] != "Basic":
        s += " switchport port-security\n switchport port-security maximum 2\n switchport port-security violation restrict\n"
    s += f"interface range GigabitEthernet0/1-2\n switchport mode trunk\n switchport trunk native vlan 999\n!\n"
    if d["security"] == "Hardened":
        s += "ip dhcp snooping\nip dhcp snooping vlan " + ",".join(str(v) for v in df['VLAN']) + "\nip arp inspection vlan " + ",".join(str(v) for v in df['VLAN']) + "\n! unused ports: shutdown + assign to blackhole VLAN 999\n"
    return s


def gen_server(d, df):
    sv = df[df["Name"] == "Servers"]
    ip = sv.iloc[0]["Gateway"].rsplit(".", 1)[0] + ".10" if len(sv) else "<SERVER_IP>"
    gw = sv.iloc[0]["Gateway"] if len(sv) else "<GATEWAY>"
    ufw = {"HTTP/HTTPS": "ufw allow 80,443/tcp", "SSH": "ufw allow from <ADMIN_NET> to any port 22 proto tcp",
           "SFTP": "ufw allow from <ADMIN_NET> to any port 22 proto tcp", "DNS": "ufw allow 53",
           "DHCP": "ufw allow 67/udp", "NTP": "ufw allow 123/udp", "SMTP/IMAP": "ufw allow 587,993/tcp",
           "SQL Database": "ufw allow from <APP_SERVER_IP> to any port 5432 proto tcp",
           "SMB File Share": "ufw allow from <USER_NET> to any port 445 proto tcp", "Syslog": "ufw allow 514/udp"}
    rules = "\n".join(ufw[s] for s in d["services"] if s in ufw)
    return f"""# ===== Linux server (Ubuntu) =====
# /etc/netplan/01-lan.yaml
network:
  version: 2
  ethernets:
    eth0:
      addresses: [{ip}/{sv.iloc[0]['Mask'] and ipaddress.ip_network(sv.iloc[0]['Subnet']).prefixlen if len(sv) else 24}]
      routes: [{{to: default, via: {gw}}}]
      nameservers: {{addresses: [8.8.8.8, 1.1.1.1]}}
# firewall (default deny)
ufw default deny incoming
ufw default allow outgoing
{rules}
ufw enable
"""


def build_doc(d, df, warns):
    need, have, demand, uplink = capacity(d)
    L = [f"# Network Design Report - {d['name']}", "",
         "## 1. Design parameters", "",
         f"| Item | Value |\n|---|---|\n| Client nodes | {d['clients']} |\n| Switches ({d['ports']}-port) | {d['switches']} |\n| Routers | {d['routers']} |\n| Servers | {d['servers']} |\n| Printers | {d['printers']} |\n| Wi-Fi access points | {d['aps']} |\n| VLANs (user) | {d['vlans']} |\n| Firewall | {'Yes' if d['firewall'] else 'No'} |\n| DMZ | {'Yes' if d['dmz'] else 'No'} |\n| Topology | {d['topology']} |\n| Base network | {d['base']} |\n| Uplink | {d['uplink']} Gbps |\n| WAN | {d['wan']} |\n| Security profile | {d['security']} |", "",
         "## 2. Capacity check", "",
         f"- Switch ports required ~{need}, available {have}.\n- Estimated peak demand {demand:.0f} Mbps vs uplink {uplink:.0f} Mbps (oversubscription {demand/uplink:.2f}:1).", ""]
    if warns: L += ["### Warnings", ""] + [f"- {w}" for w in warns] + [""]
    L += ["## 3. IP addressing plan (VLSM)", "", df.to_markdown(index=False) if _has_tabulate() else df.to_string(index=False), "",
          "## 4. Protocols used", "", "### Core protocols (always present)", "",
          "| Protocol | Layer | Port | Purpose | Security note |", "|---|---|---|---|---|"]
    L += [f"| {a} | {b} | {c} | {e} | {f} |" for a, b, c, e, f in CORE_PROTOCOLS]
    L += ["", "### Services selected for this design", "", "| Service | Layer | Port | Purpose | Security note |", "|---|---|---|---|---|"]
    L += [f"| {s} | {SERVICES[s][0]} | {SERVICES[s][1]} | {SERVICES[s][2]} | {SERVICES[s][3]} |" for s in d["services"] if s in SERVICES]
    L += ["", f"## 5. Security measures ({d['security']} profile)", ""]
    for lvl in ["Basic", "Standard", "Hardened"]:
        L += [f"- {m}" for m in SECURITY_LEVELS[lvl]]
        if lvl == d["security"]: break
    L += ["", "### Threats and mitigations", "",
          "| Threat | Mitigation |\n|---|---|\n| ARP spoofing / MITM | DAI, port security, encrypted protocols |\n| Rogue DHCP | DHCP snooping |\n| VLAN hopping | Native VLAN unused, disable DTP, prune trunks |\n| Brute-force login | SSH keys, lockout, MFA, source ACLs |\n| Lateral movement | Inter-VLAN ACL/firewall default deny |\n| DoS / SYN flood | Rate limiting, SYN cookies, upstream filtering |\n| Eavesdropping | TLS, SSH, IPsec, WPA3 |", "",
          "## 6. Hands-on lab exercises", ""]
    L += [f"{i}. **{s}** - {SERVICE_EXERCISES[s]}" for i, s in enumerate([x for x in d["services"] if x in SERVICE_EXERCISES], 1)]
    L += ["", "## 7. Verification checklist", "",
          "- [ ] Each client receives an IP from the correct VLAN pool",
          "- [ ] Clients reach their default gateway and the Internet (`ping`, `traceroute`)",
          "- [ ] Inter-VLAN policy enforced (guest cannot reach servers)",
          "- [ ] Printers reachable only via print server / permitted VLAN",
          "- [ ] Shut one uplink and confirm failover (if redundant)",
          "- [ ] Capture traffic in Wireshark and confirm sensitive services are encrypted"]
    return "\n".join(L)


def _has_tabulate():
    try:
        import tabulate  # noqa
        return True
    except Exception:
        return False


# ============================================================================
# 4. LAB HELPERS
# ============================================================================
def line_code(bits, scheme):
    lv, last, ami = [], -1, -1
    for b in bits:
        if scheme == "NRZ-L": lv += [1 if b else -1] * 2
        elif scheme == "NRZ-I":
            if b: last = -last
            lv += [last] * 2
        elif scheme == "RZ": lv += [1, 0] if b else [-1, 0]
        elif scheme == "Manchester": lv += [-1, 1] if b else [1, -1]
        elif scheme == "AMI":
            if b: ami = -ami; lv += [ami] * 2
            else: lv += [0, 0]
    return lv


def modulate(bits, scheme, spb=100, fc=4):
    t = np.arange(spb) / spb
    out = []
    for b in bits:
        if scheme == "ASK": out.append((1.0 if b else 0.0) * np.sin(2 * np.pi * fc * t))
        elif scheme == "FSK": out.append(np.sin(2 * np.pi * (2 * fc if b else fc) * t))
        else: out.append(np.sin(2 * np.pi * fc * t + (0 if b else np.pi)))
    return np.concatenate(out)


def demodulate(sig, scheme, spb=100, fc=4):
    t = np.arange(spb) / spb
    s1, s2 = np.sin(2 * np.pi * fc * t), np.sin(2 * np.pi * 2 * fc * t)
    bits = []
    for k in range(len(sig) // spb):
        seg = sig[k * spb:(k + 1) * spb]
        c1, c2 = seg @ s1 / spb, seg @ s2 / spb
        if scheme == "ASK": bits.append(int(c1 > 0.25))
        elif scheme == "FSK": bits.append(int(abs(c2) > abs(c1)))
        else: bits.append(int(c1 > 0))
    return bits


def add_noise(sig, snr_db):
    sigma = math.sqrt(0.5 / 10 ** (snr_db / 10))
    return sig + np.random.normal(0, sigma, len(sig))


def crc_div(bits, poly):
    p, n, b = [int(c) for c in poly], len(poly) - 1, list(bits)
    for i in range(len(b) - n):
        if b[i]:
            for j in range(len(p)): b[i + j] ^= p[j]
    return b[-n:]


def to_words(bits):
    bits = list(bits) + [0] * (-len(bits) % 16)
    return [int("".join(map(str, bits[i:i + 16])), 2) for i in range(0, len(bits), 16)]


def fold(words):
    s = sum(words)
    while s >> 16: s = (s & 0xFFFF) + (s >> 16)
    return s


def encode(method, bits, poly=None):
    if method == "Even parity": return bits + [sum(bits) % 2]
    if method == "Internet checksum":
        ck = (~fold(to_words(bits))) & 0xFFFF
        return list(bits) + [int(x) for x in f"{ck:016b}"]
    if method == "CRC": return bits + crc_div(bits + [0] * (len(poly) - 1), poly)
    if method == "Hamming(7,4)":
        bits = bits + [0] * (-len(bits) % 4); out = []
        for i in range(0, len(bits), 4):
            d1, d2, d3, d4 = bits[i:i + 4]
            out += [d1 ^ d2 ^ d4, d1 ^ d3 ^ d4, d1, d2 ^ d3 ^ d4, d2, d3, d4]
        return out


def check(method, cw, poly=None, n_data=None):
    """Return (ok, corrected_codeword)."""
    if method == "Even parity": return sum(cw) % 2 == 0, cw
    if method == "Internet checksum":
        return fold(to_words(cw[:-16]) + [int("".join(map(str, cw[-16:])), 2)]) == 0xFFFF, cw
    if method == "CRC": return not any(crc_div(cw, poly)), cw
    if method == "Hamming(7,4)":
        out, ok = [], True
        for i in range(0, len(cw), 7):
            c = list(cw[i:i + 7]); sidx = (c[0] ^ c[2] ^ c[4] ^ c[6]) + 2 * (c[1] ^ c[2] ^ c[5] ^ c[6]) + 4 * (c[3] ^ c[4] ^ c[5] ^ c[6])
            if sidx: ok = False; c[sidx - 1] ^= 1
            out += c
        return ok, out


def hamming_data(cw): return [b for i in range(0, len(cw), 7) for b in (cw[i + 2], cw[i + 4], cw[i + 5], cw[i + 6])]


CRCS = {"CRC-8 (x^8+x^2+x+1)": "100000111", "CRC-16-CCITT": "10001000000100001",
        "CRC-32": "100000100110000010001110110110111", "Custom": ""}


def tcp_demo(msgs):
    log = []
    srv = socket.socket(); srv.bind(("127.0.0.1", 0)); srv.listen(1); port = srv.getsockname()[1]

    def serve():
        conn, _ = srv.accept()
        with conn:
            while True:
                data = conn.recv(1024)
                if not data: break
                conn.sendall(b"ACK:" + data.upper())
        srv.close()
    t = threading.Thread(target=serve, daemon=True); t.start()
    c = socket.socket(); c.settimeout(3); c.connect(("127.0.0.1", port))
    log.append(f"[TCP] 3-way handshake complete: client {c.getsockname()} <-> server 127.0.0.1:{port}")
    for m in msgs:
        c.sendall(m.encode()); r = c.recv(1024).decode()
        log.append(f"client -> server: {m!r}   |   server -> client: {r!r}")
    c.close(); t.join(2); log.append("[TCP] connection closed (FIN/ACK exchange)")
    return log


def udp_demo(msgs, loss, retries):
    log = []
    srv = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); srv.bind(("127.0.0.1", 0)); srv.settimeout(0.3)
    port, stop = srv.getsockname()[1], threading.Event()

    def serve():
        while not stop.is_set():
            try: data, addr = srv.recvfrom(1024)
            except socket.timeout: continue
            srv.sendto(b"ACK:" + data.upper(), addr)
    t = threading.Thread(target=serve, daemon=True); t.start()
    cl = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); cl.settimeout(0.5)
    for m in msgs:
        for a in range(retries + 1):
            if random.random() < loss:
                log.append(f"{m!r}: attempt {a+1} LOST in network (simulated {loss:.0%} loss)"); continue
            cl.sendto(m.encode(), ("127.0.0.1", port))
            try:
                r, _ = cl.recvfrom(1024); log.append(f"{m!r}: attempt {a+1} delivered, reply {r.decode()!r}"); break
            except socket.timeout: log.append(f"{m!r}: attempt {a+1} timeout")
        else: log.append(f"{m!r}: GIVEN UP after {retries+1} attempts (UDP offers no guarantee)")
    stop.set(); t.join(1); srv.close(); cl.close()
    return log


# ============================================================================
# 5. PAGES
# ============================================================================
def page_data_transmission():
    st.header("Lab 1 - Data Transmission")
    tab1, tab2, tab3 = st.tabs(["Line coding", "Modulation + noise", "Delay calculator"])
    with tab1:
        bits = [int(c) for c in st.text_input("Bit string", "10110010") if c in "01"]
        schemes = st.multiselect("Encodings", ["NRZ-L", "NRZ-I", "RZ", "Manchester", "AMI"], ["NRZ-L", "Manchester", "AMI"])
        if bits and schemes:
            fig, axs = plt.subplots(len(schemes), 1, figsize=(10, 1.6 * len(schemes)), sharex=True, squeeze=False)
            for ax, s in zip(axs[:, 0], schemes):
                lv = line_code(bits, s); ax.step(np.arange(len(lv) + 1) / 2, lv + [lv[-1]], where="post")
                ax.set_ylabel(s); ax.set_ylim(-1.5, 1.5); ax.grid(alpha=.3)
                for i, b in enumerate(bits): ax.text(i + .5, 1.25, str(b), ha="center", fontsize=8)
            st.pyplot(fig)
    with tab2:
        c1, c2, c3 = st.columns(3)
        scheme = c1.selectbox("Scheme", ["ASK", "FSK", "PSK"]); snr = c2.slider("SNR (dB)", -5, 30, 8); fc = c3.slider("Carrier cycles/bit", 2, 8, 4)
        bits = [int(c) for c in st.text_input("Bits to transmit", "1011001", key="modbits") if c in "01"]
        if bits:
            tx = modulate(bits, scheme, fc=fc); rx = add_noise(tx, snr)
            out = demodulate(rx, scheme, fc=fc)
            fig, ax = plt.subplots(2, 1, figsize=(10, 4), sharex=True)
            ax[0].plot(tx); ax[0].set_ylabel("Tx"); ax[1].plot(rx, lw=.7); ax[1].set_ylabel("Rx + noise")
            st.pyplot(fig)
            st.write(f"Sent `{''.join(map(str, bits))}` -> Received `{''.join(map(str, out))}`  ({'OK' if out == bits else 'ERRORS'})")
        if st.button("Measure BER vs SNR (all schemes)"):
            rnd = [random.randint(0, 1) for _ in range(400)]; rows = []
            for s in ["ASK", "FSK", "PSK"]:
                for q in range(-4, 15, 2):
                    o = demodulate(add_noise(modulate(rnd, s, fc=fc), q), s, fc=fc)
                    rows.append({"SNR": q, "Scheme": s, "BER": max(sum(a != b for a, b in zip(rnd, o)) / len(rnd), 1e-4)})
            p = pd.DataFrame(rows).pivot(index="SNR", columns="Scheme", values="BER")
            fig, ax = plt.subplots(figsize=(8, 3.5)); p.plot(ax=ax, logy=True, marker="o"); ax.grid(alpha=.3); ax.set_ylabel("BER")
            st.pyplot(fig)
    with tab3:
        c1, c2, c3, c4 = st.columns(4)
        size = c1.number_input("File size (MB)", 0.001, 1e5, 10.0); bw = c2.number_input("Bandwidth (Mbps)", 0.1, 1e5, 100.0)
        dist = c3.number_input("Distance (km)", 0.001, 4e4, 100.0); hops = c4.number_input("Hops", 1, 50, 5)
        proc = st.slider("Processing delay per hop (ms)", 0.0, 5.0, 0.1); queue = st.slider("Queuing delay per hop (ms)", 0.0, 50.0, 1.0)
        trans = size * 8 / bw * 1000; prop = dist / 200000 * 1000
        st.dataframe(pd.DataFrame({"Component": ["Transmission", "Propagation", "Processing", "Queuing", "TOTAL"],
                                   "ms": [trans, prop, proc * hops, queue * hops, trans + prop + (proc + queue) * hops]}).round(3))
        st.caption("Transmission = L/R; Propagation = d/(2x10^8 m/s) in copper/fibre.")


def page_error_detection():
    st.header("Lab 2 - Error Detection & Correction")
    c1, c2 = st.columns(2)
    data = [int(c) for c in c1.text_input("Data bits", "1101011011") if c in "01"]
    method = c2.selectbox("Method", ["Even parity", "Internet checksum", "CRC", "Hamming(7,4)"])
    poly = None
    if method == "CRC":
        pk = st.selectbox("Polynomial", list(CRCS)); poly = st.text_input("Generator bits", CRCS[pk] or "10011")
    if not data: return
    cw = encode(method, data, poly)
    st.code("Codeword: " + "".join(map(str, cw)))
    k = st.slider("Random bit errors to inject", 0, 8, 1)
    flips = st.text_input("...or exact positions to flip (0-based, comma-separated)", "")
    if st.button("Transmit over noisy channel"):
        rx = list(cw)
        pos = [int(x) for x in flips.split(",") if x.strip().isdigit() and int(x) < len(cw)] or random.sample(range(len(cw)), min(k, len(cw)))
        for p in pos: rx[p] ^= 1
        ok, fixed = check(method, rx, poly)
        st.code("Received: " + "".join(map(str, rx)) + f"\nFlipped : {sorted(pos)}")
        if method == "Hamming(7,4)":
            st.success("Corrected" if hamming_data(fixed) == hamming_data(cw) else "Miscorrected (multi-bit error)") if not ok else st.info("No error detected" + (" (but data may be wrong)" if rx != cw else ""))
        elif ok: (st.error("UNDETECTED error!") if rx != cw else st.success("No error"))
        else: st.warning("Error DETECTED - frame discarded / retransmission requested")
    st.subheader("Monte-Carlo comparison")
    n = st.slider("Trials per cell", 100, 2000, 400)
    if st.button("Run detection-rate experiment"):
        meths = {"Parity": ("Even parity", None), "Checksum": ("Internet checksum", None),
                 "CRC-8": ("CRC", CRCS["CRC-8 (x^8+x^2+x+1)"]), "CRC-16": ("CRC", CRCS["CRC-16-CCITT"]), "CRC-32": ("CRC", CRCS["CRC-32"])}
        rows = []
        for name, (m, p) in meths.items():
            row = {"Method": name}
            for kk in (1, 2, 3, 5):
                det = 0
                for _ in range(n):
                    d0 = [random.randint(0, 1) for _ in range(64)]; c0 = encode(m, d0, p); r = list(c0)
                    for q in random.sample(range(len(c0)), kk): r[q] ^= 1
                    det += (not check(m, r, p)[0])
                row[f"{kk}-bit errors"] = f"{100*det/n:.1f}%"
            rows.append(row)
        st.dataframe(pd.DataFrame(rows).set_index("Method"))
        st.caption("Parity misses every even number of flips; longer CRCs catch almost everything.")


def page_protocol_lab():
    st.header("Lab 3 - Protocol Configuration")
    t1, t2, t3, t4 = st.tabs(["Subnet calculator", "Client-server sockets", "Config generator", "Connectivity troubleshooter"])
    with t1:
        c1, c2 = st.columns(2)
        cidr = c1.text_input("IPv4 / CIDR", "192.168.10.77/26")
        try:
            i = ipaddress.ip_interface(cidr); n = i.network
            st.dataframe(pd.DataFrame({"Field": ["Network", "Mask", "Wildcard", "Broadcast", "First host", "Last host", "Usable hosts", "Private?"],
                                       "Value": [n.network_address, n.netmask, n.hostmask, n.broadcast_address, n[1], n[-2], n.num_addresses - 2, i.ip.is_private]}).astype(str))
        except ValueError as e: st.error(e)
        new_p = c2.slider("Split into /", 1, 30, 28)
        try:
            if new_p > n.prefixlen: st.dataframe(pd.DataFrame({"Subnets": [str(s) for s in list(n.subnets(new_prefix=new_p))[:32]]}))
        except Exception: pass
    with t2:
        msgs = [m for m in st.text_area("Messages (one per line)", "hello server\nnetworks are fun").splitlines() if m]
        proto = st.radio("Transport", ["TCP", "UDP"], horizontal=True)
        loss = st.slider("Simulated packet loss (UDP)", 0.0, 0.9, 0.4) if proto == "UDP" else 0
        ret = st.slider("Retries (application-level)", 0, 5, 2) if proto == "UDP" else 0
        if st.button("Run localhost client-server exchange"):
            for line in (tcp_demo(msgs) if proto == "TCP" else udp_demo(msgs, loss, ret)): st.text(line)
    with t3:
        kind = st.selectbox("Template", ["VLAN + trunk", "Static route", "DHCP pool", "NAT overload", "Extended ACL", "OSPF"])
        if kind == "VLAN + trunk":
            v, nm = st.number_input("VLAN ID", 2, 4094, 20), st.text_input("Name", "STAFF")
            st.code(f"vlan {v}\n name {nm}\ninterface range fa0/1-10\n switchport mode access\n switchport access vlan {v}\ninterface gi0/1\n switchport mode trunk")
        elif kind == "Static route":
            st.code("ip route 10.2.0.0 255.255.0.0 192.168.1.2 ! destination, mask, next-hop")
        elif kind == "DHCP pool":
            net = st.text_input("Network", "192.168.20.0/24"); nw = ipaddress.ip_network(net, strict=False)
            st.code(f"ip dhcp excluded-address {nw[1]} {nw[9]}\nip dhcp pool LAN20\n network {nw.network_address} {nw.netmask}\n default-router {nw[1]}\n dns-server 8.8.8.8")
        elif kind == "NAT overload":
            st.code("access-list 1 permit 192.168.0.0 0.0.255.255\nip nat inside source list 1 interface gi0/1 overload\ninterface gi0/0\n ip nat inside\ninterface gi0/1\n ip nat outside")
        elif kind == "Extended ACL":
            st.code("ip access-list extended GUEST-IN\n deny ip 192.168.50.0 0.0.0.255 192.168.10.0 0.0.0.255\n permit tcp any any eq 80\n permit tcp any any eq 443\n permit udp any any eq 53\n deny ip any any log\ninterface gi0/0.50\n ip access-group GUEST-IN in")
        else:
            st.code("router ospf 1\n network 192.168.10.0 0.0.0.255 area 0\n network 10.0.0.0 0.0.0.3 area 0\n passive-interface gi0/0")
    with t4:
        c1, c2 = st.columns(2)
        a, b = c1.text_input("Host A  IP/prefix", "192.168.1.10/24"), c2.text_input("Host B  IP/prefix", "192.168.2.20/24")
        gw = st.text_input("Host A default gateway (blank if none)", "192.168.1.1")
        try:
            A, B = ipaddress.ip_interface(a), ipaddress.ip_interface(b)
            if B.ip in A.network: st.success("Same subnet: A uses ARP and sends frames directly (switch only).")
            elif not gw: st.error("Different subnets and no default gateway: A cannot reach B.")
            elif ipaddress.ip_address(gw) not in A.network: st.error("Gateway is not inside A's subnet - misconfiguration.")
            else: st.info("Different subnets: A ARPs for the gateway; the router must have a route to B's network and B needs a return route.")
        except ValueError as e: st.error(e)


def page_designer():
    st.header("Network Design Studio - 50 Projects")
    q = st.sidebar.text_input("Filter projects", "")
    opts = [p for p in PROJECTS if q.lower() in p["name"].lower()] or PROJECTS
    p = st.sidebar.selectbox("Project", opts, format_func=lambda x: f"{x['id']:02d}. {x['name']}")
    pid = p["id"]
    st.caption("Defaults come from the selected project - change any parameter below and the whole design regenerates.")
    with st.expander("Design parameters", expanded=True):
        c = st.columns(4)
        d = {"name": p["name"]}
        d["clients"] = c[0].number_input("Client nodes", 1, 1000, p["clients"], key=f"cl{pid}")
        d["switches"] = c[1].number_input("Switches", 1, 40, p["switches"], key=f"sw{pid}")
        d["routers"] = c[2].number_input("Routers", 1, 8, p["routers"], key=f"rt{pid}")
        d["servers"] = c[3].number_input("Servers", 0, 100, p["servers"], key=f"sv{pid}")
        c = st.columns(4)
        d["printers"] = c[0].number_input("Printers", 0, 50, p["printers"], key=f"pr{pid}")
        d["aps"] = c[1].number_input("Wi-Fi APs", 0, 50, p["aps"], key=f"ap{pid}")
        d["vlans"] = c[2].number_input("User VLANs", 1, 10, p["vlans"], key=f"vl{pid}")
        d["ports"] = c[3].selectbox("Ports per switch", [8, 16, 24, 48], index=2, key=f"po{pid}")
        c = st.columns(4)
        d["topology"] = c[0].selectbox("Topology", ["Star / Tree", "Ring", "Dual-homed (redundant)"], index=["Star / Tree", "Ring", "Dual-homed (redundant)"].index(p["topology"]), key=f"to{pid}")
        d["firewall"] = c[1].checkbox("Dedicated firewall", p["firewall"], key=f"fw{pid}")
        d["dmz"] = c[2].checkbox("DMZ subnet", p["dmz"], key=f"dm{pid}")
        d["security"] = c[3].selectbox("Security profile", list(SECURITY_LEVELS), index=list(SECURITY_LEVELS).index(p["security"]), key=f"se{pid}")
        c = st.columns(4)
        d["base"] = c[0].text_input("Base network", "10.10.0.0/16", key=f"ba{pid}")
        d["uplink"] = c[1].selectbox("Uplink speed (Gbps)", [0.1, 1, 10, 40], index=1, key=f"up{pid}")
        d["mbps"] = c[2].number_input("Avg Mbps per client", 0.1, 1000.0, 5.0, key=f"mb{pid}")
        d["wan"] = c[3].selectbox("WAN type", ["DHCP (ISP)", "Static IP"], key=f"wa{pid}")
        d["services"] = st.multiselect("Protocols / services", list(SERVICES), [s for s in p["services"] if s in SERVICES], key=f"ms{pid}")
    try:
        df = ip_plan(d)
    except ValueError as e:
        st.error(str(e)); return
    warns = validate(d, df)
    G, agg = build_graph(d)
    custom = st.session_state.setdefault("custom_icons", {})
    with st.sidebar.expander("Device images (optional)"):
        st.caption("Built-in realistic device images are used by default. Upload a photo/PNG to replace any of them.")
        for k_, label in ICON_KINDS.items():
            up = st.file_uploader(label, type=["png", "jpg", "jpeg", "webp"], key=f"icon_{k_}")
            if up is not None: custom[k_] = up.getvalue()
            else: custom.pop(k_, None)
    fig = draw_graph(G, custom)
    tabs = st.tabs(["Topology", "IP plan", "Configs", "BOM & capacity", "Documentation", "Security", "Export"])
    with tabs[0]:
        st.pyplot(fig)
        if agg: st.caption("Endpoints are aggregated per switch for readability (more than 30 devices).")
        for w in warns: st.warning(w)
        if not warns: st.success("No design warnings.")
    with tabs[1]: st.dataframe(df, use_container_width=True)
    cfgs = {"router_R1.txt": gen_router(d, df), "switches.txt": gen_switch(d, df), "server_linux.txt": gen_server(d, df)}
    with tabs[2]:
        for fn, txt in cfgs.items():
            st.subheader(fn); st.code(txt, language="bash")
    need, have, demand, uplink = capacity(d)
    with tabs[3]:
        cables = d["clients"] + d["servers"] + d["printers"] + d["aps"] + d["routers"] + 2 * (d["switches"] - 1)
        bom = pd.DataFrame([["Layer-3 router", d["routers"], "Inter-VLAN routing, NAT, WAN"],
                            ["Managed switch", d["switches"], f"{d['ports']}-port, VLAN/STP capable"],
                            ["Firewall", int(d["firewall"]), "Stateful, DMZ capable"], ["Servers", d["servers"], ", ".join(d["services"][:4])],
                            ["Printers", d["printers"], "Network printers in own VLAN"], ["Access points", d["aps"], "PoE, WPA3"],
                            ["Patch cables / drops (Cat6)", cables, "Add 10% spare"], ["UPS", max(1, d["switches"] // 2), "Protect core gear"]],
                           columns=["Item", "Qty", "Notes"])
        st.dataframe(bom, use_container_width=True)
        m = st.columns(3)
        m[0].metric("Ports needed / available", f"{need} / {have}")
        m[1].metric("Peak demand (Mbps)", f"{demand:.0f}")
        m[2].metric("Oversubscription", f"{demand/uplink:.2f}:1")
    doc = build_doc(d, df, warns)
    with tabs[4]: st.markdown(doc)
    with tabs[5]:
        for lvl in SECURITY_LEVELS:
            st.markdown(f"**{lvl}**" + (" (selected)" if lvl == d["security"] else ""))
            for m_ in SECURITY_LEVELS[lvl]: st.markdown(f"- {m_}")
    with tabs[6]:
        buf = io.BytesIO(); png = io.BytesIO(); fig.savefig(png, format="png", dpi=150)
        with zipfile.ZipFile(buf, "w") as z:
            z.writestr("design_report.md", doc); z.writestr("ip_plan.csv", df.to_csv(index=False))
            z.writestr("parameters.json", json.dumps(d, indent=2)); z.writestr("topology.png", png.getvalue())
            for fn, txt in cfgs.items(): z.writestr("configs/" + fn, txt)
        st.download_button("Download full project package (.zip)", buf.getvalue(), f"project_{pid:02d}.zip", "application/zip")
        st.download_button("Download report (.md)", doc, f"project_{pid:02d}_report.md")
    plt.close("all")


def page_reference():
    st.header("Protocol & Security Reference")
    st.dataframe(pd.DataFrame(CORE_PROTOCOLS, columns=["Protocol", "Layer", "Port", "Purpose", "Security note"]), use_container_width=True)
    st.dataframe(pd.DataFrame([(k, *v) for k, v in SERVICES.items()], columns=["Service", "Layer", "Port", "Purpose", "Security note"]), use_container_width=True)
    st.subheader("Security profiles")
    for k, v in SECURITY_LEVELS.items():
        with st.expander(k):
            for m in v: st.markdown(f"- {m}")
    st.subheader("All 50 projects")
    st.dataframe(pd.DataFrame([{k: (", ".join(v) if isinstance(v, list) else v) for k, v in p.items()} for p in PROJECTS]), use_container_width=True)


# ============================================================================
# 6. AUTHENTICATION  (pre-registration -> login -> access)
# ============================================================================
def _resolve_db_path():
    """Default: netlab_users.db in the same folder as this app file.
    Optional override: NETLAB_DB env var. Falls back to ~/.netlab, then the temp folder, if a location is not writable."""
    import tempfile
    cands = []
    env = os.environ.get("NETLAB_DB", "").strip().strip(";").strip().strip('"')   # tolerate stray ';' or quotes from `set`
    if env: cands.append(os.path.abspath(os.path.expanduser(env)))
    try: cands.append(os.path.join(os.path.dirname(os.path.abspath(__file__)), "netlab_users.db"))   # app/code directory
    except NameError: cands.append(os.path.join(os.getcwd(), "netlab_users.db"))
    cands += [os.path.join(os.path.expanduser("~"), ".netlab", "netlab_users.db"),
              os.path.join(tempfile.gettempdir(), "netlab_users.db")]
    for p in cands:
        try:
            os.makedirs(os.path.dirname(p), exist_ok=True)
            sqlite3.connect(p).close()          # proves the file can be created/opened
            return p
        except (OSError, sqlite3.Error):
            continue
    raise RuntimeError("No writable location found for the user database. Set the NETLAB_DB environment variable to a writable file path.")


DB_PATH = _resolve_db_path()
REQUIRE_APPROVAL = os.environ.get("NETLAB_REQUIRE_APPROVAL", "0") == "1"   # set to 1 for admin-approved sign-ups
MAX_FAILS, LOCK_SECS = 5, 15 * 60
DEFAULT_ADMIN_USER, DEFAULT_ADMIN_PW = "admin", "Admin@12345"   # seeded on first run; must be changed at first login
ROLES = ["Student", "Lecturer / Instructor", "Researcher", "Network Engineer", "IT Administrator", "Other"]
REG_ROLES = ["Student", "Other"]   # the only roles a person can pick when pre-registering; the administrator assigns any of ROLES later


def _q(sql, args=(), fetch=None):
    c = sqlite3.connect(DB_PATH); c.row_factory = sqlite3.Row
    try:
        cur = c.execute(sql, args)
        res = cur.fetchone() if fetch == "one" else cur.fetchall() if fetch == "all" else None
        c.commit(); return res
    finally:
        c.close()


def init_db():
    _q("""CREATE TABLE IF NOT EXISTS users (
            id INTEGER PRIMARY KEY AUTOINCREMENT, username TEXT UNIQUE NOT NULL, email TEXT UNIQUE NOT NULL,
            full_name TEXT NOT NULL, institution TEXT, role TEXT, salt TEXT NOT NULL, pw_hash TEXT NOT NULL,
            is_admin INTEGER DEFAULT 0, status TEXT DEFAULT 'active', failed INTEGER DEFAULT 0,
            locked_until REAL DEFAULT 0, created TEXT, last_login TEXT)""")
    if "must_change" not in [r["name"] for r in _q("PRAGMA table_info(users)", fetch="all")]:
        _q("ALTER TABLE users ADD COLUMN must_change INTEGER DEFAULT 0")
    if _q("SELECT COUNT(*) AS c FROM users", fetch="one")["c"] == 0:      # fresh database -> create default administrator
        salt = secrets.token_bytes(16)
        pw = os.environ.get("NETLAB_ADMIN_PASSWORD") or DEFAULT_ADMIN_PW
        _q("INSERT INTO users (username,email,full_name,institution,role,salt,pw_hash,is_admin,status,created,must_change) VALUES (?,?,?,?,?,?,?,?,?,?,?)",
           (DEFAULT_ADMIN_USER, "admin@netlab.local", "Default Administrator", "NetLab", "IT Administrator", salt.hex(),
            _hash(pw, salt), 1, "active", datetime.datetime.now().isoformat(timespec="seconds"), 1))


def _hash(pw, salt):
    return hashlib.pbkdf2_hmac("sha256", pw.encode(), salt, 200_000).hex()


def pw_issues(pw):
    out = []
    if len(pw) < 8: out.append("Password must be at least 8 characters.")
    if not re.search(r"[A-Z]", pw): out.append("Password needs an uppercase letter.")
    if not re.search(r"[a-z]", pw): out.append("Password needs a lowercase letter.")
    if not re.search(r"\d", pw): out.append("Password needs a digit.")
    return out


def register_user(full_name, email, username, institution, role, pw, pw2):
    errs = []
    if len(full_name.strip()) < 3: errs.append("Enter your full name.")
    if not re.fullmatch(r"[^@\s]+@[^@\s]+\.[^@\s]+", email.strip()): errs.append("Enter a valid email address.")
    if not re.fullmatch(r"[A-Za-z0-9_.-]{3,30}", username.strip()): errs.append("Username: 3-30 letters, digits, _ . -")
    if role not in REG_ROLES: errs.append("Role must be Student or Other.")
    errs += pw_issues(pw)
    if pw != pw2: errs.append("Passwords do not match.")
    if errs: return False, errs, None
    first = _q("SELECT COUNT(*) AS c FROM users", fetch="one")["c"] == 0
    status = "active" if (first or not REQUIRE_APPROVAL) else "pending"
    salt = secrets.token_bytes(16)
    try:
        _q("INSERT INTO users (username,email,full_name,institution,role,salt,pw_hash,is_admin,status,created) VALUES (?,?,?,?,?,?,?,?,?,?)",
           (username.strip(), email.strip().lower(), full_name.strip(), institution.strip(), role, salt.hex(),
            _hash(pw, salt), int(first), status, datetime.datetime.now().isoformat(timespec="seconds")))
    except sqlite3.IntegrityError:
        return False, ["That username or email is already registered."], None
    return True, [], ("admin" if first else status)


def authenticate(ident, pw):
    ident = ident.strip().lower()
    u = _q("SELECT * FROM users WHERE lower(username)=? OR email=?", (ident, ident), "one")
    if not u:
        _hash(pw, b"0" * 16)  # keep timing similar
        return None, "Invalid username/email or password."
    if time.time() < u["locked_until"]:
        return None, f"Too many failed attempts. Try again in {int((u['locked_until'] - time.time()) / 60) + 1} minute(s)."
    if not hmac.compare_digest(_hash(pw, bytes.fromhex(u["salt"])), u["pw_hash"]):
        fails = u["failed"] + 1
        lock = time.time() + LOCK_SECS if fails >= MAX_FAILS else 0
        _q("UPDATE users SET failed=?, locked_until=? WHERE id=?", (0 if lock else fails, lock, u["id"]))
        return None, "Invalid username/email or password."
    if u["status"] == "pending": return None, "Your registration is awaiting administrator approval."
    if u["status"] == "disabled": return None, "This account has been disabled. Contact the administrator."
    _q("UPDATE users SET failed=0, locked_until=0, last_login=? WHERE id=?",
       (datetime.datetime.now().isoformat(timespec="seconds"), u["id"]))
    return dict(u), ""


def change_password_form(user, forced=False):
    with st.form("chpw_forced" if forced else "chpw_side", clear_on_submit=True):
        old = st.text_input("Current password", type="password")
        n1 = st.text_input("New password", type="password"); n2 = st.text_input("Confirm new password", type="password")
        go = st.form_submit_button("Update password", type="primary")
    if go:
        row = _q("SELECT * FROM users WHERE id=?", (user["id"],), "one")
        errs = pw_issues(n1)
        if not hmac.compare_digest(_hash(old, bytes.fromhex(row["salt"])), row["pw_hash"]): errs.append("Current password is incorrect.")
        if n1 != n2: errs.append("New passwords do not match.")
        if n1 == old: errs.append("New password must differ from the current one.")
        if errs:
            for e in errs: st.error(e)
            return
        salt = secrets.token_bytes(16)
        _q("UPDATE users SET salt=?, pw_hash=?, must_change=0 WHERE id=?", (salt.hex(), _hash(n1, salt), user["id"]))
        user["must_change"] = 0
        st.success("Password updated.")
        if forced: st.rerun()


def set_user_role(actor_id, username, new_role):
    """Only a database-verified administrator may change a role."""
    actor = _q("SELECT is_admin, status FROM users WHERE id=?", (actor_id,), "one")
    if not actor or not actor["is_admin"] or actor["status"] != "active":
        return False, "Only the administrator can change roles."
    if new_role not in ROLES: return False, "Unknown role."
    if not _q("SELECT 1 AS x FROM users WHERE username=?", (username,), "one"): return False, "User not found."
    _q("UPDATE users SET role=? WHERE username=?", (new_role, username))
    return True, f"{username} is now: {new_role}."


def auth_gate():
    """Block the app until the visitor has registered and logged in."""
    u = st.session_state.get("user")
    if u:
        row = _q("SELECT * FROM users WHERE id=?", (u["id"],), "one")
        if not row or row["status"] != "active":
            st.session_state.clear(); st.rerun()
        u.clear(); u.update(dict(row))
        if u.get("must_change"):
            st.title("🔒 Set a new password")
            st.warning("You signed in with a default/temporary password. Choose a new one to continue.")
            change_password_form(u, forced=True)
            st.stop()
        return u
    st.title("🌐 NetLab - Practical Networking Labs")
    st.caption("Pre-register for an account, then log in to access the labs and the 50-project Design Studio.")
    t_login, t_reg = st.tabs(["🔑 Login", "📝 Pre-register"])
    with t_login:
        d = _q("SELECT must_change FROM users WHERE username=? AND last_login IS NULL", (DEFAULT_ADMIN_USER,), "one")
        if d and d["must_change"] and not os.environ.get("NETLAB_ADMIN_PASSWORD"):
            st.info(f"First run - default administrator: username **{DEFAULT_ADMIN_USER}**, password **{DEFAULT_ADMIN_PW}** (you will be asked to change it).")
        with st.form("login_form"):
            ident = st.text_input("Username or email")
            pw = st.text_input("Password", type="password")
            go = st.form_submit_button("Log in", type="primary")
        if go:
            user, msg = authenticate(ident, pw)
            if user:
                st.session_state["user"] = user; st.rerun()
            else:
                st.error(msg)
    with t_reg:
        with st.form("register_form"):
            c1, c2 = st.columns(2)
            full = c1.text_input("Full name"); email = c2.text_input("Email")
            user_ = c1.text_input("Username"); inst = c2.text_input("Institution / Organisation")
            role = c1.selectbox("Role", REG_ROLES, help="Other roles (e.g. Lecturer, Researcher) can only be assigned by the administrator.")
            p1 = c1.text_input("Password", type="password", help="Min 8 chars with upper, lower case and a digit")
            p2 = c2.text_input("Confirm password", type="password")
            agree = st.checkbox("I will use this platform for learning and lawful network experimentation only.")
            sub = st.form_submit_button("Register", type="primary")
        if sub:
            if not agree: st.error("Please accept the usage statement.")
            else:
                ok, errs, status = register_user(full, email, user_, inst, role, p1, p2)
                if not ok:
                    for e in errs: st.error(e)
                elif status == "admin": st.success("Registered. You are the first user, so you are the administrator. Go to the Login tab.")
                elif status == "pending": st.info("Registered. An administrator must approve your account before you can log in.")
                else: st.success("Registration complete. Go to the Login tab to sign in.")
    st.stop()


def page_admin():
    st.header("Administration - user accounts")
    rows = _q("SELECT id,username,full_name,email,role,institution,status,is_admin,created,last_login FROM users ORDER BY id", fetch="all")
    st.dataframe(pd.DataFrame([dict(r) for r in rows]), use_container_width=True)
    st.subheader("Change a user's role")
    with st.form("role_form"):
        c1, c2 = st.columns(2)
        tu = c1.selectbox("User", [r["username"] for r in rows]); nr = c2.selectbox("New role", ROLES)
        if st.form_submit_button("Update role", type="primary"):
            ok, msg = set_user_role(st.session_state["user"]["id"], tu, nr)
            (st.success if ok else st.error)(msg)
    st.caption("New sign-ups can only choose Student or Other; every other role is assigned here.")
    st.subheader("Account actions")
    me = st.session_state["user"]["username"]
    others = [r["username"] for r in rows if r["username"] != me]
    if not others: st.info("No other users yet."); return
    target = st.selectbox("Select user", others)
    c = st.columns(5)
    if c[0].button("Approve / enable"): _q("UPDATE users SET status='active', failed=0, locked_until=0 WHERE username=?", (target,)); st.rerun()
    if c[1].button("Disable"): _q("UPDATE users SET status='disabled' WHERE username=?", (target,)); st.rerun()
    if c[2].button("Toggle admin"): _q("UPDATE users SET is_admin=1-is_admin WHERE username=?", (target,)); st.rerun()
    if c[3].button("Delete"): _q("DELETE FROM users WHERE username=?", (target,)); st.rerun()
    with st.form("reset_pw"):
        new = st.text_input("Set temporary password for selected user", type="password")
        if st.form_submit_button("Reset password"):
            iss = pw_issues(new)
            if iss: [st.error(i) for i in iss]
            else:
                salt = secrets.token_bytes(16)
                _q("UPDATE users SET salt=?, pw_hash=?, failed=0, locked_until=0 WHERE username=?", (salt.hex(), _hash(new, salt), target))
                st.success("Password reset.")
    st.caption("Tip: set the environment variable NETLAB_REQUIRE_APPROVAL=1 so new sign-ups stay 'pending' until approved here.")


# ============================================================================
# 7. APP ENTRY
# ============================================================================
init_db()
USER = auth_gate()
PAGES = {"Design Studio (50 projects)": page_designer, "Lab 1: Data transmission": page_data_transmission,
         "Lab 2: Error detection": page_error_detection, "Lab 3: Protocol configuration": page_protocol_lab,
         "Reference & project list": page_reference}
if USER["is_admin"]: PAGES["Admin: user accounts"] = page_admin
st.sidebar.title("NetLab")
st.sidebar.markdown(f"👤 **{USER['full_name']}**  \n{USER['role']}" + ("  ·  admin" if USER["is_admin"] else ""))
if st.sidebar.button("Log out"):
    st.session_state.clear(); st.rerun()
with st.sidebar.expander("Change password"):
    change_password_form(USER)
st.sidebar.divider()
PAGES[st.sidebar.radio("Section", list(PAGES))]()
