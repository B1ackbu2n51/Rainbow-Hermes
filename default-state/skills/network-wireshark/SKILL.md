---
name: network-wireshark
description: >
  Analyze network protocols and traffic with tshark (Wireshark CLI). Use this skill when the user asks to
  inspect, capture or debug network traffic, check what a host sends/receives, analyze pcap/pcapng files,
  look at HTTP/DNS/TLS/TCP behavior on the wire, find protocol errors, measure conversations/endpoints,
  or says things like "check the network protocol", "capture the traffic", "why is this request slow",
  "show me the DNS queries", "analyze this pcap". Works on Windows (Npcap) and Linux.
---

# Network Wireshark — Protokoll-Analyse mit tshark

tshark ist die CLI von Wireshark: Capture, Filter, Statistik und Feld-Extraktion ohne GUI.
Auf diesem Host: `C:\Program Files\Wireshark\tshark.exe` (Windows-Pfad in Anführungszeichen).
Falls nicht im PATH: `where tshark` bzw. `which tshark` zuerst prüfen.

## Standard-Workflow (3 Schritte)

1. **Interfaces finden:**
   ```
   tshark -D
   ```
   Ausgabe: Nummer + Name pro Interface. Für LAN/WLAN die passende Nummer wählen;
   für localhost-Traffic (Windows) braucht Npcap einen Loopback-Capture (Interface "Npcap Loopback").

2. **Kurz-Capture starten** (auto-stoppt, keine offene Capture):
   ```
   tshark -i <Nr> -a duration:15 -w "$TMPDIR\probe.pcapng"
   ```
   Während des Captures das zu prüfende Verhalten auslösen (Request senden, App starten).
   `-a filesize:20` + `-a filecount:3` begrenzt die Größe bei unklarer Dauer.

3. **Analysieren** (siehe unten): Display-Filter → Felder → Statistik.

## Analyse-Befehle (am wichtigsten)

```
# Protokoll-Hierarchie (was ist überhaupt drin?)
tshark -r probe.pcapng -q -z io,phs

# TCP-Konversationen (wer mit wem, wieviele Bytes/Segmente)
tshark -r probe.pcapng -q -z conv,tcp

# IP-Endpunkte + Pakete/Bytes
tshark -r probe.pcapng -q -z endpoints,ip

# Experten-Info: Fehler & Warnungen im Capture (Retransmits, RSTs, …)
tshark -r probe.pcapng -q -z expert

# Einzelne Felder als Tabelle (CSV-tauglich mit -E separator=,)
tshark -r probe.pcapng -Y "http.request" -T fields \
  -e frame.time_relative -e ip.src -e ip.dst -e tcp.dstport -e http.host -e http.request.uri

# Einen kompletten Stream lesen (Folge 0 = erste Konversation)
tshark -r probe.pcapng -q -z follow,tcp,raw,0
```

## Display-Filter (nach `-Y`) — die wichtigsten

| Ziel | Filter |
|---|---|
| HTTP-Anfragen/Antworten | `http.request` / `http.response` |
| Bestimmte URL/Host | `http.host == "example.com"` oder `http.request.uri contains "/api/"` |
| DNS-Queries | `dns.flags.response == 0` (Antworten: `== 1`) |
| TLS-Handshake | `tls.handshake` |
| Port | `tcp.port == 443` / `udp.port == 53` |
| IP-Adresse | `ip.addr == 192.168.1.10` (oder `ip.src`, `ip.dst`) |
| TCP-Probleme | `tcp.analysis.retransmission`, `tcp.flags.reset == 1`, `tcp.analysis.zero_window` |
| ICMP | `icmp` / `icmpv6` |

Kombinierbar: `-Y "http.request and ip.addr == 10.0.0.5"`.

## Live-Analyse ohne Datei (Pipe)

```
tshark -i <Nr> -a duration:20 -O http,tcp -T fields -e ip.src -e tcp.dstport -e http.host
```
`-O <proto>` dekodiert nur die genannten Protokolle (schneller, weniger Rauschen).

## Windows-Spezifika & Pitfalls

- **Admin-Rechte:** Manche Interfaces (vEthernet, WLAN) brauchen elevated capture; sonst "no permission".
- **Pfad mit Leerzeichen** immer in Anführungszeichen: `"C:\Program Files\Wireshark\tshark.exe"`.
- Interface-Nummern aus `-D` sind **pro Lauf stabil, aber nicht dauerhaft** — nie hartcoden.
- Capture läuft synchron im Terminal → für lange Captures `background=true` nutzen und danach analysieren.
- Große Captures: erst `-q -z io,phs` (Überblick), dann gezielt filtern — nie ungefiltert alle Felder dumpen.
- TLS-Inhalte sind verschlüsselt; ohne Keys nur Handshake/Server-Name (SNI) sichtbar: `tls.handshake.extensions_server_name`.

## Reporting-Stil

Kompakt berichten: 1) was gefiltert wurde, 2) Top-Konversationen/Endpunkte mit Bytes,
3) Auffälligkeiten (Fehler, Retransmits, ungewöhnliche Ziele), 4) Pfade zu pcap + ggf. extrahierten Feld-Tabellen.
Keine Roh-Dumps > 50 Zeilen in die Antwort — in Dateien unter `$TMPDIR` auslagern und verlinken.
