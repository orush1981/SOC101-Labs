#!/usr/bin/env python3
"""
SOC101 – Modul 04: vollständiges Offline-Setup für die lokale Ubuntu-Teilnehmer-VM.

    python3 SOC101_Splunk_Setup_v2.0.py          # frisches Setup / sicher fortsetzen
    python3 SOC101_Splunk_Setup_v2.0.py --reset  # bestätigter Splunk-Lab-Neuaufbau
    python3 SOC101_Splunk_Setup_v2.0.py --dry-run

Voraussetzungen: lokal installiertes Docker, lokal vorhandenes offizielles
splunk/splunk-Image (oder --image-tar DATEI), Python 3, evtxexport, optional
evtxinfo, tshark, und die vorhandenen SOC101-Lab-Dateien.
Keine Internet-Pulls oder Paketinstallationen. Kein globales Docker-Prune.
--reset entfernt NUR die eindeutig zugeordneten Container splunk/splunk_backup
und benannten Volumes splunk-etc und splunk-var. Dadurch werden vorhandene
Splunk-Indexdaten und Splunk-Konfigurationen unwiderruflich gelöscht. Die
Originalartefakte, andere Docker-Ressourcen und das Image bleiben erhalten.
Der Reset benötigt die explizite Eingabe SPLUNK RESET nach dem Daten-/Imagecheck.
Das Admin-Passwort wird einmal für Container-Provisionierung und REST verwendet.
Nicht nachträglich nur in der Web-GUI ändern: beim Neustart kann sonst die
Container-Provisionierung mit HTTP 401 scheitern.
Nicht mit sudo starten; Docker-sudo wird intern abgefragt.
Die Importlogik basiert auf v1.1. Bestehende vollständige Quellen werden
übersprungen, Teilimporte nicht automatisch wiederholt.

Dokumentation:
https://splunk.github.io/docker-splunk/SETUP.html
https://docs.docker.com/reference/cli/docker/container/run/
https://docs.docker.com/reference/cli/docker/volume/rm/
https://help.splunk.com/en/splunk-enterprise/leverage-rest-apis/rest-api-tutorials/10.9/rest-api-tutorials/accessing-and-updating-splunk-enterprise-configurations
"""
from __future__ import annotations
import argparse
import csv
import fcntl
import getpass
import io
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys
import tempfile
import time
from dataclasses import dataclass
from urllib.parse import urlencode
import xml.etree.ElementTree as ET

VERSION = "2.0"
DEFAULT_BASE = Path.home() / "Desktop/04_SIEM/01_Log_Analysis"
DEFAULT_LABS = Path.home() / "SOC101-Labs"
STATE_DIR = Path.home() / ".local/state/soc101-splunk-import"
STAGING = "/tmp/soc101-import"
LIVE_FILE = "/tmp/soc101-live/live.log"
LAB_CONTAINER = "splunk"
LAB_BACKUP = "splunk_backup"
LAB_MOUNTS = {"splunk-etc": "/opt/splunk/etc", "splunk-var": "/opt/splunk/var"}
LAB_LABEL = "soc101.splunk.lab"
DEFAULT_IMAGE = "splunk/splunk:latest"
LOCAL_DOCKER = ["docker", "--host", "unix:///var/run/docker.sock"]
ZENITH_INDEX = "soc101_zenith"
ZENITH_SOURCETYPE = "soc101:zenith:json"
ZENITH_RETENTION = 946080000  # 30 x 365 Tage; nur dieses kleine Offline-Lab
ZENITH_PROPS = {
    "CHARSET": "UTF-8",
    "SHOULD_LINEMERGE": "false",
    "LINE_BREAKER": r"([\r\n]+)",
    "TRUNCATE": "0",
    "KV_MODE": "json",
    "TIME_PREFIX": r'"SystemTime"\s*:\s*"',
    "TIME_FORMAT": "%Y-%m-%dT%H:%M:%S.%9NZ",
    "MAX_TIMESTAMP_LOOKAHEAD": "30",
    "TZ": "UTC",
    "MAX_DAYS_AGO": "10950",
    # Die alten EVTX-Records sind nicht durchgängig chronologisch abgelegt.
    "MAX_DIFF_SECS_AGO": "2147483646",
    "MAX_DIFF_SECS_HENCE": "2147483646",
}
ZENITH_TIMESTAMP = re.compile(r"\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}\.\d{9}Z")

@dataclass
class Source:
    index: str
    filename: str
    sourcetype: str
    path: Path
    expected: int
    original: Path
    # Aliase für bereits über die GUI importierte Dateien, z. B. Security.evtx
    aliases: tuple[str, ...] = ()
    @property
    def source(self):
        return "soc101/" + self.filename
    @property
    def names(self):
        return {self.filename.casefold(), *(a.casefold() for a in self.aliases)}

class SetupError(RuntimeError):
    pass

def run(argv, *, stdin=None, timeout=180, check=True, capture=True):
    argv = [str(x) for x in argv]
    try:
        # Docker darf durch sudo aufgerufen werden, das Python-Programm selbst
        # jedoch nicht. Eine abgelaufene sudo-Sitzung vor einem REST-POST erneuern,
        # nicht nach einem fehlgeschlagenen/mehrdeutigen Import wiederholen.
        if argv[:2] == ["sudo", "-n"]:
            validity = subprocess.run(["sudo", "-n", "-v"], stdout=subprocess.DEVNULL,
                                      stderr=subprocess.DEVNULL, check=False)
            if validity.returncode:
                subprocess.run(["sudo", "-v"], check=True)
        return subprocess.run(argv, input=stdin,
                              stdout=subprocess.PIPE if capture else None,
                              stderr=subprocess.PIPE if capture else None,
                              timeout=timeout, check=check)
    except FileNotFoundError as e:
        raise SetupError(f"Programm fehlt: {argv[0]}") from e
    except subprocess.TimeoutExpired as e:
        raise SetupError(f"Zeitlimit überschritten: {argv[0]}") from e
    except subprocess.CalledProcessError as e:
        # Keine vollständigen Kommandozeilen oder Rohdaten (Passwörter) ausgeben.
        if "curl" in argv and e.returncode == 7:
            raise SetupError("Splunk REST nicht erreichbar (curl Exit-Code 7); Containerstatus prüfen.") from e
        if "docker" in argv:
            raise SetupError(f"Docker/Containerprozess meldet Exit-Code {e.returncode}; "
                             "bei Splunk: sudo docker logs --tail 80 splunk") from e
        raise SetupError(f"{argv[0]} meldet Exit-Code {e.returncode}") from e

def count_lines(path):
    with path.open("rb") as f:
        return sum(1 for line in f if line.strip())

def choose_file(root, patterns, exact=None):
    if exact is not None and exact.is_file():
        return exact
    if not root.is_dir():
        raise SetupError(f"Ordner nicht gefunden: {root}")
    files = [p for p in root.rglob("*") if p.is_file()]
    # Eindeutige exakte Dateinamen vor breiteren Globmustern bevorzugen.
    literals = {pattern.casefold() for pattern in patterns if not any(x in pattern for x in "*?[")}
    exact_hits = sorted({p for p in files if p.name.casefold() in literals})
    if len(exact_hits) == 1:
        return exact_hits[0]
    hits = sorted({p for p in files
                   if any(p.match(pattern) or p.name.casefold() == pattern.casefold()
                          for pattern in patterns)})
    if len(hits) != 1:
        if not hits:
            raise SetupError(f"Keine passende Datei unter {root}: {', '.join(patterns)}")
        raise SetupError(f"{len(hits)} passende Dateien unter {root}; eindeutige Auswahl nötig.")
    return hits[0]

def json_objects(path, allow_wrapper=False):
    """JSON array, einzelnes Objekt oder NDJSON; nie ein unbekanntes Wrapper-Schema erraten."""
    try:
        root = json.loads(path.read_text(encoding="utf-8-sig"))
    except json.JSONDecodeError:
        root = []
        with path.open(encoding="utf-8-sig") as f:
            for no, line in enumerate(f, 1):
                if not line.strip():
                    continue
                try:
                    root.append(json.loads(line))
                except json.JSONDecodeError as e:
                    raise SetupError(f"Ungültiges JSON/NDJSON in Zeile {no}") from e
    if isinstance(root, dict):
        if allow_wrapper:
            keys = [k for k in ("alerts", "events", "records")
                    if isinstance(root.get(k), list)]
            if len(keys) == 1:
                root = root[keys[0]]
            elif len(keys) > 1:
                raise SetupError("JSON enthält mehrere mögliche Wrapper-Arrays; kein automatischer Import.")
            else:
                root = [root]
        else:
            root = [root]
    if not isinstance(root, list) or not root or any(not isinstance(x, dict) for x in root):
        raise SetupError("Erwartet wurde mindestens ein JSON-Objekt pro Event.")
    return root

def write_jsonl(objects, output):
    with output.open("w", encoding="utf-8", newline="\n") as f:
        for obj in objects:
            f.write(json.dumps(obj, ensure_ascii=False, separators=(",", ":"), allow_nan=False) + "\n")

def parse_evtx_xml(text):
    """Wie im Trainerhandbuch: Systemfelder + benannte EventData + RDP-Parameter."""
    records = []
    matches = re.finditer(r"<Event(?:\s[^>]*)?>.*?</Event>", text, re.S)
    for m in matches:
        event = ET.fromstring(m.group())
        for item in event.iter():
            item.tag = item.tag.rsplit("}", 1)[-1]
        system = event.find("System")
        if system is None:
            raise SetupError("EVTX-Event ohne System-Abschnitt.")
        created = system.find("TimeCreated")
        provider = system.find("Provider")
        # SystemTime zuerst: Timestamp-Scanner soll früh den Original-UTC-Wert sehen.
        record = {"SystemTime": created.get("SystemTime", "") if created is not None else "",
                  "EventID": system.findtext("EventID"),
                  "Computer": system.findtext("Computer"),
                  "Channel": system.findtext("Channel"),
                  "EventRecordID": system.findtext("EventRecordID"),
                  "Provider": provider.get("Name", "") if provider is not None else ""}
        if not record["EventID"]:
            raise SetupError("EVTX-Event ohne EventID.")
        for data in event.findall("EventData/Data"):
            name = data.get("Name")
            if name:
                record.setdefault(name, data.text or "")
        for name in ("Param1", "Param2", "Param3"):
            for data in event.findall("UserData//" + name):
                record.setdefault(name, data.text or "")
        records.append(record)
    if not records:
        raise SetupError("Keine XML-Event-Fragmente gefunden.")
    return records

def evtx_source(index, original, filename, work, extra_aliases=()):
    if not original.is_file():
        raise SetupError(f"EVTX fehlt: {original}")
    xml_bytes = run(["evtxexport", "-f", "xml", original], timeout=300).stdout
    try:
        rows = parse_evtx_xml(xml_bytes.decode("utf-8", errors="strict"))
    except (UnicodeDecodeError, ET.ParseError) as e:
        raise SetupError(f"EVTX-XML konnte nicht vollständig verarbeitet werden: {original.name}") from e
    # Verhindert stillen Teilimport, wenn evtxinfo vorhanden ist.
    if shutil.which("evtxinfo"):
        info = run(["evtxinfo", original]).stdout.decode(errors="replace")
        match = re.search(r"Number of records\s*:\s*([0-9]+)", info, re.I)
        if match and len(rows) != int(match.group(1)):
            raise SetupError(f"EVTX-Count abweichend: {len(rows)} statt {match.group(1)}.")
    target = work / filename
    write_jsonl(rows, target)
    aliases = (original.name, *extra_aliases)
    # Historische Zenith-Logs erhalten ihren eigenen Sourcetype. Der JSON-Inhalt
    # (insbesondere SystemTime mit EVTX-Nanosekunden) bleibt unverändert.
    sourcetype = ZENITH_SOURCETYPE if index == ZENITH_INDEX else "_json"
    if index == ZENITH_INDEX:
        invalid = sum(1 for row in rows
                      if not ZENITH_TIMESTAMP.fullmatch(row.get("SystemTime", "")))
        if invalid:
            raise SetupError(f"Zenith: {invalid} unerwartete SystemTime-Formate; kein Import mit falschem TIME_FORMAT.")
    return Source(index, filename, sourcetype, target, len(rows), original, aliases)

def text_source(index, original, filename, sourcetype):
    if not original.is_file():
        raise SetupError(f"Datei fehlt: {original}")
    number = count_lines(original)
    if not number:
        raise SetupError(f"Datei leer: {original}")
    return Source(index, filename, sourcetype, original, number, original, (original.name,))

def structured_source(index, original, filename, work, allow_wrapper=False):
    if not original.is_file():
        raise SetupError(f"Datei fehlt: {original}")
    objects = json_objects(original, allow_wrapper=allow_wrapper)
    if index == "soc101_meerkat":
        standard = any("alert" in d or "src_ip" in d or "event_type" in d for d in objects)
        if not standard:
            print("  HINWEIS Meerkat: EVE-Standardfelder nicht erkannt. Schema in SPL Q302 prüfen.")
    target = work / filename
    write_jsonl(objects, target)
    return Source(index, filename, "_json", target, len(objects), original,
                  (original.name,))

def pcap_source(original, work):
    if not original.is_file():
        raise SetupError(f"PCAP fehlt: {original}")
    # AppArmor-kompatible temporäre Kopie: ausschließlich Header/Metadaten exportieren.
    fd, tmp = tempfile.mkstemp(prefix="soc101-", suffix=".pcapng", dir="/tmp")
    os.close(fd)
    try:
        shutil.copyfile(original, tmp)
        argv = ["tshark", "-n", "-r", tmp, "-Y", "data", "-T", "fields",
                "-e", "frame.number", "-e", "frame.time_epoch", "-e", "ip.src",
                "-e", "ip.dst", "-e", "tcp.srcport", "-e", "tcp.dstport",
                "-E", "header=y", "-E", "separator=,", "-E", "quote=d",
                "-E", "occurrence=f"]
        raw = run(argv, timeout=300).stdout.decode("utf-8")
    finally:
        Path(tmp).unlink(missing_ok=True)
    parsed = list(csv.reader(io.StringIO(raw)))
    if not parsed or not parsed[0] or parsed[0][0] != "frame.number":
        raise SetupError("Unerwarteter tshark-CSV-Header.")
    rows = parsed[1:]
    if not rows or any(len(row) != 6 for row in rows):
        raise SetupError("PCAP-Teilfilter leer oder CSV-Spalten unvollständig.")
    target = work / "pcap_data.csv"
    # Zeitstempel aus dem Wire-Export bleiben als time_epoch erhalten.
    with target.open("w", encoding="utf-8", newline="") as f:
        writer = csv.writer(f, lineterminator="\n", quoting=csv.QUOTE_MINIMAL)
        writer.writerow(["frame", "time_epoch", "src_ip", "dest_ip", "src_port", "dest_port"])
        writer.writerows(rows)
    return Source("soc101_pcap", target.name, "csv", target, len(rows), original)

def prepare(base, labs, work, campfire2=None):
    tasks = [
        ("soc101_web", lambda: text_source("soc101_web", base/"access.log", "access.log", "access_combined")),
        ("soc101_challenge", lambda: text_source("soc101_challenge", base/"Challenges/challenge.log", "challenge.log", "access_combined")),
        ("soc101_endpoint", lambda: structured_source("soc101_endpoint", base/"events.json", "events.ndjson", work)),
        ("soc101_brutus", lambda: text_source("soc101_brutus", labs/"Endpoint/Brutus/auth.log", "auth.log", "syslog")),
        ("soc101_unit42", lambda: evtx_source("soc101_unit42", labs/"Endpoint/unit42/Microsoft-Windows-Sysmon-Operational.evtx", "unit42.jsonl", work)),
        ("soc101_logjammer", lambda: evtx_source("soc101_logjammer",
               choose_file(labs/"Endpoint/logjammer", ("Security.evtx", "security.evtx", "*Security*.evtx")),
               "logjammer-security.jsonl", work, ("security.xml",))),
        ("soc101_smarty/RDP", lambda: evtx_source("soc101_smarty",
               labs/"Endpoint/SmartyPants/Logs/Microsoft-Windows-TerminalServices-RemoteConnectionManager%4Operational.evtx",
               "smarty-rdp.jsonl", work, ("rdp.xml",))),
        ("soc101_smarty/SmartScreen", lambda: evtx_source("soc101_smarty",
               choose_file(labs/"Endpoint/SmartyPants/Logs", ("*SmartScreen*Debug*.evtx", "*smartscreen*debug*.evtx")),
               "smarty-smart.jsonl", work, ("smartscreen.xml",))),
        ("soc101_campfire1", lambda: evtx_source("soc101_campfire1",
               labs/"Endpoint/campfire-1/Triage/Domain Controller/SECURITY-DC.evtx", "campfire1.jsonl", work, ("dc.xml",))),
        ("soc101_zenith", lambda: evtx_source("soc101_zenith",
               choose_file(labs/"Phishing/Zenith" if (labs/"Phishing/Zenith").is_dir() else labs/"Zenith",
                           ("System.evtx",), labs/"Phishing/Zenith/C/Target/C/Windows/System32/winevt/logs/System.evtx"),
               "zenith-system.jsonl", work)),
        ("soc101_meerkat", lambda: structured_source("soc101_meerkat",
               labs/"Network/Meerkat/meerkat-alerts.json", "meerkat-alerts.ndjson", work, True)),
        ("soc101_pcap", lambda: pcap_source(labs/"Network/PCAP Analysis/Pcap_Analysis.pcapng", work)),
    ]
    if campfire2 is not None:
        tasks.append(("soc101_campfire2", lambda: evtx_source("soc101_campfire2", campfire2, "campfire2.jsonl", work)))
    else:
        roots = [r for r in (labs/"Endpoint").glob("*") if r.is_dir() and
                 re.sub(r"[^a-z0-9]", "", r.name.casefold()) == "campfire2"]
        candidates = sorted({p for r in roots for p in r.rglob("*") if p.is_file() and p.suffix.lower() == ".evtx"})
        if len(candidates) == 1:
            tasks.append(("soc101_campfire2", lambda: evtx_source("soc101_campfire2", candidates[0], "campfire2.jsonl", work)))
        elif candidates:
            print("  OPTIONAL Campfire-2: mehrere EVTX gefunden. Auswahl via --campfire2-evtx DATEI.")
        else:
            print("  OPTIONAL Campfire-2: kein geeignetes EVTX gefunden. Übersprungen.")
    sources, problems = [], []
    for label, factory in tasks:
        try:
            src = factory()
            sources.append(src)
            print(f"  BEREIT   {src.index:22} {src.filename:28} {src.expected:6} erwartete Events")
        except (SetupError, OSError, UnicodeError, ET.ParseError, ValueError) as e:
            msg = f"{label}: {e}"
            problems.append(msg)
            print(f"  FEHLT/FEHLER  {msg}", file=sys.stderr)
    return sources, problems

def curl_quote(value):
    """curl -K - String; keine Authentifizierungsdaten in argv oder Shell-History."""
    if any(ord(c) < 32 for c in value):
        raise SetupError("Steuerzeichen im REST-Parameter nicht unterstützt.")
    return '"' + value.replace("\\", "\\\\").replace('"', '\\"') + '"'

class Splunk:
    def __init__(self, docker, container, username, password, startup_timeout=600):
        self.docker = docker
        self.container = container
        self.username = username
        self._password = password
        self.indexes = set()
        self.startup_timeout = startup_timeout

    def api(self, endpoint, data=None, query=None, *, expect_json=True, timeout=120):
        # Management-API ausschließlich im Zielcontainer auf Loopback. Keine veröffentlichte 8089.
        query = {"output_mode": "json", **(query or {})}
        url = "https://127.0.0.1:8089" + endpoint + "?" + urlencode(query)
        conf = "url = " + curl_quote(url) + "\n"
        conf += "user = " + curl_quote(self.username + ":" + self._password) + "\n"
        if data is not None:
            conf += 'request = "POST"\n'
            conf += "data = " + curl_quote(urlencode(data)) + "\n"
        cmd = self.docker + ["exec", "-i", self.container, "curl", "--silent", "--show-error",
                             "--insecure", "--noproxy", "*", "--connect-timeout", "10",
                             "--max-time", str(timeout), "--config", "-", "--write-out", "\n%{http_code}"]
        out = run(cmd, stdin=conf.encode(), timeout=timeout+15).stdout
        try:
            body, status = out.rsplit(b"\n", 1)
            code = int(status)
        except (ValueError, TypeError) as e:
            raise SetupError(f"Ungültige REST-Antwort für {endpoint}") from e
        if not 200 <= code < 300:
            raise SetupError(f"Splunk REST {endpoint}: HTTP {code}. Keine automatische Wiederholung.")
        if not expect_json:
            return None
        try:
            value = json.loads(body)
        except ValueError as e:
            raise SetupError(f"Splunk {endpoint}: Antwort ist kein JSON.") from e
        for message in value.get("messages", []):
            if str(message.get("type","")).upper() in {"ERROR","FATAL"}:
                raise SetupError(f"Splunk meldet einen Such-/REST-Fehler für {endpoint}.")
        return value

    def init(self):
        # Authentifizierung und Rollenrechte früh prüfen.
        data = self.api("/services/data/indexes", query={"count": "0"})
        self.indexes = {item["name"] for item in data.get("entry", [])}
        print(f"  Splunk REST erreichbar; {len(self.indexes)} vorhandene Indexes sichtbar.")

    def wait_ready(self):
        """Nicht schon beim ersten erreichbaren 8089-Port mit dem Import beginnen."""
        deadline = time.monotonic() + self.startup_timeout
        stable_since = None
        started = time.monotonic()
        last_progress = -1
        while time.monotonic() < deadline:
            state = json.loads(run(self.docker + ["container", "inspect",
                    "--format", "{{json .State}}", self.container], timeout=15).stdout)
            if not state.get("Running"):
                raise SetupError(f"Splunk während Start beendet (Status={state.get('Status')}, "
                    f"ExitCode={state.get('ExitCode')}, OOMKilled={state.get('OOMKilled')}). "
                    "sudo docker logs --tail 100 splunk; bei 401 Container-Passwort prüfen.")
            health = (state.get("Health") or {}).get("Status")
            elapsed = int(time.monotonic() - started)
            if elapsed // 15 != last_progress:
                print(f"  WARTE    Splunk-Provisionierung / Health: {health or 'ohne Healthcheck'} ({elapsed}s)", flush=True)
                last_progress = elapsed // 15
            # Das offizielle Image besitzt üblicherweise einen Healthcheck.
            # Bei Varianten ohne Healthcheck zusätzlich eine Start-/Stabilitätsfrist.
            if health and health != "healthy":
                stable_since = None
                time.sleep(5)
                continue
            if not health and elapsed < 45:
                time.sleep(5)
                continue
            try:
                payload = self.api("/services/data/indexes", query={"count": "0"}, timeout=10)
                if not isinstance(payload.get("entry"), list):
                    raise SetupError("REST noch nicht bereit.")
            except SetupError as e:
                if "HTTP 401" in str(e) or "HTTP 403" in str(e):
                    raise SetupError("Splunk-Admin-Anmeldung fehlgeschlagen. Aktuelles Passwort muss "
                        "dem beim Container-Setup gesetzten Passwort entsprechen. Kein Raten/Neuimport.") from e
                stable_since = None
                time.sleep(5)
                continue
            if stable_since is None:
                stable_since = time.monotonic()
            if time.monotonic() - stable_since >= (15 if health else 30):
                # Noch einmal den tatsächlichen Containerstatus bestätigen.
                state = json.loads(run(self.docker + ["container", "inspect", "--format",
                    "{{json .State}}", self.container], timeout=15).stdout)
                if not state.get("Running"):
                    raise SetupError("Splunk beim Start der REST-Prüfung beendet.")
                if health and (state.get("Health") or {}).get("Status") != "healthy":
                    stable_since = None
                    time.sleep(5)
                    continue
                self.indexes = {it["name"] for it in payload["entry"]}
                print(f"  BEREIT   Splunk REST stabil; {len(self.indexes)} Indexes sichtbar.")
                return
            time.sleep(5)
        raise SetupError("Splunk-Startzeit überschritten; sudo docker logs --tail 100 splunk. Kein Import.")

    def ensure_index(self, index):
        if index in self.indexes:
            return
        params = {"name": index, "datatype": "event"}
        if index == ZENITH_INDEX:
            params["frozenTimePeriodInSecs"] = str(ZENITH_RETENTION)
        self.api("/services/data/indexes", params, expect_json=False)
        self.indexes.add(index)
        print(f"  INDEX    {index} angelegt")

    def zenith_retention(self):
        path = "/services/data/indexes/" + ZENITH_INDEX
        rows = self.api(path).get("entry", [])
        if len(rows) != 1 or rows[0].get("name") != ZENITH_INDEX:
            raise SetupError("Zenith-Indexkonfiguration ist nicht eindeutig.")
        try:
            return int(rows[0]["content"]["frozenTimePeriodInSecs"])
        except (KeyError, TypeError, ValueError) as e:
            raise SetupError("Zenith-Retention nicht überprüfbar.") from e

    def ensure_zenith_retention(self):
        if self.zenith_retention() < ZENITH_RETENTION:
            self.api("/services/data/indexes/" + ZENITH_INDEX,
                     {"frozenTimePeriodInSecs": str(ZENITH_RETENTION)}, expect_json=False)
        if self.zenith_retention() < ZENITH_RETENTION:
            raise SetupError("Zenith-Retention zu kurz; historischer Import blockiert.")

    @staticmethod
    def props_value(key, value):
        value = str(value).strip()
        if key == "SHOULD_LINEMERGE" and value.lower() in ("0", "no", "false"):
            return "false"
        return value

    def check_zenith_props(self):
        # Effektive Konfiguration, nicht nur den REST-Schreibstatus, kontrollieren.
        # btool bewusst als Splunk-Benutzer ausführen (kein root/logfile-Problem).
        out = run(self.docker + ["exec", "--user", "splunk", self.container,
                                "/opt/splunk/bin/splunk", "btool", "props", "list",
                                ZENITH_SOURCETYPE], timeout=30).stdout.decode(errors="replace")
        actual = {}
        for line in out.splitlines():
            if "=" in line:
                key, value = line.split("=", 1)
                actual[key.strip()] = self.props_value(key.strip(), value)
        mismatch = [key for key, val in ZENITH_PROPS.items()
                    if actual.get(key) != self.props_value(key, val)]
        if mismatch:
            raise SetupError("Zenith-Sourcetype nicht wirksam: " + ", ".join(mismatch)
                             + "; kein historischer Import.")

    def prepare_zenith_import(self):
        """Nur für einen leeren, eindeutig freigegebenen Lab-Index vor One-shot."""
        if self.source_counts(ZENITH_INDEX):
            raise SetupError("Zenith ist nicht leer; keine Konfigurationsänderung/kein Neuimport.")
        self.ensure_zenith_retention()
        base = "/servicesNS/nobody/search/configs/conf-props"
        entries = self.api(base, query={"count": "0"}).get("entry", [])
        matches = [it for it in entries if it.get("name") == ZENITH_SOURCETYPE]
        if len(matches) > 1:
            raise SetupError("Zenith-Sourcetype nicht eindeutig; kein Import.")
        if matches:
            current = matches[0].get("content", {})
            # Eine abweichende, schon vorhandene Konfiguration nicht überschreiben.
            if any(self.props_value(k, current.get(k, "")) != self.props_value(k, v)
                   for k, v in ZENITH_PROPS.items()):
                raise SetupError("Vorhandener Zenith-Sourcetype weicht ab; manuell prüfen.")
        else:
            self.api(base, {"name": ZENITH_SOURCETYPE, **ZENITH_PROPS}, expect_json=False)
        self.check_zenith_props()
        print("  KONFIG   Zenith: historischer Sourcetype und 30-Jahre-Lab-Retention geprüft.")
        # Auf der Standalone-VM wird direkt lokal indiziert. Vor dem ersten
        # historischen Import muss die neue Indexzeit-Konfiguration geladen sein.
        print("  RESTART  Splunk-Container einmalig neu starten; bereits importierte Daten bleiben bestehen.")
        run(self.docker + ["restart", "--time", "60", self.container], timeout=150)
        self.wait_ready()
        self.check_zenith_props()
        if self.zenith_retention() < ZENITH_RETENTION:
            raise SetupError("Zenith-Retention nach Neustart zu kurz; kein Import.")
        if self.source_counts(ZENITH_INDEX):
            raise SetupError("Zenith nach Neustart nicht leer; kein automatischer Import.")
        print("  OK       Splunk bereit; Zenith-Einstellungen nach Neustart kontrolliert.")

    def search(self, search):
        # Absolute Zeitgrenzen umfassen auch versehentlich falsch geparste künftige Lab-Events.
        latest = str(int(time.time() + 10*365.25*24*3600))
        data = self.api("/services/search/jobs", {
            "search": search, "exec_mode": "oneshot",
            "earliest_time": "0", "latest_time": latest, "count": "0"})
        rows = data.get("results")
        if not isinstance(rows, list) or data.get("preview") is True:
            raise SetupError("Keine vollständigen REST-Suchergebnisse; Import blockiert.")
        return rows

    def source_counts(self, index):
        # Nur EIN Search-Snapshot: zwei getrennte Counts können während One-shot-Indexierung
        # legitimerweise voneinander abweichen. Fehlende Source-Werte werden sichtbar gemacht.
        rows = self.search(f'search index={index} | eval source=coalesce(source,"__SOC101_MISSING_SOURCE__") | stats count by source')
        result = {}
        for row in rows:
            name = str(row.get("source",""))
            if not name or name == "__SOC101_MISSING_SOURCE__" or "count" not in row:
                raise SetupError(f"Unvollständige Source-Statistik für {index}; Import blockiert.")
            result[name] = int(row["count"])
        return result

    def stage(self, src):
        path = STAGING + "/" + src.filename
        # Der Splunk-Prozessbenutzer besitzt die temporäre Datei. Keine Nutzerdaten in Containerlogs ausgeben.
        run(self.docker + ["exec", "--user", "splunk", self.container, "mkdir", "-p", STAGING])
        with src.path.open("rb") as f:
            proc = subprocess.run(self.docker + ["exec", "-i", "--user", "splunk", self.container,
                                  "sh", "-c", 'umask 077; cat > "$1"', "sh", path],
                                  stdin=f, stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=180)
        if proc.returncode:
            raise SetupError(f"Container-Staging fehlgeschlagen: {src.filename}")
        return path

    def oneshot(self, src, path):
        # Offizieller One-shot-Input: Datei ist serverlokal; source wird stabil benannt.
        self.api("/services/data/inputs/oneshot", {
            "name": path, "index": src.index, "sourcetype": src.sourcetype,
            "rename-source": src.source, "host": "soc101-lab"}, expect_json=False)

    def verify_fields(self, index):
        if index in ("soc101_web", "soc101_challenge"):
            query = (f'search index={index} | rex field=_raw "(?<logged_time>[0-9]{{2}}/[A-Za-z]{{3}}/[0-9]{{4}}:[0-9]{{2}}:[0-9]{{2}}:[0-9]{{2}} [+-][0-9]{{4}})"'
                     ' | eval original_epoch=strptime(logged_time,"%d/%b/%Y:%H:%M:%S %z")'
                     ' | eval time_ok=if(isnotnull(original_epoch) AND abs(_time-original_epoch)<1,1,0)'
                     ' | stats count AS events count(clientip) AS clientip count(status) AS status count(useragent) AS useragent sum(time_ok) AS time_ok')
            fields = ("clientip", "status", "useragent", "time_ok")
        elif index == ZENITH_INDEX:
            # Eindeutige Output-Aliase verhindern die doppelte automatische
            # JSON-Feldextraktion. mvindex beschränkt die Auswertung auf einen Wert.
            query = (f'search index={index} | spath path=EventID output=soc101_check_id | spath path=SystemTime output=soc101_check_time'
                     ' | eval event_id=mvindex(soc101_check_id,0), original_time=mvindex(soc101_check_time,0)'
                     ' | eval original_epoch=strptime(substr(original_time,1,19)." +0000","%Y-%m-%dT%H:%M:%S %z")'
                     ' | eval time_ok=if(isnotnull(original_epoch) AND abs(_time-original_epoch)<1,1,0)'
                     ' | stats count AS events count(event_id) AS event_id count(original_time) AS original_time sum(time_ok) AS time_ok')
            fields = ("event_id", "original_time", "time_ok")
        elif index in ("soc101_unit42", "soc101_logjammer", "soc101_smarty", "soc101_campfire1", "soc101_campfire2"):
            query = (f'search index={index} | spath path=EventID output=event_id | spath path=SystemTime output=original_time'
                     ' | eval original_epoch=strptime(substr(original_time,1,19)." +0000","%Y-%m-%dT%H:%M:%S %z")'
                     ' | eval time_ok=if(isnotnull(original_epoch) AND abs(_time-original_epoch)<1,1,0)'
                     ' | stats count AS events count(event_id) AS event_id count(original_time) AS original_time sum(time_ok) AS time_ok')
            fields = ("event_id", "original_time", "time_ok")
        elif index == "soc101_pcap":
            query = f"search index={index} | stats count AS events count(frame) AS frame count(time_epoch) AS time_epoch count(src_ip) AS src_ip count(dest_ip) AS dest_ip"
            fields = ("frame", "time_epoch", "src_ip", "dest_ip")
        else:
            return "Feldprüfung im Trainerhandbuch (SPL) durchführen."
        rows = self.search(query)
        if len(rows) != 1:
            raise SetupError("Feldkontrolle liefert keine eindeutige Statistik.")
        row = rows[0]
        events = int(row.get("events", 0))
        if not events:
            return "Leer – Feldprüfung nicht möglich."
        missing = [k for k in fields if int(row.get(k, 0)) != events]
        if missing:
            if index == ZENITH_INDEX and missing == ["time_ok"]:
                valid = int(row.get("time_ok", 0))
                raise SetupError(f"Zeitprüfung {valid}/{events} OK; {events-valid} Abweichungen. "
                                 "Originalzeit SystemTime erhalten. Bei v1.0-Bestandsdaten mögliche 2000-Tage-Grenze; "
                                 "kein automatischer Neuimport oder Löschen. Bei einem frischen v2.0-Import Parser prüfen.")
            raise SetupError("Feld-/Zeitabdeckung nicht vollständig: " + ", ".join(missing) + ". Parser/Import prüfen; kein Neuimport.")
        return "Feld-/Zeitprüfung: " + ", ".join(fields) + " OK."

    def setup_live(self):
        self.ensure_index("soc101_live")
        run(self.docker + ["exec", "--user", "splunk", self.container, "mkdir", "-p", "/tmp/soc101-live"])
        run(self.docker + ["exec", "--user", "splunk", self.container, "touch", LIVE_FILE])
        data = self.api("/services/data/inputs/monitor", query={"count": "0"})
        for entry in data.get("entry", []):
            if str(entry.get("name", "")).removeprefix("monitor://") != LIVE_FILE:
                continue
            content = entry.get("content", {})
            if content.get("index") == "soc101_live" and str(content.get("disabled", "0")).lower() in {"0","false","no"}:
                return "Live-Monitor bereits vorhanden; keine neue Testmeldung."
            raise SetupError("Live-Monitor existiert abweichend/deaktiviert. Keine Änderung an vorhandener Konfiguration.")
        self.api("/servicesNS/nobody/search/data/inputs/monitor", {
            "name": LIVE_FILE, "index": "soc101_live", "sourcetype": "syslog",
            "host": "soc101-lab", "disabled": "0"}, expect_json=False)
        return "Live-Monitor angelegt. Absichtlich noch kein Testevent erzeugt."

def basename(source):
    return source.replace("\\","/").rstrip("/").rsplit("/", 1)[-1].casefold()

def matches(src, other):
    return other == src.source or basename(other) in src.names

def import_decision(src, counts, peers, journal_entry):
    """Konservativ: nur ein leerer Index oder eindeutig andere Smarty-Quelle darf ergänzt werden."""
    if sum(counts.values()) == 0:
        if journal_entry:
            return "BLOCK", 0, "Früherer Importstatus vorhanden, aber Index aktuell leer; manuell prüfen."
        return "IMPORT", 0, ""
    matching = sum(n for source, n in counts.items() if matches(src, source))
    if matching:
        if matching == src.expected:
            return "SKIP", matching, "bereits vollständig vorhanden"
        return "BLOCK", matching, "vorhandener Source-Count weicht ab; kein automatischer Neuimport"
    # Bei einer einzigen Datei pro Index ist der gesamte Index schon belegt.
    if len(peers) == 1:
        total = sum(counts.values())
        if total == src.expected:
            return "SKIP", total, "Index bereits vollständig vorhanden (anderer Source-Name); Namen/Quelle ggf. kontrollieren"
        return "BLOCK", total, "Index nicht leer; Quelle nicht eindeutig erkannt oder Count abweichend"
    # SmartyPants enthält zwei getrennte Quellen – ergänze nur bei eindeutiger Zuordnung.
    others = [p for p in peers if p.filename != src.filename]
    if all(any(matches(p, name) for p in others) for name in counts):
        for other in others:
            actual = sum(n for name,n in counts.items() if matches(other,name))
            if actual not in (0, other.expected):
                return "BLOCK", actual, "andere Quelle im gemeinsamen Index unvollständig; zuerst prüfen"
        if journal_entry:
            return "BLOCK", 0, "Vorheriger Importzustand ungeklärt; keine Doppelindexierung"
        return "IMPORT", 0, "eindeutig andere vorhandene Quelle"
    return "BLOCK", sum(counts.values()), "unbekannte Quelle im gemeinsamen Index; keine automatische Ergänzung"

def atomic_json(path, value):
    tmp = path.with_suffix(".tmp")
    tmp.write_text(json.dumps(value, indent=2, ensure_ascii=False), encoding="utf-8")
    os.chmod(tmp, 0o600)
    tmp.replace(path)

def wait_count(splunk, src, timeout):
    deadline = time.monotonic() + timeout
    stable = 0
    last = -1
    while time.monotonic() < deadline:
        counts = splunk.source_counts(src.index)
        last = sum(n for k,n in counts.items() if matches(src, k))
        if last > src.expected:
            raise SetupError(f"{last} statt {src.expected} Events; Import abweichend, kein Neuimport.")
        if last == src.expected:
            stable += 1
            if stable >= 2:
                return last
        else:
            stable = 0
        time.sleep(3)
    raise SetupError(f"Import nicht abschließend bestätigt: {last}/{src.expected}; nicht erneut hochladen.")

def docker_access():
    if not shutil.which("docker"):
        raise SetupError("Docker fehlt. Vor dem Offline-Termin docker.io/Docker Engine aus den "
                         "freigegebenen lokalen Paketen installieren; kein Internet-Install in diesem Script.")
    if run(LOCAL_DOCKER + ["info"], check=False, timeout=20).returncode == 0:
        return LOCAL_DOCKER.copy()
    if not shutil.which("sudo"):
        raise SetupError("Lokaler Docker-Zugriff fehlt (sudo nicht verfügbar).")
    print("Docker benötigt sudo (lokales Linux-Passwort, bei Bedarf erneut).")
    subprocess.run(["sudo", "-v"], check=True)
    docker = ["sudo", "-n", *LOCAL_DOCKER]
    if run(docker + ["info"], check=False, timeout=20).returncode:
        raise SetupError("Lokaler Docker-Daemon nicht erreichbar. Prüfe sudo systemctl status docker.")
    return docker


def lab_inventory(docker):
    """Ermittelt nur Namen, keine Container-Umgebungsvariablen oder Zugangsdaten."""
    containers = set(run(docker + ["container", "ls", "-a", "--format", "{{.Names}}"],
                         timeout=30).stdout.decode().splitlines())
    volumes = set(run(docker + ["volume", "ls", "--format", "{{.Name}}"],
                      timeout=30).stdout.decode().splitlines())
    return containers, volumes


def container_info(docker, name):
    rows = json.loads(run(docker + ["container", "inspect", name], timeout=30).stdout)
    if len(rows) != 1 or rows[0].get("Name") != "/" + name:
        raise SetupError("Containeridentität nicht eindeutig: " + name)
    # Bei älteren Lab-Neuanlagen wurde eventuell die lokale Image-ID statt
    # des Repo-Tags verwendet. Nur bei nachweisbarem offiziellen Repo akzeptieren.
    info = rows[0]
    configured = str((info.get("Config") or {}).get("Image",""))
    if re.fullmatch(r"sha256:[0-9a-f]{64}", configured) and configured == info.get("Image"):
        result = run(docker + ["image", "inspect", "--format", "{{json .RepoTags}}", configured],
                     check=False, timeout=30)
        if result.returncode == 0:
            tags = json.loads(result.stdout) or []
            info["_soc101_official_image"] = any(
                isinstance(tag, str) and tag.startswith("splunk/splunk:") for tag in tags)
    # Das Env-Feld nicht verwenden oder ausgeben.
    return info


def validate_lab_container(info, name, require_local_port=False):
    """Schützt fremde Container und fremde Bind-Mounts vor einem Reset."""
    config = info.get("Config") or {}
    labels = config.get("Labels") or {}
    image = str(config.get("Image", ""))
    image_ok = (image == "splunk/splunk" or image.startswith(("splunk/splunk:", "splunk/splunk@")))
    if not (image_ok or info.get("_soc101_official_image") is True or labels.get(LAB_LABEL) == "true"):
        raise SetupError(f"{name}: nicht eindeutig als lokales SOC101-Splunk-Lab erkannt.")
    mounts = info.get("Mounts") or []
    actual = {m.get("Name"): m.get("Destination") for m in mounts if m.get("Type") == "volume"}
    if actual != LAB_MOUNTS or len(mounts) != len(LAB_MOUNTS):
        raise SetupError(f"{name}: unerwartete Mounts; keine automatische Löschung/Einrichtung.")
    if require_local_port:
        ports = (info.get("HostConfig") or {}).get("PortBindings") or {}
        if set(ports) != {"8000/tcp"} or ports.get("8000/tcp") != [{"HostIp": "127.0.0.1", "HostPort": "8000"}]:
            raise SetupError(f"{name}: unerwartete Portfreigaben. Erforderlich: nur 127.0.0.1:8000.")
    return info


def check_volume_users(docker):
    allowed = {LAB_CONTAINER, LAB_BACKUP}
    for v in LAB_MOUNTS:
        users = set(run(docker + ["container", "ls", "-a", "--filter", "volume=" + v,
                                  "--format", "{{.Names}}"], timeout=30).stdout.decode().splitlines())
        if users - allowed:
            raise SetupError(f"Volume {v} wird von weiteren Containern verwendet; Reset blockiert.")


def local_image_id(docker, image, image_tar=None):
    if not (image == "splunk/splunk" or image.startswith(("splunk/splunk:", "splunk/splunk@sha256:"))):
        raise SetupError("--image muss ein lokaler offizieller splunk/splunk-Tag oder Digest sein.")
    argv = docker + ["image", "inspect", "--format", "{{.Id}}", image]
    result = run(argv, check=False, timeout=30)
    if result.returncode and image_tar is not None:
        path = image_tar.expanduser().resolve()
        if not path.is_file():
            raise SetupError("Lokales Image-Archiv fehlt.")
        print("  IMAGE    Lokales Splunk-Docker-Archiv laden (kein Internet).")
        run(docker + ["image", "load", "-i", path], timeout=1800)
        result = run(argv, check=False, timeout=30)
    if result.returncode:
        raise SetupError("Splunk-Image fehlt lokal. Vorher bereitstellen oder --image-tar ARCHIV "
                         "verwenden. Kein Reset durchgeführt; kein automatischer Pull.")
    image_id = result.stdout.decode().strip()
    if not re.fullmatch(r"sha256:[0-9a-f]{64}", image_id):
        raise SetupError("Lokale Image-ID nicht eindeutig.")
    print("  IMAGE    Vorhandenes lokales Splunk-Image geprüft; kein Download.")
    return image_id


def ask_new_password():
    for _ in range(3):
        password = getpass.getpass("Neues Splunk-Admin-Passwort (mind. 12 Zeichen): ")
        if (len(password) < 12 or not all((re.search(r"[A-Z]", password),
            re.search(r"[a-z]", password), re.search(r"[0-9]", password),
            re.search(r"[^a-zA-Z0-9\s]", password))) or
            any(ord(c) < 32 or ord(c) == 127 for c in password) or password != password.strip()):
            print("  Verwende mindestens 12 Zeichen mit Groß-/Kleinbuchstaben, Zahl und Sonderzeichen; "
                  "keine Steuerzeichen oder Leerzeichen am Rand.")
            continue
        if password != getpass.getpass("Passwort wiederholen: "):
            print("  Passwörter stimmen nicht überein.")
            continue
        return password
    raise SetupError("Passworteingabe nicht bestätigt; kein Reset.")


def confirmed_reset(docker):
    """Nur nach Preflight und ausdrücklicher Bestätigung. Kein prune, kein -v auf rm."""
    names, volumes = lab_inventory(docker)
    candidates = [n for n in (LAB_CONTAINER, LAB_BACKUP) if n in names]
    before = {name: validate_lab_container(container_info(docker, name), name) for name in candidates}
    check_volume_users(docker)
    targeted = [name for name in LAB_MOUNTS if name in volumes]
    print("\n  ACHTUNG: Splunk-Indexdaten, Dashboards, Einstellungen und Konten werden gelöscht.")
    print("  Container: " + (", ".join(candidates) or "keine"))
    print("  Volumes:   " + (", ".join(targeted) or "keine"))
    print("  Unberührt: SOC101-Originaldateien, snort2, andere Container, Netzwerke und Images.")
    if input("  Zur endgültigen Bestätigung exakt SPLUNK RESET eingeben: ").strip() != "SPLUNK RESET":
        raise SetupError("Reset nicht bestätigt; nichts gelöscht.")
    # Nochmals prüfen, bevor irgendeine Ressource verändert wird.
    now_names, now_volumes = lab_inventory(docker)
    if ({LAB_CONTAINER, LAB_BACKUP} & now_names) != set(candidates) or (set(LAB_MOUNTS) & now_volumes) != set(targeted):
        raise SetupError("Docker-Inventar hat sich geändert. Reset ohne Löschung abgebrochen.")
    check_volume_users(docker)
    snapshots = {name: validate_lab_container(container_info(docker, name), name) for name in candidates}
    if any(not before[name].get("Id") or before[name]["Id"] != info.get("Id") for name, info in snapshots.items()):
        raise SetupError("Containeridentität hat sich geändert. Reset ohne Löschung abgebrochen.")
    for name, info in snapshots.items():
        if info.get("State", {}).get("Running"):
            run(docker + ["container", "stop", "--time", "60", info["Id"]], timeout=120)
    for name in candidates:
        run(docker + ["container", "rm", snapshots[name]["Id"]], timeout=60)
        print(f"  RESET    Container {name} entfernt.")
    check_volume_users(docker)
    for name in targeted:
        run(docker + ["volume", "rm", name], timeout=60)
        print(f"  RESET    Volume {name} entfernt.")
    names, volumes = lab_inventory(docker)
    if names & {LAB_CONTAINER, LAB_BACKUP} or volumes & set(LAB_MOUNTS):
        raise SetupError("Reset nicht vollständig; manuell prüfen. Kein neuer Container gestartet.")


def create_lab_container(docker, image_id, password):
    names, volumes = lab_inventory(docker)
    if names & {LAB_CONTAINER, LAB_BACKUP} or volumes & set(LAB_MOUNTS):
        raise SetupError("Splunk-Lab-Container oder Datenvolumes existieren bereits. "
                         "Kein Überschreiben; für bewusstes Zurücksetzen --reset.")
    # Passwort nicht als Prozessargument, nicht in der Shell-History und
    # nicht im Report ablegen. Docker speichert den Wert regulär in der
    # Containerkonfiguration; Docker-Zugriff bleibt administrativ.
    with tempfile.TemporaryDirectory(prefix="soc101-env-") as directory:
        envfile = Path(directory) / "splunk.env"
        fd = os.open(envfile, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
        with os.fdopen(fd, "w", encoding="utf-8") as f:
            f.write("SPLUNK_PASSWORD=" + password + "\n")
        argv = docker + ["run", "-d", "--name", LAB_CONTAINER, "--hostname", LAB_CONTAINER,
            "--pull=never", "--label", LAB_LABEL + "=true", "--restart", "no",
            "-p", "127.0.0.1:8000:8000",
            "-e", "SPLUNK_START_ARGS=--accept-license",
            "-e", "SPLUNK_GENERAL_TERMS=--accept-sgt-current-at-splunk-com",
            "--env-file", str(envfile)]
        for volume, dest in LAB_MOUNTS.items():
            argv += ["-v", volume + ":" + dest]
        argv.append(image_id)
        run(argv, timeout=180)
    print("  SETUP    Splunk-Container mit zwei persistenten Lab-Volumes angelegt.")


def provision_lab(docker, args):
    names, volumes = lab_inventory(docker)
    if LAB_CONTAINER in names and not args.reset:
        if LAB_BACKUP in names:
            raise SetupError("Zusätzlicher splunk_backup vorhanden; kein automatischer Start. "
                             "Für den sauberen Lab-Neuaufbau --reset.")
        info = validate_lab_container(container_info(docker, LAB_CONTAINER),
                                      LAB_CONTAINER, require_local_port=True)
        password = getpass.getpass("Bestehendes Splunk-Admin-Passwort: ")
        if not password or any(ord(c) < 32 for c in password):
            raise SetupError("Ungültige Eingabe.")
        if not info.get("State", {}).get("Running"):
            print("  START    Vorhandenen Splunk-Container starten.")
            run(docker + ["container", "start", LAB_CONTAINER], timeout=90)
        return password
    if not args.reset and (LAB_BACKUP in names or volumes & set(LAB_MOUNTS)):
        raise SetupError("Vorhandene alte Splunk-Volumes/Backup-Container erkannt. "
                         "Kein frischer Container auf unbekannten Bestandsdaten; --reset nur bei gewünschtem Datenverlust.")
    # Der Imagecheck und die Passwortabfrage erfolgen vor einer Löschung.
    image_id = local_image_id(docker, args.image, args.image_tar)
    print("  Splunk Enterprise: Lizenzbedingungen und Splunk General Terms müssen akzeptiert werden.")
    print("  https://www.splunk.com/en_us/legal/splunk-general-terms.html")
    if input("  Bedingungen für dieses Lab akzeptieren [ja/nein]? ").strip().lower() not in ("ja", "j"):
        raise SetupError("Bedingungen nicht akzeptiert; keine Löschung/Erstellung.")
    password = ask_new_password()
    if args.reset:
        confirmed_reset(docker)
    create_lab_container(docker, image_id, password)
    return password

def main():
    parser = argparse.ArgumentParser(description="SOC101 Splunk Komplettsetup: lokale Docker-VM, offline, mit Import")
    parser.add_argument("--base", type=Path, default=DEFAULT_BASE, help="Ordner 01_Log_Analysis")
    parser.add_argument("--labs", type=Path, default=DEFAULT_LABS, help="Ordner SOC101-Labs")
    parser.set_defaults(container=LAB_CONTAINER, username="admin")
    parser.add_argument("--reset", action="store_true", help="nur nach Bestätigung: alte Lab-Container + Lab-Volumes löschen und neu aufbauen")
    parser.add_argument("--image", default=DEFAULT_IMAGE, help="lokal vorhandenes offizielles Splunk-Image")
    parser.add_argument("--image-tar", type=Path, help="bei fehlendem Image optional ein lokales Docker-Archiv laden")
    parser.add_argument("--startup-timeout", type=int, default=600, help="Start-/Health-Wartezeit in Sekunden")
    parser.add_argument("--campfire2-evtx", type=Path, help="optionale explizite Campfire-2-EVTX-Datei")
    parser.add_argument("--wait", type=int, default=180, help="Wartezeit je asynchronem Import in Sekunden")
    parser.add_argument("--dry-run", action="store_true", help="nur lokale Dateien prüfen und vorbereiten; kein Docker/Import")
    parser.add_argument("--no-live", action="store_true", help="Live-Index/Monitor nicht anlegen")
    args = parser.parse_args()
    if os.geteuid() == 0 and os.environ.get("SUDO_USER") not in (None, "", "root"):
        parser.error("Bitte ohne sudo ausführen: python3 SOC101_Splunk_Setup_v2.0.py (Docker-sudo wird intern abgefragt).")
    if args.reset and args.dry_run:
        parser.error("--reset und --dry-run nicht zusammen verwenden")
    if args.startup_timeout < 120:
        parser.error("--startup-timeout muss mindestens 120 Sekunden sein")
    if args.wait < 15:
        parser.error("--wait muss mindestens 15 Sekunden sein")
    if not re.fullmatch(r"[a-zA-Z0-9][a-zA-Z0-9_.-]*", args.container):
        parser.error("Ungültiger Containername")
    if ":" in args.username or not args.username:
        parser.error("Ungültiger Benutzername (kein Doppelpunkt)")
    print(f"\nSOC101 Splunk Offline-Komplettsetup v{VERSION}")
    print(f"  SIEM-Daten: {args.base.expanduser()}")
    print(f"  Sherlocks:  {args.labs.expanduser()}")
    print("\n[1/4] Daten vorbereiten")
    with tempfile.TemporaryDirectory(prefix="soc101-splunk-") as temp:
        sources, problems = prepare(args.base.expanduser(), args.labs.expanduser(), Path(temp),
                                    args.campfire2_evtx.expanduser() if args.campfire2_evtx else None)
        if args.dry_run:
            print(f"\nDry-run: {len(sources)} vorbereitete Quellen, {len(problems)} Probleme. Keine Splunk-Änderungen.")
            return 2 if problems else 0
        if not sources or problems:
            raise SetupError("Quellen fehlen/fehlerhaft; keine Docker-/Splunk-Änderungen. Details oben.")
        print(f"  Insgesamt {len(sources)} Quellen, {sum(x.expected for x in sources)} erwartete Events.")
        print("\n[2/4] Lokalen Docker-Container vorbereiten")
        docker = docker_access()
        # Globales Setup-Lock vor möglichem Reset; keine parallelen v2-Setups.
        STATE_DIR.mkdir(parents=True, exist_ok=True, mode=0o700)
        os.chmod(STATE_DIR, 0o700)
        global_lock = (STATE_DIR / "setup-v2.lock").open("a")
        try:
            fcntl.flock(global_lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError as e:
            raise SetupError("Ein SOC101-Komplettsetup läuft bereits.") from e
        password = provision_lab(docker, args)
        info = validate_lab_container(container_info(docker, LAB_CONTAINER),
                                      LAB_CONTAINER, require_local_port=True)
        cid = info["Id"]
        state_file = STATE_DIR / (cid[:20] + ".json")
        lock = (STATE_DIR / (cid[:20]+".lock")).open("a")
        try:
            fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError as e:
            raise SetupError("Import läuft bereits für diesen Container.") from e
        journal = json.loads(state_file.read_text()) if state_file.exists() else {}
        splunk = Splunk(docker, args.container, args.username, password, args.startup_timeout)
        del password
        splunk.wait_ready()
        print("\n[3/4] Indexes und One-shot-Importe")
        report = []
        # Historisches Zenith zuerst: die notwendige einmalige Konfigurations-
        # neuladung erfolgt so vor den anderen Indeximporten einer frischen VM.
        for src in sorted(sources, key=lambda x: x.index != ZENITH_INDEX):
            key = src.index + "/" + src.filename
            peers = [p for p in sources if p.index == src.index]
            # Für Smarty auch bei fehlender zweiter Eingabedatei nicht ungeprüft behandeln.
            if src.index == "soc101_smarty" and len(peers) != 2:
                msg = f"BLOCK {key}: Beide SmartyPants-Dateien müssen gefunden werden, um Quellen eindeutig zu unterscheiden."
                problems.append(msg); report.append(msg); print("  " + msg)
                continue
            try:
                splunk.ensure_index(src.index)
                counts = splunk.source_counts(src.index)
                decision, actual, reason = import_decision(src, counts, peers, journal.get(key))
                if decision == "BLOCK":
                    raise SetupError(reason + f" ({actual}/{src.expected})")
                if decision == "SKIP":
                    msg = f"SKIP {key}: {actual}/{src.expected} – {reason}"
                    print("  "+msg); report.append(msg)
                    if key in journal:
                        journal[key] = {"state":"complete","expected":src.expected}
                        atomic_json(state_file, journal)
                    continue
                if src.index == ZENITH_INDEX:
                    splunk.prepare_zenith_import()
                    report.append("KONFIG Zenith: eigener Sourcetype; 30-Jahre-Lab-Retention; Neustart geprüft.")
                print(f"  IMPORT   {src.index:22} {src.filename:28} {src.expected:6}")
                path = splunk.stage(src)
                # Pending VOR dem POST schreiben: auch bei HTTP-Timeout wird nicht blind erneut importiert.
                journal[key] = {"state":"pending","expected":src.expected,"source":src.source}
                atomic_json(state_file, journal)
                splunk.oneshot(src, path)
                actual = wait_count(splunk, src, args.wait)
                journal[key] = {"state":"complete","expected":src.expected,"source":src.source}
                atomic_json(state_file, journal)
                msg = f"OK {key}: {actual}/{src.expected} Events"
                print("  "+msg); report.append(msg)
                # Nur unsere temporäre Kopie entfernen – Index und ursprüngliches Lab-Artefakt bleiben unverändert.
                run(docker + ["exec", "--user", "splunk", args.container, "rm", "-f", path], check=False)
            except (SetupError, OSError, subprocess.SubprocessError, ValueError) as e:
                msg = f"BLOCK {key}: {e}"
                print("  "+msg, file=sys.stderr); problems.append(msg); report.append(msg)
        print("\n[4/4] Abschlussprüfung und Live-Monitor")
        verified_events = 0
        for index in sorted({s.index for s in sources}):
            try:
                counts = splunk.source_counts(index)
                expected_total = sum(s.expected for s in sources if s.index == index)
                observed = sum(counts.values())
                text = f"{index:22} {observed:7}/{expected_total:<7}"
                if observed != expected_total:
                    raise SetupError("Index-Count = " + text + "; Rohdaten/Parser prüfen.")
                verified_events += observed
                field_report = splunk.verify_fields(index)
                print("  CHECK    " + text + "  " + field_report)
                report.append("CHECK "+text+" "+field_report)
            except (SetupError, ValueError) as e:
                msg = f"CHECK FEHLER {index}: {e}"
                print("  "+msg, file=sys.stderr); problems.append(msg); report.append(msg)
        if not args.no_live:
            try:
                msg = splunk.setup_live()
                print("  LIVE     "+msg); report.append("LIVE "+msg)
            except SetupError as e:
                msg = f"LIVE FEHLER: {e}"
                print("  "+msg, file=sys.stderr); problems.append(msg); report.append(msg)
        # Nur bei vollständig bestätigtem Setup automatischen Start bei VM-Neustart setzen.
        if not problems:
            try:
                run(docker + ["update", "--restart", "unless-stopped", LAB_CONTAINER], timeout=30)
                report.append("STARTPOLICY: unless-stopped")
                print("  START    Automatischer Start bei Docker-Neustart eingerichtet.")
            except SetupError as e:
                problems.append("STARTPOLICY: " + str(e))
        total_expected = sum(s.expected for s in sources)
        report.append(f"Eventanzahl bestätigt: {verified_events}/{total_expected}")
        print(f"  GESAMT   Eventanzahl geprüft: {verified_events}/{total_expected}")
        report_file = STATE_DIR / "letzter-import.txt"
        report_file.write_text("\n".join([f"SOC101 Splunk Komplettsetup v{VERSION}", *report, "", "Probleme:", *problems])+"\n", encoding="utf-8")
        os.chmod(report_file, 0o600)
        print(f"\nImportreport: {report_file}")
        print('Splunk öffnen → Search & Reporting → All time → index=soc101_* | stats count by index')
        if problems:
            print(f"Fertig mit {len(problems)} Hinweisen/Blockierungen. Vor Kursbeginn prüfen.", file=sys.stderr)
            return 2
        print("Fertig. Alle vorbereiteten Quellen vollständig bestätigt.")
        print("  Splunk Web: http://localhost:8000 – admin, das beim Setup gesetzte Passwort.")
        print("  Passwort nicht nur über die Web-GUI ändern (Docker-Startkonfiguration bleibt sonst unverändert).")
        return 0

if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except KeyboardInterrupt:
        print("\nAbgebrochen. Bereits gestartete Importe bleiben geschützt; bei Wiederholung Status prüfen.", file=sys.stderr)
        raise SystemExit(130)
    except (SetupError, OSError, subprocess.SubprocessError, ValueError) as e:
        print(f"\nSETUP gestoppt: {e}", file=sys.stderr)
        raise SystemExit(1)
