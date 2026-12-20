"""Read bounded, local Windows Event Log snapshots. Never return message bodies."""
import os
from pathlib import Path
import subprocess
import threading
import time
import xml.etree.ElementTree as ET

CHANNELS = {
    "Security": "Security",
    "Defender": "Microsoft-Windows-Windows Defender/Operational",
    "Sysmon": "Microsoft-Windows-Sysmon/Operational",
    "PowerShell": "Microsoft-Windows-PowerShell/Operational",
    "System": "System",
}
MAP = {
    "Security": {4624:"login", 4625:"failure", 4728:"privilege", 4732:"privilege"},
    "Defender": {1116:"malware"},
    "PowerShell": {4104:"script"},
    "Sysmon": {1:"process_seen", 3:"connection", 22:"query"},
}
lock = threading.Lock()
cached = None
last = 0


def parse(channel, xml):
    for node in ET.fromstring(xml):
        system = node.find('{*}System')
        code = int(system.findtext('{*}EventID'))
        kind = MAP.get(channel, {}).get(code, 'observation')
        values = {v.get('Name'):v.text for v in node.findall('{*}EventData/{*}Data')}
        field = 'SubjectUserName' if kind == 'privilege' else 'TargetUserName'
        security = system.find('{*}Security')
        user = values.get(field) or values.get('User') or (security.get('UserID') if security is not None else None)
        stamp = system.find('{*}TimeCreated').get('SystemTime')
        rid = system.findtext('{*}EventRecordID')
        yield dict(host=system.findtext('{*}Computer'), timestamp=stamp, channel=channel,
                   id=f'{channel}-{rid}', eventCode=code, type=kind,
                   user=user or f'unknown-{channel}-{rid}', provider=system.find('{*}Provider').get('Name'))


def windows():
    global cached, last
    with lock:
        if cached and time.monotonic()-last < 10:
            return cached
        records, status = [], {}
        for label, channel in CHANNELS.items():
            if os.name != 'nt':
                status[label] = 'Windows required'
                continue
            exe = Path(os.environ['SystemRoot']) / 'System32' / 'wevtutil.exe'
            try:
                cmd = [str(exe),'qe',channel,'/c:100','/rd:true','/f:xml','/e:Events','/uni:true']
                p = subprocess.run(cmd, capture_output=True, timeout=5, creationflags=subprocess.CREATE_NO_WINDOW)
                if p.returncode:
                    status[label] = 'Access denied' if p.returncode == 5 else 'Unavailable'
                    continue
                batch = list(parse(label,p.stdout.decode('utf-16')))
                records.extend(reversed(batch))
                status[label] = f'{len(batch)} records'
            except (OSError, ValueError, ET.ParseError, subprocess.TimeoutExpired, AttributeError):
                status[label] = 'Read failed'
        last = time.monotonic()
        cached = dict(events=records, channels=status, collected=int(time.time()*1000))
        return cached
