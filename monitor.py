"""Read bounded, local Windows Event Log snapshots. Never return message bodies."""
import os
from collections import deque
from concurrent.futures import ThreadPoolExecutor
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
    "Security": {1102:"audit_clear", 4624:"login", 4625:"failure", 4728:"privilege", 4732:"privilege"},
    "Defender": {1116:"malware", 1118:"remediation_error", 5001:"protection_off"},
    "PowerShell": {4104:"script"},
    "Sysmon": {1:"process_seen", 3:"connection", 22:"query", 25:"tampering", 16:"sysmon_config"},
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
                   record=int(rid), id=f'{channel}-{rid}-{stamp}', eventCode=code, type=kind,
                   user=user or f'unknown-{channel}-{rid}', provider=system.find('{*}Provider').get('Name'))


def query(label, count, after=None):
    if os.name != 'nt':
        raise OSError('Windows required')
    exe = Path(os.environ['SystemRoot']) / 'System32' / 'wevtutil.exe'
    cmd = [str(exe), 'qe', CHANNELS[label], f'/c:{count}', '/f:xml', '/e:Events', '/uni:true']
    if after is None:
        cmd.append('/rd:true')
    else:
        cmd.extend(['/rd:false', f'/q:*[System[EventRecordID > {int(after)}]]'])
    p = subprocess.run(cmd, capture_output=True, timeout=5, creationflags=subprocess.CREATE_NO_WINDOW)
    if p.returncode == 5:
        raise PermissionError()
    if p.returncode:
        raise OSError()
    return sorted(parse(label, p.stdout.decode('utf-16')), key=lambda r:r['record'])


class Channel:
    def __init__(self, name):
        self.name = name
        self.rows = deque(maxlen=1200)
        self.gaps = self.resets = self.evicted = 0
        self.last_ok = 0

    def collect(self):
        added, pending = 0, 0
        state = 'Ready'
        try:
            latest = query(self.name, 100 if not self.rows else 1)
            if self.rows and (not latest or latest[-1]['record'] < self.rows[-1]['record']
                    or (latest[-1]['record']==self.rows[-1]['record'] and latest[-1]['id']!=self.rows[-1]['id'])):
                self.resets += 1
                self.rows.clear()
                latest = query(self.name, 100)
            if latest:
                high = latest[-1]['record']
                batch = latest
                if self.rows:
                    cursor = self.rows[-1]['record']
                    batch = query(self.name, 500, cursor) if high>cursor+1 else latest
                for row in batch:
                    if self.rows:
                        delta = row['record']-self.rows[-1]['record']
                        if delta <= 0:
                            continue
                        self.gaps += delta-1
                    if len(self.rows)==self.rows.maxlen:
                        self.evicted += 1
                    self.rows.append(row)
                    added += 1
                pending = max(0, high-self.rows[-1]['record'])
            self.last_ok = int(time.time()*1000)
        except PermissionError:
            state = 'Access denied'
        except subprocess.TimeoutExpired:
            state = 'Timeout'
        except (OSError, ValueError, ET.ParseError, AttributeError, TypeError, KeyError):
            state = 'Read failed'
        return dict(name=self.name, state=state, retained=len(self.rows), added=added,
                    pending=pending, skippedIds=self.gaps, resets=self.resets, evicted=self.evicted,
                    lastOk=self.last_ok, newest=self.rows[-1]['timestamp'] if self.rows else None)


channels = [Channel(label) for label in CHANNELS]


def windows():
    global cached, last
    with lock:
        if cached and time.monotonic()-last < 3:
            return cached
        start = time.monotonic()
        with ThreadPoolExecutor(max_workers=5) as pool:
            health = list(pool.map(lambda c:c.collect(), channels))
        last = time.monotonic()
        cached = dict(events=[row for c in channels for row in c.rows],
                      channels={h['name']:h['state'] for h in health},
                      health=health, duration=round((last-start)*1000),
                      collected=int(time.time()*1000))
        return cached


def background():
    while True:
        windows()
        time.sleep(5)
