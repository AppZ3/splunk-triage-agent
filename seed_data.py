"""Load synthetic security events into Splunk via HEC (BOTSv3 fallback)."""
import json
import requests
import urllib3

import config

urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)

_BASE_TS = 1749686280  # 2026-06-12T08:58:00Z


def _brute_force_events():
    return [
        {
            "time": _BASE_TS + i,
            "host": "web-prod-01",
            "source": "WinEventLog:Security",
            "sourcetype": "WinEventLog:Security",
            "index": "main",
            "event": {
                "EventCode": 4625,
                "Account_Name": "administrator",
                "Source_Network_Address": "185.220.101.45",
                "Logon_Type": "3",
                "Failure_Reason": "Unknown user name or bad password",
                "_time": f"2026-06-12T08:58:{i % 60:02d}Z"
            }
        }
        for i in range(53)
    ]


def _process_events():
    return [
        {
            "time": _BASE_TS + 120,
            "host": "web-prod-01",
            "source": "XmlWinEventLog:Microsoft-Windows-Sysmon/Operational",
            "sourcetype": "XmlWinEventLog:Sysmon",
            "index": "main",
            "event": {
                "EventCode": 1,
                "ParentImage": "C:\\Windows\\System32\\inetsrv\\w3wp.exe",
                "Image": "C:\\Windows\\System32\\cmd.exe",
                "CommandLine": "cmd.exe /c whoami",
                "User": "IIS APPPOOL\\DefaultAppPool",
                "_time": "2026-06-12T09:00:00Z"
            }
        }
    ]


def _exfil_events():
    return [
        {
            "time": _BASE_TS - 3640,
            "host": "db-server-02",
            "source": "stream:tcp",
            "sourcetype": "stream:tcp",
            "index": "main",
            "event": {
                "src_ip": "10.0.1.50",
                "dest_ip": "45.33.32.156",
                "bytes_out": 888999936,
                "dest_port": 443,
                "transport": "tcp",
                "_time": "2026-06-12T02:14:00Z"
            }
        }
    ]


def seed():
    url = config.SPLUNK_HEC_URL
    headers = {
        "Authorization": f"Splunk {config.SPLUNK_HEC_TOKEN}",
        "Content-Type": "application/json"
    }
    events = _brute_force_events() + _process_events() + _exfil_events()
    ok = 0
    for ev in events:
        resp = requests.post(url, headers=headers, json=ev, verify=False, timeout=10)
        if resp.status_code == 200:
            ok += 1
        else:
            print(f"HEC {resp.status_code}: {resp.text[:80]}")
    print(f"Seeded {ok}/{len(events)} events")


if __name__ == "__main__":
    seed()
