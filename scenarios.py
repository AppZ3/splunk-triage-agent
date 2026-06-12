SCENARIOS = [
    {
        "name": "brute_force",
        "alert": "53 failed logins from 185.220.101.45 on host web-prod-01 in 4 minutes",
        "description": "High-frequency failed logins from a single external IP",
        "expected_severity": "High",
        "expected_category": "Brute Force",
        "output": "output/scenario1_brute_force.html"
    },
    {
        "name": "suspicious_process",
        "alert": "cmd.exe spawned by w3wp.exe on host web-prod-01",
        "description": "IIS worker process spawning a command shell -- webshell indicator",
        "expected_severity": "Critical",
        "expected_category": "Suspicious Process Execution",
        "output": "output/scenario2_process.html"
    },
    {
        "name": "data_exfil",
        "alert": "847MB outbound transfer to 45.33.32.156 from host db-server-02 at 02:14",
        "description": "Large overnight data transfer from a database server to an external IP",
        "expected_severity": "High",
        "expected_category": "Data Exfiltration",
        "output": "output/scenario3_exfil.html"
    }
]
