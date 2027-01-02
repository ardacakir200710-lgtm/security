"""Olay türlerini MITRE ATT&CK teknikleriyle eşler."""

MITRE_BY_EVENT = {
    "BRUTE_FORCE": [("T1110", "Brute Force", "Credential Access")],
    "slow_brute_force": [("T1110", "Brute Force", "Credential Access")],
    "account_enumeration": [("T1087", "Account Discovery", "Discovery")],
    "failed_login": [("T1110", "Brute Force", "Credential Access")],
    "authentication_failure": [("T1110", "Brute Force", "Credential Access")],
    "invalid_user": [("T1087", "Account Discovery", "Discovery")],
    # Yalnızca ters DNS uyuşmazlığı + şüpheli SSH denemesi korelasyonu; tekil DNS uyarısı eşlenmez.
    "ssh_reconnaissance": [("T1595", "Active Scanning", "Reconnaissance")],
    "forbidden_access": [("T1083", "File and Directory Discovery", "Discovery")],
    "http_unauthorized": [("T1190", "Exploit Public-Facing Application", "Initial Access")],
    "http_internal_error": [("T1499", "Endpoint Denial of Service", "Impact")],
    "http_unavailable": [("T1499", "Endpoint Denial of Service", "Impact")],
    "process_crash": [("T1499", "Endpoint Denial of Service", "Impact")],
    "out_of_memory": [("T1499", "Endpoint Denial of Service", "Impact")],
    "windows_audit_failure": [("T1110", "Brute Force", "Credential Access")],
    "windows_access_denied": [("T1068", "Exploitation for Privilege Escalation", "Privilege Escalation")],
    "sudo_command": [("T1548", "Abuse Elevation Control Mechanism", "Privilege Escalation")],
    "hdfs_exception": [("T1499", "Endpoint Denial of Service", "Impact")],
    "block_deleted": [("T1485", "Data Destruction", "Impact")],
    "android_fatal": [("T1499", "Endpoint Denial of Service", "Impact")],
    "bgl_fatal": [("T1499", "Endpoint Denial of Service", "Impact")],
    "credential_attack": [("T1110", "Brute Force", "Credential Access")],
    "web_scanning": [("T1595", "Active Scanning", "Reconnaissance")],
    "web_exploit_attempt": [("T1190", "Exploit Public-Facing Application", "Initial Access")],
    "possible_command_and_control": [("T1071", "Application Layer Protocol", "Command and Control")],
    "possible_data_exfiltration": [("T1041", "Exfiltration Over C2 Channel", "Exfiltration")],
    "network_scan": [("T1046", "Network Service Discovery", "Discovery")],
    "http_flood": [("T1499", "Endpoint Denial of Service", "Impact")],
    "possible_ddos": [("T1499", "Endpoint Denial of Service", "Impact")],
    "possible_ransomware": [("T1486", "Data Encrypted for Impact", "Impact")],
}


def mitre_for_event(event):
    return [
        {"id": technique_id, "name": name, "tactic": tactic}
        for technique_id, name, tactic in MITRE_BY_EVENT.get(event, [])
    ]
