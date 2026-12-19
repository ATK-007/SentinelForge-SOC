rule Suspicious_Registry_Modification {
    meta:
        description = "Detects suspicious registry modifications"
        severity = "medium"
        mitre_attck = "T1112"
    strings:
        $run = "Software\\Microsoft\\Windows\\CurrentVersion\\Run"
        $runonce = "Software\\Microsoft\\Windows\\CurrentVersion\\RunOnce"
        $policies = "Software\\Microsoft\\Windows\\CurrentVersion\\Policies"
    condition:
        any of ($run, $runonce, $policies)
}

rule Suspicious_Network_Connection {
    meta:
        description = "Detects suspicious network connections"
        severity = "medium"
        mitre_attck = "T1071"
    strings:
        $port_4444 = "4444"
        $port_3389 = "3389"
        $port_5900 = "5900"
        $port_22 = "22"
        $port_23 = "23"
    condition:
        any of ($port_4444, $port_3389, $port_5900, $port_22, $port_23)
}