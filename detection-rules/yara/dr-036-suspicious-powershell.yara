rule Suspicious_PowerShell_EncodedCommand {
    meta:
        description = "Detects encoded PowerShell commands"
        severity = "high"
        mitre_attck = "T1059.001"
    strings:
        $encoded = "-EncodedCommand"
        $enc = "-enc"
        $iex = "IEX("
        $invoke_expression = "Invoke-Expression"
        $download_string = "DownloadString"
    condition:
        any of ($encoded, $enc, $iex, $invoke_expression, $download_string)
}

rule Suspicious_PowerShell_Bypass {
    meta:
        description = "Detects PowerShell execution policy bypass"
        severity = "high"
        mitre_attck = "T1059.001"
    strings:
        $bypass = "ExecutionPolicy Bypass"
        $unrestricted = "ExecutionPolicy Unrestricted"
        $hidden = "WindowStyle Hidden"
        $noh = "-noh"
    condition:
        any of ($bypass, $unrestricted, $hidden, $noh)
}