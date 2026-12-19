rule Suspicious_File_Download {
    meta:
        description = "Detects suspicious file download patterns"
        severity = "high"
        mitre_attck = "T1105"
    strings:
        $url = "http://"
        $http = "http://"
        $download = "DownloadString"
        $webclient = "WebClient"
        $invoke_web = "Invoke-WebRequest"
        $invoke_rest = "Invoke-RestMethod"
    condition:
        any of ($download, $webclient, $invoke_web, $invoke_rest)
}

rule Suspicious_Phishing_Attachment {
    meta:
        description = "Detects suspicious email attachments"
        severity = "high"
        mitre_attck = "T1566"
    strings:
        $exe = ".exe"
        $scr = ".scr"
        $bat = ".bat"
        $cmd = ".cmd"
        $ps1 = ".ps1"
        $vbs = ".vbs"
        $js = ".js"
        $jar = ".jar"
    condition:
        any of ($exe, $scr, $bat, $cmd, $ps1, $vbs, $js, $jar)