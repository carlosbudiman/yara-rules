rule PHP_GSocket_Webshell_Malware
{
    meta:
        description = "Detects PHP webshells and malware using GSocket or raw socket techniques to bypass firewalls"
        author = "Carlos Budiman"
        date = "2025-12-23"
        confidence = "high"
        category = "web-malware"
        threat_type = "webshell / backdoor / C2 tunneling"

    strings:
        /* === GSocket / raw socket indicators === */
        $gsocket1 = "gsocket" nocase
        $gsocket2 = "fsockopen(" nocase
        $gsocket3 = "stream_socket_client(" nocase
        $gsocket4 = "socket_create(" nocase
        $gsocket5 = "socket_connect(" nocase

        /* === Execution / backdoor helpers === */
        $exec1 = "eval(" nocase
        $exec2 = "base64_decode(" nocase
        $exec3 = "gzinflate(" nocase
        $exec4 = "shell_exec(" nocase
        $exec5 = "assert(" nocase

    condition:
        filesize < 5MB and
        (
            /* Strong signal: explicit gsocket usage */
            $gsocket1

            or

            /* Raw socket usage + execution capability */
            (
                2 of ($gsocket*) and
                1 of ($exec*)
            )
        )
}
