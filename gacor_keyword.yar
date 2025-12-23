rule Web_Gambling_Malware_EXACT_Keyword_Detection
{
    meta:
        description = "Detects online gambling / slot malware and SEO spam using weighted keyword matching"
        author = "Carlos Budiman"
        date = "2025-12-23"
        confidence = "medium-high"
        category = "web-malware"
        threat_type = "seo-spam / webshell-assisted malware"

    strings:
        /* =========================
           STRONG Gambling Indicators
           ========================= */
        $g_strong1 = "slot gacor" nocase
        $g_strong2 = "judi online" nocase
        $g_strong3 = "casino online" nocase
        $g_strong4 = "togel online" nocase
        $g_strong5 = "situs judi" nocase
        $g_strong6 = "rtp slot" nocase
        $g_strong7 = "slot maxwin" nocase
        $g_strong8 = "daftar judi" nocase
        $g_strong9 = "bandar slot" nocase
        $g_strong10 = "slot terpercaya" nocase
        $g_strong11 = "gacor" nocase
        $g_strong12 = "telegram" nocase


        /* =========================
           WEAK / SINGLE-WORD TERMS
           (Must be combined)
           ========================= */
        $g_weak1 = "maxwin" nocase
        $g_weak2 = "rtp" nocase
        $g_weak3 = "slot88" nocase
        $g_weak4 = "pragmatic" nocase
        $g_weak5 = "pgsoft" nocase
        $g_weak6 = "bet" nocase
        $g_weak7 = "jackpot" nocase
        $g_weak8 = "spin" nocase
        $g_weak9 = "bonus" nocase

        /* =========================
           SEO Spam Patterns
           ========================= */
        $seo1 = "<title>slot" nocase
        $seo2 = "<h1>slot" nocase
        $seo3 = "<meta name=\"description\"" nocase
        $seo4 = "bonus new member" nocase
        $seo5 = "daftar sekarang" nocase
        $seo6 = "link alternatif" nocase
        $seo7 = "login resmi" nocase

        /* =========================
           Obfuscation / Malware Hints
           ========================= */
        $obf1 = "base64_decode(" nocase
        $obf2 = "eval(" nocase
        $obf3 = "gzinflate(" nocase
        $obf4 = "str_rot13(" nocase
        $obf5 = "preg_replace(\"/e\"" nocase
        $obf6 = "assert(" nocase
        $obf7 = "shell_exec(" nocase
        $obf8 = "gzun" nocase
        $obf9 = "exec" nocase

    condition:
        filesize < 5MB and
        (
            /* Case 1: Very strong gambling signal */
            (1 of ($g_strong*) and (1 of ($seo*) or 1 of ($obf*)))

            or

            /* Case 2: Weak words but multiple signals */
            (
                2 of ($g_weak*) and
                (1 of ($seo*) or 1 of ($obf*))
            )

            or

            /* Case 3: Pure SEO spam pages */
            (
                2 of ($seo*) and
                1 of ($g_strong*, $g_weak*)
            )
        )
}


