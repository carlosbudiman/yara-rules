rule PHP_Webshell_WP_OJS_Obfuscated_Family
{
    meta:
        author = "Carlos Budiman"
        description = "Detects obfuscated PHP webshells used in WP/OJS compromises (wp-time/wp-audio family)"
        malware_family = "PHP Obfuscated Webshell"
        confidence = "high"
        false_positive_risk = "low"
        date = "2025-12-23"

    strings:
        /* PHP execution primitives */
        $eval       = "eval(" nocase
        $assert     = "assert(" nocase
        $preg_eval  = "preg_replace(\"/.*/e\"" nocase

        /* Decoding & transformation */
        $b64        = "base64_decode" nocase
        $gzinflate  = "gzinflate" nocase
        $gzuncomp   = "gzuncompress" nocase
        $rot13      = "str_rot13" nocase
        $strrev     = "strrev" nocase
        $gzuncomp   = "gzun" nocase

        /* Stealth & suppression */
        $err1 = "error_reporting(0)" nocase
        $err2 = "ini_set('display_errors'" nocase
        $err3 = "ini_set(\"log_errors\"" nocase

        /* Command execution (not always used but common) */
        $cmd1 = "system(" nocase
        $cmd2 = "shell_exec(" nocase
        $cmd3 = "passthru(" nocase
        $cmd4 = "exec(" nocase

        /* Backdoor request handling */
        $req1 = "$_POST" nocase
        $req2 = "$_GET" nocase
        $req3 = "$_REQUEST" nocase

        /* Encoded payload blobs (seen in all samples, size varies) */
        $b64_blob_small = /[A-Za-z0-9+\/]{80,}={0,2}/
        $b64_blob_large = /[A-Za-z0-9+\/]{200,}={0,2}/

        /* PHP open tag */
        $php = "<?php"

    condition:
        $php and
        (
            /* Variant 1: classic eval + decoder chain */
            (
                $eval and
                $b64 and
                1 of ($gzinflate, $gzuncomp, $rot13, $strrev) and
                1 of ($b64_blob_small, $b64_blob_large)
            )

            or

            /* Variant 2: silent loader + external command execution */
            (
                1 of ($err*) and
                $b64 and
                1 of ($req*) and
                1 of ($cmd*)
            )

            or

            /* Variant 3: loader-only backdoor (no system(), payload in eval) */
            (
                1 of ($err*) and
                $eval and
                1 of ($req*) and
                $b64_blob_small
            )

            or

            /* Variant 4: assert/preg_replace execution style */
            (
                1 of ($assert, $preg_eval) and
                $b64
            )
        )
}
