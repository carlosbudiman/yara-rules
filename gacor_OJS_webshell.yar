rule PHP_WP_OJS_Malware_Loader_Family
{
    meta:
        author = "Carlos Budiman"
        description = "Detects PHP malware loaders embedded in WordPress/OJS files using large base64 payload execution"
        malware_family = "WP/OJS PHP Loader"
        confidence = "very high"
        false_positive_risk = "very low"
        date = "2025-12-23"

    strings:
        /* PHP context */
        $php = "<?php"

        /* Execution primitives (direct or indirect) */
        $eval      = "eval(" nocase
        $assert    = "assert(" nocase
        $create    = "create_function" nocase

        /* Decoder */
        $b64       = "base64_decode" nocase
       


        /* Large embedded payloads */
        $b64_inline_big =
            /base64_decode\s*\(\s*\"[A-Za-z0-9+\/]{400,}={0,2}\"\s*\)/

        /* Variable-based execution */
        $eval_var =
            /eval\s*\(\s*base64_decode\s*\(\s*\$[a-zA-Z0-9_]+\s*\)\s*\)/

        /* String fragmentation (common across wp-time / wp-audio / bongkar) */
        $concat = "\".\""

        /* Legitimate camouflage */

    condition:
        $php and
        (
            /* Case 1: Inline base64 loader */
            (
                $b64_inline_big and
                ( $eval or $assert or $create )
            )

            or

            /* Case 2: Variable-based loader */
            (
                $eval_var and
                $b64
            )

            or

            /* Case 3: Fragmented execution + payload */
            (
                $concat and
                $b64_inline_big
            )
        )
}
