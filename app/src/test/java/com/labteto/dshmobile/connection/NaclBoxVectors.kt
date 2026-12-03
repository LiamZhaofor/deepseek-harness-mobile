package com.labteto.dshmobile.connection

/**
 * Reference values for [NaclBoxTest], made with libsodium (PyNaCl `Box`, `crypto_scalarmult`) so the
 * Kotlin implementation is checked against NaCl itself rather than against its own output. The RFC
 * values are RFC 7748 section 6.1. Sealed values are base64 of `nonce || tag || ciphertext`, the
 * layout the Cloudflare login transfer sends.
 */
internal object NaclBoxVectors {
    const val RECIPIENT_SECRET: String = "0102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f20"
    const val RECIPIENT_PUBLIC: String = "07a37cbc142093c8b755dc1b10e86cb426374ad16aa853ed0bdfc0b2b86d1c7c"
    const val RECIPIENT_PUBLIC_B64URL: String = "B6N8vBQgk8i3VdwbEOhstCY3StFqqFPtC9_AsrhtHHw="
    const val SENDER_SECRET: String = "030a11181f262d343b424950575e656c737a81888f969da4abb2b9c0c7ced5dc"
    const val SENDER_PUBLIC: String = "bb50ff9e82a574cfbf820e97f60fb9c143ec7415cf514f8cfd98eff59e059614"
    const val SENDER_PUBLIC_B64URL: String = "u1D_noKldM-_gg6X9g-5wUPsdBXPUU-M_Zjv9Z4FlhQ="
    const val SHARED: String = "faee120efa074609701e39e9d8566986cf331559c01b0295df27281c8f061c5e"
    const val NONCE: String = "05121f2c394653606d7a8794a1aebbc8d5e2effc09162330"
    const val APP_TOKEN: String = "eyJhbGciOiJSUzI1NiJ9.eyJleHAiOjQxMDI0NDQ4MDB9.c2ln"
    const val PAYLOAD: String = "{\"app_token\":\"eyJhbGciOiJSUzI1NiJ9.eyJleHAiOjQxMDI0NDQ4MDB9.c2ln\",\"org_token\":\"org.jwt.value\"}"
    const val PAYLOAD_SEALED_B64: String = "BRIfLDlGU2BteoeUoa67yNXi7/wJFiMwJYAa0jJPPh5g0bzsgTlOugtF3UG+i7Hpf3div7kbUfqkkXENCXqZRjLpUV4LgBYz6sXymNbBSnh/iXsSksxltF/4VuoALUmVir5kKv1YHfR0stzm4LKoFOvkRXmBnDojHEqrN64b2SW8zNgNqac="
    const val SHORT_PLAIN: String = "6869"
    const val SHORT_SEALED_B64: String = "BRIfLDlGU2BteoeUoa67yNXi7/wJFiMwOU8UP95HDHShHZGBmkN6CBgO"
    const val LONG_PLAIN: String = "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f202122232425262728292a2b2c2d2e2f303132333435363738393a3b3c3d3e3f404142434445464748494a4b4c4d4e4f505152535455565758595a5b5c5d5e5f606162636465666768696a6b6c6d6e6f707172737475767778797a7b7c7d7e7f808182838485868788898a8b8c8d8e8f909192939495969798999a9b9c9d9e9fa0a1a2a3a4a5a6a7a8a9aaabacadaeafb0b1b2b3b4b5b6b7b8b9babbbcbdbebfc0c1c2c3c4c5c6c7"
    const val LONG_SEALED_B64: String = "BRIfLDlGU2BteoeUoa67yNXi7/wJFiMwWSaul/QeQKtbjGTEMUSt0HBmvjLK0cOBHBsGlo80Ooz+6AFZfgbAOGCjHj9erEZFgN3+3ouuADof4Th21LAz1iuAVJdwSUvv9sVnP6JXT6UW37zK1pCxJ8zGalzv61YDPnzXDo06oQSF+fcz14cKrfuDjubcZgDqiAgKGmANVMwGRsOkJY7uQ4BmsmxQzYprGqJrlB+sUcyrVPZEIlKTaPk79fejHm8G0LrjguV/O+eddrjEJUfwqlvKP6DNNW6IAFCYr19TkIGIW1cYmo2EsaVWK/AU6h4M"
    const val RFC_A_SECRET: String = "77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a"
    const val RFC_A_PUBLIC: String = "8520f0098930a754748b7ddcb43ef75a0dbf3a0d26381af4eba4a98eaa9b4e6a"
    const val RFC_B_SECRET: String = "5dab087e624a8a4b79e17f8b83800ee66f3bb1292618b6fd1c2f8b27ff88e0eb"
    const val RFC_B_PUBLIC: String = "de9edb7d7b7dc1b4d35b61c2ece435373f8343c85b78674dadfc7e146f882b4f"
    const val RFC_SHARED: String = "4a5d9d5ba4ce2de1728e3bf480350f25e07e21c947d19e3376f09b3c1e161742"
}
