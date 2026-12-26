"""Shared cryptographic normalization primitives for wire, CBOM, and correlation pipelines."""

from __future__ import annotations

import base64
import binascii
import hashlib
import re
from typing import Any

BLOCKING_MIDDLEBOX_VERDICTS: frozenset[str] = frozenset(
    {
        "middlebox_mtu_intolerance",
        "pqc_codepoint_intolerance",
        "downgrade_detected",
        "pqc_rejected_tls_alert",
    }
)

ALLOWED_MIDDLEBOX_VERDICTS: frozenset[str] = frozenset(
    {
        "none",
        "middlebox_mtu_intolerance",
        "pqc_codepoint_intolerance",
        "downgrade_detected",
        "pqc_rejected_tls_alert",
        "inconclusive",
        "unknown_interference",
    }
)

# Closed positive allowlist of standard IANA / RFC / OpenSSH / Go x/crypto/ssh
# algorithm identifiers (KEX, host-key/cert/sig, cipher, MAC, compression, and
# RFC 8308 / OpenSSH KEX signaling tokens).
KNOWN_SSH_ALGOS: frozenset[str] = frozenset(
    {
        # KEX (PQC / Hybrid / Classical / Legacy / Signaling)
        "mlkem1024nistp384-sha384",
        "mlkem768x25519-sha256",
        "mlkem768nistp256-sha256",
        "sntrup761x25519-sha512",
        "sntrup761x25519-sha512@openssh.com",
        "curve25519-sha256",
        "curve25519-sha256@libssh.org",
        "curve448-sha512",
        "ecdh-sha2-nistp256",
        "ecdh-sha2-nistp384",
        "ecdh-sha2-nistp521",
        "diffie-hellman-group1-sha1",
        "diffie-hellman-group14-sha1",
        "diffie-hellman-group14-sha256",
        "diffie-hellman-group15-sha512",
        "diffie-hellman-group16-sha512",
        "diffie-hellman-group17-sha512",
        "diffie-hellman-group18-sha512",
        "diffie-hellman-group-exchange-sha1",
        "diffie-hellman-group-exchange-sha256",
        "ext-info-c",
        "ext-info-s",
        "kex-strict-c-v00@openssh.com",
        "kex-strict-s-v00@openssh.com",
        # Host keys, certificates, and signature algorithms
        "ssh-mldsa-87",
        "ssh-mldsa-65",
        "ssh-mldsa-44",
        "ssh-mldsa-87-cert-v01@golang.org",
        "ssh-mldsa-65-cert-v01@golang.org",
        "ssh-mldsa-44-cert-v01@golang.org",
        "ssh-mldsa44-ed25519",
        "ssh-mldsa44-ed25519-cert",
        "ssh-mldsa87-p384",
        "ssh-ed25519",
        "ssh-ed25519-cert-v01@openssh.com",
        "ssh-ed448",
        "sk-ssh-ed25519@openssh.com",
        "sk-ssh-ed25519-cert-v01@openssh.com",
        "ecdsa-sha2-nistp256",
        "ecdsa-sha2-nistp256-cert-v01@openssh.com",
        "ecdsa-sha2-nistp384",
        "ecdsa-sha2-nistp384-cert-v01@openssh.com",
        "ecdsa-sha2-nistp521",
        "ecdsa-sha2-nistp521-cert-v01@openssh.com",
        "sk-ecdsa-sha2-nistp256@openssh.com",
        "sk-ecdsa-sha2-nistp256-cert-v01@openssh.com",
        "webauthn-sk-ecdsa-sha2-nistp256@openssh.com",
        "rsa-sha2-256",
        "rsa-sha2-256-cert-v01@openssh.com",
        "rsa-sha2-512",
        "rsa-sha2-512-cert-v01@openssh.com",
        "ssh-rsa",
        "ssh-rsa-cert-v01@openssh.com",
        "ssh-dss",
        "ssh-dss-cert-v01@openssh.com",
        "ssh-rsa+rsa-sha2-256",
        "ssh-rsa+rsa-sha2-512",
        "ssh-rsa+ssh-rsa",
        # Symmetric ciphers
        "AEAD_AES_128_GCM",
        "AEAD_AES_256_GCM",
        "aes128-gcm@openssh.com",
        "aes256-gcm@openssh.com",
        "chacha20-poly1305@openssh.com",
        "aes128-ctr",
        "aes192-ctr",
        "aes256-ctr",
        "aes128-cbc",
        "aes192-cbc",
        "aes256-cbc",
        "3des-cbc",
        "3des-ctr",
        "blowfish-cbc",
        "cast128-cbc",
        "twofish128-cbc",
        "twofish192-cbc",
        "twofish256-cbc",
        "twofish-cbc",
        "twofish128-ctr",
        "twofish192-ctr",
        "twofish256-ctr",
        "arcfour",
        "arcfour128",
        "arcfour256",
        "none",
        # MACs
        "hmac-sha2-512",
        "hmac-sha2-512-etm@openssh.com",
        "hmac-sha2-384",
        "hmac-sha2-384-etm@openssh.com",
        "hmac-sha2-256",
        "hmac-sha2-256-etm@openssh.com",
        "hmac-sha1",
        "hmac-sha1-96",
        "hmac-sha1-etm@openssh.com",
        "hmac-sha1-96-etm@openssh.com",
        "hmac-md5",
        "hmac-md5-96",
        "hmac-md5-etm@openssh.com",
        "hmac-md5-96-etm@openssh.com",
        "umac-64@openssh.com",
        "umac-64-etm@openssh.com",
        "umac-128@openssh.com",
        "umac-128-etm@openssh.com",
        "hmac-ripemd160",
        "hmac-ripemd160@openssh.com",
        "hmac-ripemd160-etm@openssh.com",
        # Compression
        "zlib",
        "zlib@openssh.com",
    }
)

KNOWN_SSH_AT_ALGOS: frozenset[str] = frozenset(
    algo for algo in KNOWN_SSH_ALGOS if "@" in algo
)

KNOWN_TLS_VERSIONS: frozenset[str] = frozenset(
    {
        "SSL 3.0",
        "TLS 1.0",
        "TLS 1.1",
        "TLS 1.2",
        "TLS 1.3",
    }
)

# Closed positive allowlist of standard TLS classical + PQC/hybrid KEX group
# and key-exchange identifiers used by Go crypto/tls, OpenSSL, and CycloneDX CBOMs.
KNOWN_TLS_KEX_GROUPS: frozenset[str] = frozenset(
    {
        # Classical ECDH curves / NamedGroups
        "X25519",
        "X448",
        "x25519",
        "x448",
        "Curve25519",
        "Curve448",
        "CurveP256",
        "CurveP384",
        "CurveP521",
        "P-256",
        "P-384",
        "P-521",
        "P256",
        "P384",
        "P521",
        "secp256r1",
        "secp384r1",
        "secp521r1",
        "prime256v1",
        "brainpoolP256r1",
        "brainpoolP384r1",
        "brainpoolP512r1",
        # PQC and Hybrid TLS NamedGroups
        "X25519MLKEM768",
        "SecP256r1MLKEM768",
        "SecP384r1MLKEM1024",
        "MLKEM512",
        "MLKEM768",
        "MLKEM1024",
        "ML-KEM-512",
        "ML-KEM-768",
        "ML-KEM-1024",
        "X25519Kyber768Draft00",
        "SecP256r1Kyber768Draft00",
        "X25519Kyber512Draft00",
        "Kyber512",
        "Kyber768",
        "Kyber1024",
        # RFC 7919 FFDHE NamedGroups
        "ffdhe2048",
        "ffdhe3072",
        "ffdhe4096",
        "ffdhe6144",
        "ffdhe8192",
        "FFDHE2048",
        "FFDHE3072",
        "FFDHE4096",
        "FFDHE6144",
        "FFDHE8192",
        # Classical TLS key-exchange mechanisms
        "RSA",
        "DH",
        "DHE",
        "ECDHE",
        "ECDHE-RSA",
        "ECDHE-ECDSA",
        "DHE-RSA",
        "PSK",
        "ECDHE-PSK",
        "DHE-PSK",
        # Neutral / absent sentinels
        "unknown",
        "Unknown",
        "UNKNOWN",
        "none",
        "NONE",
    }
)

KNOWN_TLS_CIPHERS: frozenset[str] = frozenset(
    {
        # TLS 1.3 (RFC 8446)
        "TLS_AES_128_GCM_SHA256",
        "TLS_AES_256_GCM_SHA384",
        "TLS_CHACHA20_POLY1305_SHA256",
        "TLS_AES_128_CCM_SHA256",
        "TLS_AES_128_CCM_8_SHA256",
        # TLS 1.0 - 1.2 IANA / Go crypto/tls / OpenSSL standard names
        "TLS_DHE_DSS_WITH_3DES_EDE_CBC_SHA",
        "TLS_DHE_DSS_WITH_AES_128_CBC_SHA",
        "TLS_DHE_DSS_WITH_AES_128_CBC_SHA256",
        "TLS_DHE_DSS_WITH_AES_128_GCM_SHA256",
        "TLS_DHE_DSS_WITH_AES_256_CBC_SHA",
        "TLS_DHE_DSS_WITH_AES_256_CBC_SHA256",
        "TLS_DHE_DSS_WITH_AES_256_GCM_SHA384",
        "TLS_DHE_DSS_WITH_ARIA_128_GCM_SHA256",
        "TLS_DHE_DSS_WITH_ARIA_256_GCM_SHA384",
        "TLS_DHE_DSS_WITH_CAMELLIA_128_CBC_SHA",
        "TLS_DHE_DSS_WITH_CAMELLIA_128_CBC_SHA256",
        "TLS_DHE_DSS_WITH_CAMELLIA_256_CBC_SHA",
        "TLS_DHE_DSS_WITH_CAMELLIA_256_CBC_SHA256",
        "TLS_DHE_PSK_WITH_AES_128_CBC_SHA",
        "TLS_DHE_PSK_WITH_AES_128_CBC_SHA256",
        "TLS_DHE_PSK_WITH_AES_128_CCM",
        "TLS_DHE_PSK_WITH_AES_128_GCM_SHA256",
        "TLS_DHE_PSK_WITH_AES_256_CBC_SHA",
        "TLS_DHE_PSK_WITH_AES_256_CBC_SHA384",
        "TLS_DHE_PSK_WITH_AES_256_CCM",
        "TLS_DHE_PSK_WITH_AES_256_GCM_SHA384",
        "TLS_DHE_PSK_WITH_ARIA_128_GCM_SHA256",
        "TLS_DHE_PSK_WITH_ARIA_256_GCM_SHA384",
        "TLS_DHE_PSK_WITH_CAMELLIA_128_CBC_SHA256",
        "TLS_DHE_PSK_WITH_CAMELLIA_256_CBC_SHA384",
        "TLS_DHE_PSK_WITH_CHACHA20_POLY1305_SHA256",
        "TLS_DHE_PSK_WITH_NULL_SHA",
        "TLS_DHE_PSK_WITH_NULL_SHA256",
        "TLS_DHE_PSK_WITH_NULL_SHA384",
        "TLS_DHE_RSA_WITH_3DES_EDE_CBC_SHA",
        "TLS_DHE_RSA_WITH_AES_128_CBC_SHA",
        "TLS_DHE_RSA_WITH_AES_128_CBC_SHA256",
        "TLS_DHE_RSA_WITH_AES_128_CCM",
        "TLS_DHE_RSA_WITH_AES_128_CCM_8",
        "TLS_DHE_RSA_WITH_AES_128_GCM_SHA256",
        "TLS_DHE_RSA_WITH_AES_256_CBC_SHA",
        "TLS_DHE_RSA_WITH_AES_256_CBC_SHA256",
        "TLS_DHE_RSA_WITH_AES_256_CCM",
        "TLS_DHE_RSA_WITH_AES_256_CCM_8",
        "TLS_DHE_RSA_WITH_AES_256_GCM_SHA384",
        "TLS_DHE_RSA_WITH_ARIA_128_GCM_SHA256",
        "TLS_DHE_RSA_WITH_ARIA_256_GCM_SHA384",
        "TLS_DHE_RSA_WITH_CAMELLIA_128_CBC_SHA",
        "TLS_DHE_RSA_WITH_CAMELLIA_128_CBC_SHA256",
        "TLS_DHE_RSA_WITH_CAMELLIA_256_CBC_SHA",
        "TLS_DHE_RSA_WITH_CAMELLIA_256_CBC_SHA256",
        "TLS_DHE_RSA_WITH_CHACHA20_POLY1305",
        "TLS_DHE_RSA_WITH_CHACHA20_POLY1305_SHA256",
        "TLS_DHE_RSA_WITH_DES_CBC_SHA",
        "TLS_DH_anon_WITH_AES_128_CBC_SHA",
        "TLS_DH_anon_WITH_AES_128_CBC_SHA256",
        "TLS_DH_anon_WITH_AES_128_GCM_SHA256",
        "TLS_DH_anon_WITH_AES_256_CBC_SHA",
        "TLS_DH_anon_WITH_AES_256_CBC_SHA256",
        "TLS_DH_anon_WITH_AES_256_GCM_SHA384",
        "TLS_DH_anon_WITH_CAMELLIA_128_CBC_SHA",
        "TLS_DH_anon_WITH_CAMELLIA_128_CBC_SHA256",
        "TLS_DH_anon_WITH_CAMELLIA_256_CBC_SHA",
        "TLS_DH_anon_WITH_CAMELLIA_256_CBC_SHA256",
        "TLS_ECDHE_ECDSA_WITH_3DES_EDE_CBC_SHA",
        "TLS_ECDHE_ECDSA_WITH_AES_128_CBC_SHA",
        "TLS_ECDHE_ECDSA_WITH_AES_128_CBC_SHA256",
        "TLS_ECDHE_ECDSA_WITH_AES_128_CCM",
        "TLS_ECDHE_ECDSA_WITH_AES_128_CCM_8",
        "TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256",
        "TLS_ECDHE_ECDSA_WITH_AES_256_CBC_SHA",
        "TLS_ECDHE_ECDSA_WITH_AES_256_CBC_SHA384",
        "TLS_ECDHE_ECDSA_WITH_AES_256_CCM",
        "TLS_ECDHE_ECDSA_WITH_AES_256_CCM_8",
        "TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384",
        "TLS_ECDHE_ECDSA_WITH_ARIA_128_GCM_SHA256",
        "TLS_ECDHE_ECDSA_WITH_ARIA_256_GCM_SHA384",
        "TLS_ECDHE_ECDSA_WITH_CAMELLIA_128_CBC_SHA256",
        "TLS_ECDHE_ECDSA_WITH_CAMELLIA_256_CBC_SHA384",
        "TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305",
        "TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256",
        "TLS_ECDHE_ECDSA_WITH_NULL_SHA",
        "TLS_ECDHE_ECDSA_WITH_RC4_128_SHA",
        "TLS_ECDHE_PSK_WITH_AES_128_CBC_SHA",
        "TLS_ECDHE_PSK_WITH_AES_128_CBC_SHA256",
        "TLS_ECDHE_PSK_WITH_AES_256_CBC_SHA",
        "TLS_ECDHE_PSK_WITH_AES_256_CBC_SHA384",
        "TLS_ECDHE_PSK_WITH_CAMELLIA_128_CBC_SHA256",
        "TLS_ECDHE_PSK_WITH_CAMELLIA_256_CBC_SHA384",
        "TLS_ECDHE_PSK_WITH_CHACHA20_POLY1305_SHA256",
        "TLS_ECDHE_PSK_WITH_NULL_SHA",
        "TLS_ECDHE_PSK_WITH_NULL_SHA256",
        "TLS_ECDHE_PSK_WITH_NULL_SHA384",
        "TLS_ECDHE_RSA_WITH_3DES_EDE_CBC_SHA",
        "TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA",
        "TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA256",
        "TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256",
        "TLS_ECDHE_RSA_WITH_AES_256_CBC_SHA",
        "TLS_ECDHE_RSA_WITH_AES_256_CBC_SHA384",
        "TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384",
        "TLS_ECDHE_RSA_WITH_ARIA_128_GCM_SHA256",
        "TLS_ECDHE_RSA_WITH_ARIA_256_GCM_SHA384",
        "TLS_ECDHE_RSA_WITH_CAMELLIA_128_CBC_SHA256",
        "TLS_ECDHE_RSA_WITH_CAMELLIA_256_CBC_SHA384",
        "TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305",
        "TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256",
        "TLS_ECDHE_RSA_WITH_NULL_SHA",
        "TLS_ECDHE_RSA_WITH_RC4_128_SHA",
        "TLS_ECDH_anon_WITH_AES_128_CBC_SHA",
        "TLS_ECDH_anon_WITH_AES_256_CBC_SHA",
        "TLS_ECDH_anon_WITH_NULL_SHA",
        "TLS_PSK_DHE_WITH_AES_128_CCM_8",
        "TLS_PSK_DHE_WITH_AES_256_CCM_8",
        "TLS_PSK_WITH_AES_128_CBC_SHA",
        "TLS_PSK_WITH_AES_128_CBC_SHA256",
        "TLS_PSK_WITH_AES_128_CCM",
        "TLS_PSK_WITH_AES_128_CCM_8",
        "TLS_PSK_WITH_AES_128_GCM_SHA256",
        "TLS_PSK_WITH_AES_256_CBC_SHA",
        "TLS_PSK_WITH_AES_256_CBC_SHA384",
        "TLS_PSK_WITH_AES_256_CCM",
        "TLS_PSK_WITH_AES_256_CCM_8",
        "TLS_PSK_WITH_AES_256_GCM_SHA384",
        "TLS_PSK_WITH_ARIA_128_GCM_SHA256",
        "TLS_PSK_WITH_ARIA_256_GCM_SHA384",
        "TLS_PSK_WITH_CAMELLIA_128_CBC_SHA256",
        "TLS_PSK_WITH_CAMELLIA_256_CBC_SHA384",
        "TLS_PSK_WITH_CHACHA20_POLY1305_SHA256",
        "TLS_PSK_WITH_NULL_SHA",
        "TLS_PSK_WITH_NULL_SHA256",
        "TLS_PSK_WITH_NULL_SHA384",
        "TLS_RSA_PSK_WITH_AES_128_CBC_SHA",
        "TLS_RSA_PSK_WITH_AES_128_CBC_SHA256",
        "TLS_RSA_PSK_WITH_AES_128_GCM_SHA256",
        "TLS_RSA_PSK_WITH_AES_256_CBC_SHA",
        "TLS_RSA_PSK_WITH_AES_256_CBC_SHA384",
        "TLS_RSA_PSK_WITH_AES_256_GCM_SHA384",
        "TLS_RSA_PSK_WITH_ARIA_128_GCM_SHA256",
        "TLS_RSA_PSK_WITH_ARIA_256_GCM_SHA384",
        "TLS_RSA_PSK_WITH_CAMELLIA_128_CBC_SHA256",
        "TLS_RSA_PSK_WITH_CAMELLIA_256_CBC_SHA384",
        "TLS_RSA_PSK_WITH_CHACHA20_POLY1305_SHA256",
        "TLS_RSA_PSK_WITH_NULL_SHA",
        "TLS_RSA_PSK_WITH_NULL_SHA256",
        "TLS_RSA_PSK_WITH_NULL_SHA384",
        "TLS_RSA_WITH_3DES_EDE_CBC_SHA",
        "TLS_RSA_WITH_AES_128_CBC_SHA",
        "TLS_RSA_WITH_AES_128_CBC_SHA256",
        "TLS_RSA_WITH_AES_128_CCM",
        "TLS_RSA_WITH_AES_128_CCM_8",
        "TLS_RSA_WITH_AES_128_GCM_SHA256",
        "TLS_RSA_WITH_AES_256_CBC_SHA",
        "TLS_RSA_WITH_AES_256_CBC_SHA256",
        "TLS_RSA_WITH_AES_256_CCM",
        "TLS_RSA_WITH_AES_256_CCM_8",
        "TLS_RSA_WITH_AES_256_GCM_SHA384",
        "TLS_RSA_WITH_ARIA_128_GCM_SHA256",
        "TLS_RSA_WITH_ARIA_256_GCM_SHA384",
        "TLS_RSA_WITH_CAMELLIA_128_CBC_SHA",
        "TLS_RSA_WITH_CAMELLIA_128_CBC_SHA256",
        "TLS_RSA_WITH_CAMELLIA_256_CBC_SHA",
        "TLS_RSA_WITH_CAMELLIA_256_CBC_SHA256",
        "TLS_RSA_WITH_DES_CBC_SHA",
        "TLS_RSA_WITH_IDEA_CBC_SHA",
        "TLS_RSA_WITH_NULL_MD5",
        "TLS_RSA_WITH_NULL_SHA",
        "TLS_RSA_WITH_NULL_SHA256",
        "TLS_RSA_WITH_RC4_128_MD5",
        "TLS_RSA_WITH_RC4_128_SHA",
        "TLS_RSA_WITH_SEED_CBC_SHA",
        "TLS_SRP_SHA_DSS_WITH_AES_128_CBC_SHA",
        "TLS_SRP_SHA_DSS_WITH_AES_256_CBC_SHA",
        "TLS_SRP_SHA_RSA_WITH_AES_128_CBC_SHA",
        "TLS_SRP_SHA_RSA_WITH_AES_256_CBC_SHA",
        "TLS_SRP_SHA_WITH_AES_128_CBC_SHA",
        "TLS_SRP_SHA_WITH_AES_256_CBC_SHA",
    }
)

KNOWN_CERT_PK_ALGOS: frozenset[str] = frozenset(
    {
        "RSA",
        "ECDSA",
        "Ed25519",
        "Ed448",
        "DSA",
        "X25519",
        "X448",
        "DH",
        "ML-DSA",
        "ML-DSA-44",
        "ML-DSA-65",
        "ML-DSA-87",
        "ML-KEM-512",
        "ML-KEM-768",
        "ML-KEM-1024",
        "SLH-DSA",
        "SLH-DSA-SHA2-128s",
        "SLH-DSA-SHA2-128f",
        "SLH-DSA-SHA2-192s",
        "SLH-DSA-SHA2-192f",
        "SLH-DSA-SHA2-256s",
        "SLH-DSA-SHA2-256f",
        "SLH-DSA-SHAKE-128s",
        "SLH-DSA-SHAKE-128f",
        "SLH-DSA-SHAKE-192s",
        "SLH-DSA-SHAKE-192f",
        "SLH-DSA-SHAKE-256s",
        "SLH-DSA-SHAKE-256f",
        "UnknownPublicKeyAlgorithm",
        "Unknown",
        "unknown",
    }
)

KNOWN_CERT_SIG_ALGOS: frozenset[str] = frozenset(
    {
        "MD2WithRSA",
        "MD5WithRSA",
        "SHA1WithRSA",
        "SHA-1WithRSA",
        "SHA256WithRSA",
        "SHA384WithRSA",
        "SHA512WithRSA",
        "SHA256WithRSAPSS",
        "SHA384WithRSAPSS",
        "SHA512WithRSAPSS",
        "DSAWithSHA1",
        "DSAWithSHA256",
        "ECDSAWithSHA1",
        "ECDSAWithSHA256",
        "ECDSAWithSHA384",
        "ECDSAWithSHA512",
        "PureEd25519",
        "Ed25519",
        "Ed448",
        "MD2-RSA",
        "MD5-RSA",
        "SHA1-RSA",
        "SHA256-RSA",
        "SHA384-RSA",
        "SHA512-RSA",
        "SHA256-RSAPSS",
        "SHA384-RSAPSS",
        "SHA512-RSAPSS",
        "DSA-SHA1",
        "DSA-SHA256",
        "ECDSA-SHA1",
        "ECDSA-SHA-1",
        "ECDSA-SHA256",
        "ECDSA-SHA384",
        "ECDSA-SHA512",
        "ML-DSA-44",
        "ML-DSA-65",
        "ML-DSA-87",
        "MLDSA44",
        "MLDSA65",
        "MLDSA87",
        "SLH-DSA",
        "SLH-DSA-SHA2-128s",
        "SLH-DSA-SHA2-128f",
        "SLH-DSA-SHA2-192s",
        "SLH-DSA-SHA2-192f",
        "SLH-DSA-SHA2-256s",
        "SLH-DSA-SHA2-256f",
        "SLH-DSA-SHAKE-128s",
        "SLH-DSA-SHAKE-128f",
        "SLH-DSA-SHAKE-192s",
        "SLH-DSA-SHAKE-192f",
        "SLH-DSA-SHAKE-256s",
        "SLH-DSA-SHAKE-256f",
        "UnknownSignatureAlgorithm",
        "Unknown",
        "unknown",
    }
)

_ASCII_WS = " \t\r\n\f\v"
_ASCII_B64_WS = " \t\r\n"
_ASCII_B64_WS_RE = re.compile(r"[ \t\r\n]+", re.ASCII)
_CANONICAL_SHA256_DIGEST_RE = re.compile(r"\A(?:sha256:)?[0-9a-fA-F]{64}\Z", re.ASCII)
_CANONICAL_SSH_B64_FP_RE = re.compile(r"\ASHA256:([A-Za-z0-9+/]{43})=?\Z", re.ASCII)
_PURE_HEX_SERIAL_RE = re.compile(r"\A(?:0[xX])?[0-9a-fA-F]+\Z", re.ASCII)
_COLON_HEX_SERIAL_RE = re.compile(
    r"\A(?:0[xX])?[0-9a-fA-F]{1,2}(?::[0-9a-fA-F]{1,2})+\Z",
    re.ASCII,
)
_ALLOWED_SPKI_FORMATS: frozenset[str] = frozenset({"DER", "PEM", "SPKI"})
_ALLOWED_PUBKEY_TYPES: frozenset[str] = frozenset({"public-key", "publickey"})
_PEM_SPKI_RE = re.compile(
    r"\A-----BEGIN PUBLIC KEY-----[ \t]*\r?\n"
    r"([A-Za-z0-9+/= \t\r\n]+?)"
    r"\r?\n[ \t]*-----END PUBLIC KEY-----\Z",
    re.ASCII,
)
_MAX_DER_DEPTH = 16
# X.690 §10.2: Closed positive allowlist of Universal tags permitted to use
# constructed encodings in DER (EXTERNAL, EMBEDDED PDV, SEQUENCE, SET).
_DER_ALLOWED_CONSTRUCTED_UNIVERSAL_TAGS: frozenset[int] = frozenset(
    {0x08, 0x0B, 0x10, 0x11}
)


def is_canonical_sha256_digest(value: str | None) -> bool:
    """Return True only for canonical 'sha256:<64-hex>' or bare '<64-hex>' digests."""
    return isinstance(value, str) and bool(_CANONICAL_SHA256_DIGEST_RE.match(value))


def is_canonical_ssh_fp(value: str | None) -> bool:
    """Return True only for canonical OpenSSH 'SHA256:<43-b64>[=]' (32-byte) or SHA-256 hex."""
    if not isinstance(value, str):
        return False
    if _CANONICAL_SHA256_DIGEST_RE.match(value):
        return True
    m = _CANONICAL_SSH_B64_FP_RE.match(value)
    if not m:
        return False
    padded = f"{m.group(1)}="
    try:
        raw = base64.b64decode(padded, validate=True)
    except (ValueError, binascii.Error):
        return False
    return len(raw) == 32 and base64.b64encode(raw).decode("ascii") == padded


def redact_ssh_algo(value: str, redactor: Any) -> str:
    """Preserve only closed-allowlist standard SSH algorithm names; pseudonymize all others."""
    if not redactor or not value:
        return value
    if value in KNOWN_SSH_ALGOS:
        return value
    return str(redactor.token(value))


def canonical_serial(value: str | None) -> str | None:
    """Normalize a hex certificate serial to lowercase without leading zeros, or None if invalid."""
    if not isinstance(value, str):
        return None
    s = value.strip(_ASCII_WS)
    if not s:
        return None
    if _PURE_HEX_SERIAL_RE.match(s):
        raw_hex = s[2:] if s.startswith(("0x", "0X")) else s
    elif _COLON_HEX_SERIAL_RE.match(s):
        body = s[2:] if s.startswith(("0x", "0X")) else s
        raw_hex = "".join(part.zfill(2) for part in body.split(":"))
    else:
        return None
    return raw_hex.lower().lstrip("0") or "0"


def _read_der_tlv(
    data: bytes, offset: int, limit: int
) -> tuple[int, bool, int, int, int] | None:
    """Parse one X.690 minimal definite-length DER TLV within data[offset:limit]."""
    if offset >= limit:
        return None
    b0 = data[offset]
    is_constructed = bool(b0 & 0x20)
    tag_class = (b0 >> 6) & 0x03
    low5 = b0 & 0x1F
    pos = offset + 1
    if low5 < 31:
        tag_num = low5
    else:
        if pos >= limit:
            return None
        if (data[pos] & 0x7F) == 0:
            return None
        tag_num = 0
        sub_octets = 0
        while True:
            if pos >= limit or sub_octets >= 4:
                return None
            b = data[pos]
            pos += 1
            sub_octets += 1
            tag_num = (tag_num << 7) | (b & 0x7F)
            if (b & 0x80) == 0:
                break
        if tag_num < 31:
            return None

    if tag_class == 0:
        if tag_num in (0x00, 0x0F):
            return None
        if is_constructed and tag_num not in _DER_ALLOWED_CONSTRUCTED_UNIVERSAL_TAGS:
            return None
        if not is_constructed and tag_num in _DER_ALLOWED_CONSTRUCTED_UNIVERSAL_TAGS:
            return None

    if pos >= limit:
        return None
    lb = data[pos]
    pos += 1
    if lb < 0x80:
        length = lb
    elif lb == 0x80 or lb == 0xFF:
        return None
    else:
        n_octets = lb & 0x7F
        if pos + n_octets > limit:
            return None
        if data[pos] == 0x00:
            return None
        length = int.from_bytes(data[pos : pos + n_octets], "big")
        if length < 0x80:
            return None
        pos += n_octets

    val_start = pos
    val_end = val_start + length
    if val_end > limit:
        return None
    return b0, is_constructed, tag_num, val_start, val_end


def _is_valid_der_oid(oid_bytes: bytes) -> bool:
    """Validate X.690 §8.19 minimal base-128 DER OBJECT IDENTIFIER content octets."""
    if not oid_bytes or (oid_bytes[-1] & 0x80) != 0:
        return False
    at_start = True
    for b in oid_bytes:
        if at_start and b == 0x80:
            return False
        at_start = (b & 0x80) == 0
    return True


def _validate_der_element(data: bytes, offset: int, limit: int) -> int | None:
    """Iteratively validate one DER TLV (including nested constructed children) up to depth 16."""
    top = _read_der_tlv(data, offset, limit)
    if top is None:
        return None
    b0, is_constructed, tag_num, val_start, val_end = top
    stack: list[tuple[int, bool, int, int, int, int]] = [
        (b0, is_constructed, tag_num, val_start, val_end, 0)
    ]
    while stack:
        cb0, c_const, c_tag, c_start, c_end, depth = stack.pop()
        if depth > _MAX_DER_DEPTH:
            return None
        c_class = (cb0 >> 6) & 0x03
        if c_const:
            is_set = cb0 == 0x31
            prev_raw: bytes | None = None
            pos = c_start
            while pos < c_end:
                child = _read_der_tlv(data, pos, c_end)
                if child is None:
                    return None
                nb0, n_const, n_tag, n_start, n_end = child
                if is_set:
                    cur_raw = data[pos:n_end]
                    if prev_raw is not None and prev_raw > cur_raw:
                        return None
                    prev_raw = cur_raw
                if depth + 1 > _MAX_DER_DEPTH:
                    return None
                stack.append((nb0, n_const, n_tag, n_start, n_end, depth + 1))
                pos = n_end
            if pos != c_end:
                return None
        elif c_class == 0:
            if c_tag == 0x05 and c_end != c_start:
                return None
            if c_tag == 0x06 and not _is_valid_der_oid(data[c_start:c_end]):
                return None
            if c_tag == 0x03:
                if c_end - c_start < 1:
                    return None
                unused = data[c_start]
                if unused > 7 or (c_end - c_start == 1 and unused != 0):
                    return None
                if unused > 0 and (data[c_end - 1] & ((1 << unused) - 1)) != 0:
                    return None
            if c_tag == 0x01 and (c_end - c_start != 1 or data[c_start] not in (0x00, 0xFF)):
                return None
            if c_tag in (0x02, 0x0A):
                if c_end - c_start < 1:
                    return None
                if c_end - c_start > 1:
                    b1, b2 = data[c_start], data[c_start + 1]
                    if (b1 == 0x00 and (b2 & 0x80) == 0) or (
                        b1 == 0xFF and (b2 & 0x80) != 0
                    ):
                        return None
    return val_end


def _is_valid_der_spki(der: bytes) -> bool:
    """Strictly validate X.690 DER SubjectPublicKeyInfo consuming exact len(der)."""
    if len(der) < 2:
        return False
    outer = _read_der_tlv(der, 0, len(der))
    if outer is None:
        return False
    b0, is_const, tag_num, seq_start, seq_end = outer
    if b0 != 0x30 or not is_const or tag_num != 0x10 or seq_end != len(der):
        return False

    # Child 1: AlgorithmIdentifier ::= SEQUENCE { algorithm OBJECT IDENTIFIER, parameters ANY OPT }
    alg_tlv = _read_der_tlv(der, seq_start, seq_end)
    if alg_tlv is None:
        return False
    alg_b0, alg_const, alg_tag, alg_start, alg_end = alg_tlv
    if alg_b0 != 0x30 or not alg_const or alg_tag != 0x10:
        return False

    oid_tlv = _read_der_tlv(der, alg_start, alg_end)
    if oid_tlv is None:
        return False
    oid_b0, oid_const, oid_tag, oid_start, oid_end = oid_tlv
    if oid_b0 != 0x06 or oid_const or oid_tag != 0x06:
        return False
    if not _is_valid_der_oid(der[oid_start:oid_end]):
        return False

    if oid_end < alg_end:
        param_end = _validate_der_element(der, oid_end, alg_end)
        if param_end != alg_end:
            return False

    # Child 2: subjectPublicKey BIT STRING (unused_bits == 0, len >= 2), consuming exact seq_end.
    bit_tlv = _read_der_tlv(der, alg_end, seq_end)
    if bit_tlv is None:
        return False
    bit_b0, bit_const, bit_tag, bit_start, bit_end = bit_tlv
    if bit_b0 != 0x03 or bit_const or bit_tag != 0x03:
        return False
    if bit_end != seq_end or bit_end - bit_start < 2:
        return False
    return der[bit_start] == 0x00


def hash_public_key_spki(mat: dict[str, Any]) -> str | None:
    """Compute canonical 'sha256:<hex>' SPKI digest from a relatedCryptoMaterialProperties dict."""
    if not isinstance(mat, dict):
        return None

    raw_type = mat.get("type")
    if raw_type is not None:
        if not isinstance(raw_type, str):
            return None
        norm_type = raw_type.strip(_ASCII_B64_WS).lower()
        if norm_type and norm_type not in _ALLOWED_PUBKEY_TYPES:
            return None

    raw_fmt = mat.get("format")
    fmt = ""
    if raw_fmt is not None:
        if not isinstance(raw_fmt, str):
            return None
        fmt = raw_fmt.strip(_ASCII_B64_WS).upper()
        if fmt and fmt not in _ALLOWED_SPKI_FORMATS:
            return None

    raw_val = mat.get("value")
    if not isinstance(raw_val, str):
        return None
    s = raw_val.strip(_ASCII_B64_WS)
    if not s:
        return None

    is_pem_framed = "-----BEGIN" in s
    if is_pem_framed:
        if fmt == "DER":
            return None
        m = _PEM_SPKI_RE.match(s)
        if not m:
            return None
        b64_body = m.group(1)
    else:
        if fmt == "PEM" or "-----" in s:
            return None
        b64_body = s

    clean = _ASCII_B64_WS_RE.sub("", b64_body)
    if not clean or len(clean) % 4 == 1:
        return None
    if is_pem_framed or fmt == "PEM" or "=" in clean:
        if len(clean) % 4 != 0:
            return None
        padded = clean
    else:
        padded = clean + "=" * ((4 - (len(clean) % 4)) % 4)
    if padded.endswith("==="):
        return None

    try:
        der = base64.b64decode(padded, validate=True)
    except (ValueError, binascii.Error):
        return None
    if base64.b64encode(der).decode("ascii") != padded:
        return None
    if not _is_valid_der_spki(der):
        return None
    return f"sha256:{hashlib.sha256(der).hexdigest()}"
