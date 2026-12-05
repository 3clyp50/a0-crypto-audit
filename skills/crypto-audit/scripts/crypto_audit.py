"""Crypto Audit: find cryptographic weaknesses in a folder, a file or a Git repository.

The crypto-audit skill includes this file in a code_execution_tool Python call, then
calls audit(). Standard library only, so it runs wherever code execution runs.
"""

import bisect
import itertools
import os
import re
import subprocess
import tempfile

SEVERITIES = ("critical", "high", "medium", "low", "info")
MAX_BYTES = 1_000_000
MAX_LINE = 1000

SKIP_DIRS = {
    ".git", ".hg", ".svn", "node_modules", "bower_components", "vendor", "third_party",
    "dist", "build", "target", ".venv", "venv", "__pycache__", ".tox", ".mypy_cache",
    ".pytest_cache", ".next", ".nuxt", "coverage", "Pods", ".gradle", ".terraform",
}
SOURCE = re.compile(
    r"\.(py|pyi|pyx|js|mjs|cjs|jsx|ts|tsx|vue|svelte|java|kt|kts|scala|groovy|gradle|go|rs"
    r"|c|h|cc|cpp|cxx|hh|hpp|hxx|m|mm|swift|cs|fs|vb|php|rb|erb|ex|exs|erl|hrl|dart|lua|pl|pm"
    r"|r|jl|sh|bash|zsh|ps1|psm1|sql|ya?ml|toml|ini|cfg|conf|config|properties|xml|tf|hcl"
    r"|pem|key|env)$"
    r"|(^|/)(dockerfile|makefile|jenkinsfile|requirements[^/]*\.txt|pipfile|\.env[^/]*)$",
    re.I,
)
KEYSTORE = re.compile(r"\.(p12|pfx|jks|keystore|bks)$", re.I)
TESTS = re.compile(
    r"(^|/)(tests?|spec|specs|__tests__|testdata|test_data|fixtures?|mocks?|examples?|samples?)/"
    r"|(^|/)test_[^/]*$|[._-](test|spec)\.\w+$|Tests?\.\w+$"
)
COMMENT = re.compile(r"\s*(//|/\*|\*|<!--|--(?!-)|#(?![a-z\[]))")
IGNORE = "crypto-audit: ignore"
GIT_URL = re.compile(r"^(?:https?|ssh|git)://[\w.]|^[\w.][\w.-]*@[\w.][\w.-]*:(?!/)")
PLACEHOLDER = re.compile(
    r"(?i:change|example|placeholder|your|xxx|dummy|redacted|getenv|environ)|\$\{|\{\{|%\(|<"
    r"|^[A-Z][A-Z0-9_]+$|^(.)\1+$"
)
NOT_A_SECRET = re.compile(r"(?i)(?:file|path|name|dir|url|uri|id|env|header|field|type|len|length|size|prefix|var)$")
KEY_BODY = re.compile(r"[A-Za-z0-9+/]{40,}")
NOT_RANDOM = r"(?i)random|urandom|token_bytes|getRandomValues|SecureRandom|rand\.Read|secrets\."

WEAK_CIPHERS = r"(?:des|desede|des3|des-ede3?|tripledes|rc4|arcfour|rc2|bf|blowfish|cast5?|idea)"


def _work_factor_is_low(match):
    found = match.groupdict()
    if found.get("n"):
        return int(found["n"].replace("_", "")) < 100_000
    if found.get("c"):
        return int(found["c"]) < 10
    return True


def _has_key_material(match):
    return bool(KEY_BODY.search(match.string, match.start(), match.end() + 400))


def _secret_is_real(match):
    found = match.groupdict()
    if found.get("k") and NOT_A_SECRET.search(found["k"]):
        return False
    return found.get("v") is None or not PLACEHOLDER.search(found["v"])


RULES = [
    dict(
        id="private-key", severity="critical", title="Private key committed to source",
        fix="Remove the key, rotate it, purge it from Git history, and load keys from a secret manager or KMS.",
        patterns=[r"-----BEGIN (?:RSA |EC |DSA |OPENSSH |ENCRYPTED |PGP )?PRIVATE KEY(?: BLOCK)?-----(?P<v>[^\"'`\n]*)"],
        check=_has_key_material,
    ),
    dict(
        id="keystore-file", severity="high", title="Keystore or PKCS#12 bundle committed to source",
        fix="Remove the keystore, rotate the keys it holds, purge it from Git history, and provision it at deploy time.",
        patterns=[],
    ),
    dict(
        id="hardcoded-key", severity="high", title="Hardcoded secret or encryption key",
        fix="Load keys from the environment, a secret manager or a KMS; rotate any key that was committed.",
        patterns=[
            r"(?i)(?P<k>(?:secret|private_?key|signing_?key|encryption_?key|aes_?key|hmac_?key|cipher_?key"
            r"|crypt_?key|master_?key|passphrase)\w*)[\"']?\s*(?::=|=>|[:=])\s*[bru]?[\"'](?P<v>[^\"'\s]{8,})[\"']",
            r"\bSecretKeySpec\(\s*\"[^\"]*\"\s*\.getBytes",
            r"\bcreateHmac\(\s*[\"']\w+[\"']\s*,\s*[\"'](?P<v>[^\"']{8,})[\"']",
            r"\bhmac\.new\(\s*b?[\"'](?P<v>[^\"']{8,})[\"']",
            r"\bhmac\.New\([^,]+,\s*\[\]byte\(\s*\"(?P<v>[^\"]{8,})\"",
            r"\bjwt\.(?:sign|encode)\([^,]+,\s*[\"'](?P<v>[^\"']{8,})[\"']",
        ],
        check=_secret_is_real,
    ),
    dict(
        id="weak-cipher", severity="high", title="Broken or legacy block/stream cipher (DES, 3DES, RC4, RC2, Blowfish)",
        fix="Use an AEAD cipher: AES-GCM or ChaCha20-Poly1305. Re-encrypt stored data and rotate the keys.",
        patterns=[
            r"\b(?:DES3?|ARC4|ARC2|Blowfish|CAST|XOR)\.new\(",
            r"\balgorithms\.(?:TripleDES|ARC4|Blowfish|CAST5|IDEA|SEED)\(",
            r"\bCipher\.getInstance\(\s*\"(?i:" + WEAK_CIPHERS + r")\b",
            r"(?i)\bcreate(?:De)?cipheriv\(\s*[\"']" + WEAK_CIPHERS + r"\b",
            r"\bCryptoJS\.(?:DES|TripleDES|RC4|RC4Drop|Rabbit)\.",
            r"\bdes\.New(?:TripleDES)?Cipher\(|\b(?:rc4|blowfish|cast5)\.NewCipher\(",
            r"\b(?:DES|TripleDES|RC2)(?:CryptoServiceProvider)?\.Create\(|\bnew\s+(?:DES|TripleDES|RC2)CryptoServiceProvider\(",
            r"\bEVP_(?:des|rc4|rc2|bf|cast5|idea)\w*\(",
            r"(?i)\bopenssl_(?:en|de)crypt\([^,]+,\s*[\"']" + WEAK_CIPHERS + r"\b",
            r"\bOpenSSL::Cipher(?:::(?:DES|RC4|RC2|BF|CAST5)\b|\.new\(\s*[\"'](?i:" + WEAK_CIPHERS + r")\b)",
            r"\bkCCAlgorithm(?:DES|3DES|RC4|RC2|Blowfish|CAST)\b",
        ],
    ),
    dict(
        id="ecb-mode", severity="high", title="ECB mode leaks plaintext patterns",
        fix="Use AES-GCM with a unique 96-bit nonce per message, or ChaCha20-Poly1305.",
        patterns=[
            r"\bmodes\.ECB\(|\bMODE_ECB\b|/ECB/|(?i:-ecb)[\"']|\bCipherMode\.ECB\b|\bEVP_\w+_ecb\(",
            r"\bkCCOptionECBMode\b|\bCryptoJS\.mode\.ECB\b|\bNewECB(?:En|De)crypter\b|\becb::(?:En|De)cryptor\b",
            r"\bCipher\.getInstance\(\s*\"(?:AES|DES|DESede|Blowfish)\"\s*\)",
        ],
        unless=r"(?i)\bRSA/",
    ),
    dict(
        id="unauthenticated-mode", severity="low", title="Unauthenticated encryption mode (CBC, CTR, CFB, OFB)",
        fix="Prefer AEAD (AES-GCM, ChaCha20-Poly1305). Otherwise encrypt-then-MAC with HMAC-SHA256 and verify the tag in constant time before decrypting.",
        patterns=[
            r"\bmodes\.(?:CBC|CTR|CFB8?|OFB)\(|\bMODE_(?:CBC|CTR|CFB|OFB)\b|/(?:CBC|CTR|CFB8?|OFB)/",
            r"(?i)\baes-?\d+-(?:cbc|ctr|cfb8?|ofb)\b|\bCipherMode\.(?:CBC|CFB|OFB|CTS)\b",
            r"\bcipher\.New(?:CBC|CFB|OFB)(?:En|De)crypter\(|\bcipher\.NewCTR\(|\bEVP_aes_\d+_(?:cbc|ctr|cfb\d*|ofb)\(",
            r"\bCryptoJS\.AES\.encrypt\(",
        ],
    ),
    dict(
        id="static-iv", severity="high", title="Hardcoded or zero IV/nonce",
        fix="Generate a fresh random IV/nonce per encryption (os.urandom, crypto.randomBytes, SecureRandom, crypto/rand) and store it beside the ciphertext. A repeated GCM nonce exposes the authentication key.",
        patterns=[
            r"(?i)(?:\biv|_iv|nonce)(?:_?bytes)?\s*(?::=|=|:)\s*(?:b?[\"'][^\"'\s]{4,}[\"']|bytes\(\s*\d+\s*\)"
            r"|bytearray\(\s*\d+\s*\)|new\s+byte\s*\[|Buffer\.alloc\(\s*\d+\s*\)|Buffer\.from\(\s*[\"']"
            r"|\[\s*0\s*(?:,\s*0\s*){3,}\]|Encoding\.\w+\.GetBytes\(\s*\")",
            r"\b(?:IvParameterSpec|GCMParameterSpec)\((?:\s*\d+\s*,)?\s*(?:new\s+byte\s*\[|\"[^\"]*\"\.getBytes)",
            r"(?i)\bcreate(?:De)?cipheriv\([^,]+,[^,]+,\s*(?:[\"']|Buffer\.(?:alloc|from)\(\s*(?:\d|[\"'])|null\b)",
        ],
        unless=NOT_RANDOM,
    ),
    dict(
        id="static-salt", severity="medium", title="Hardcoded salt",
        fix="Generate a random salt of at least 16 bytes per password or key and store it with the hash.",
        patterns=[r"(?i)salt\w*\s*(?::=|=|:)\s*b?[\"'][^\"'\s]{4,}[\"']", r"(?i)\bsalt\w*\s*=\s*\"[^\"]+\"\.getBytes"],
        unless=NOT_RANDOM,
    ),
    dict(
        id="weak-hash", severity="medium", title="Broken hash function (MD5, SHA-1, MD4)",
        fix="Use SHA-256/384, SHA-3 or BLAKE2 for integrity and signatures, and Argon2id, scrypt or bcrypt for passwords. If it is a non-security checksum, say so (Python: usedforsecurity=False) or mark the line `crypto-audit: ignore`.",
        patterns=[
            r"\bhashlib\.(?:md5|sha1|md4)\(",
            r"\bhashlib\.new\(\s*[\"'](?i:md5|md4|sha1)[\"']",
            r"\b(?:MD5|MD4|SHA1?)\.new\(|\bhashes\.(?:MD5|SHA1)\(",
            r"(?i)\bcreateHash\(\s*[\"'](?:md5|md4|sha1)[\"']|\bCryptoJS\.(?:MD5|SHA1)\(",
            r"\bMessageDigest\.getInstance\(\s*\"(?i:md2|md4|md5|sha-?1|sha)\"|\bDigestUtils\.(?:md2|md5|sha1?)(?:Hex)?\(",
            r"\b(?:md4|md5|sha1)\.(?:New|Sum)\(|\bcrypto\.(?:MD5|SHA1)\b",
            r"\b(?:MD5|SHA1)(?:CryptoServiceProvider|Managed|Cng)?\.(?:Create|HashData)\(|\bnew\s+(?:MD5|SHA1)(?:CryptoServiceProvider|Managed|Cng)\(",
            r"\bDigest::(?:MD5|SHA1)\b|\bOpenSSL::Digest::(?:MD5|SHA1)\b",
            r"\bEVP_(?:md4|md5|sha1)\(|\b(?:MD4|MD5|SHA1)_(?:Init|Update|Final)\b|\bCC_(?:MD5|SHA1)\(",
            r"\bmd5::compute\(|\b(?:Md4|Md5|Sha1)::(?:new|digest)\(|\bInsecure\.(?:MD5|SHA1)\b",
            r"(?i)\bhash(?:_hmac)?\(\s*[\"'](?:md5|md4|sha1)[\"']|\"HmacMD5\"|\b(?:MD5|SHA1?)with(?:RSA|ECDSA|DSA)\b",
        ],
        unless=r"usedforsecurity\s*=\s*False",
    ),
    dict(
        id="weak-hash-php", severity="medium", title="Broken hash function (MD5, SHA-1, MD4)",
        fix="Use hash('sha256', ...) for integrity and password_hash() for passwords.",
        patterns=[r"(?i)(?<![\w$>:])(?:md5|sha1)(?:_file)?\s*\("],
        where=r"(?i)\.php$",
    ),
    dict(
        id="fast-password-hash", severity="high", title="Password hashed with a fast digest",
        fix="Hash passwords with Argon2id (preferred), scrypt, bcrypt, or PBKDF2-HMAC-SHA256 with at least 600,000 iterations (OWASP), and rehash on next login.",
        patterns=[
            r"(?i)\b(?:md5|sha-?1|sha-?224|sha-?256|sha-?384|sha-?512|sha3_\d+|blake2[bs])\w*[\"']?\s*[(),][^\n]{0,80}?\b\w*(?:passw(?:or)?d|pwd)\w*\b"
        ],
        unless=r"(?i)pbkdf|bcrypt|scrypt|argon|hkdf|\bcrypt\(|password_hash",
    ),
    dict(
        id="insecure-random", severity="high", title="Non-cryptographic RNG for a security value",
        fix="Use a CSPRNG: Python secrets/os.urandom, Node crypto.randomBytes/randomUUID, Web crypto.getRandomValues, Java SecureRandom, Go crypto/rand, C# RandomNumberGenerator, PHP random_bytes/random_int.",
        patterns=[
            r"\brandom\.(?:random|randint|randrange|choice|choices|getrandbits|sample|shuffle)\(",
            r"\bMath\.random\(|\bnew\s+(?:java\.util\.)?Random\(|(?<![\w.$])(?:mt_)?s?rand\(",
            r"\brand\.(?:Intn|Int31n?|Int63n?|Float64|Perm|Shuffle|Uint32|Uint64)\(",
        ],
        context=r"(?i)token|secret|passw|salt|nonce|\biv\b|_iv\b|\bkey\b|_key\b|\botp\b|session|csrf|reset|verif|invite|crypt",
    ),
    dict(
        id="weak-key-size", severity="high", title="Key size or curve too small",
        fix="Use RSA of at least 3072 bits (2048 only through 2030), P-256/P-384 or X25519/Ed25519, and plan the move to ML-KEM/ML-DSA.",
        patterns=[
            r"(?i)\b(?:key_?size|modulus_?length|keysize|key_?bits|rsa_?bits|dh_?bits)\s*[:=]\s*(?:512|768|1024)\b",
            r"\bRSA\.generate\(\s*(?:512|768|1024)\b|\brsa\.GenerateKey\([^,]+,\s*(?:512|768|1024)\s*\)",
            r"\.initialize\(\s*(?:512|768|1024)\s*[,)]|\bRSA(?:CryptoServiceProvider)?(?:\.Create)?\(\s*(?:512|768|1024)\s*\)",
            r"(?i)\bgenrsa\b[^\n]*\b(?:512|768|1024)\b|-newkey\s+rsa:(?:512|768|1024)\b",
            r"(?i)\b(?:secp192r1|prime192v1|secp224r1|secp160r1|sect163k1|P-?192|P-?224)\b",
        ],
    ),
    dict(
        id="rsa-no-padding", severity="high", title="Textbook RSA without padding",
        fix="Use RSA-OAEP with SHA-256 for encryption and RSA-PSS for signatures.",
        patterns=[r"(?i)RSA/(?:ECB|NONE)/NoPadding|\bRSA_NO_PADDING\b"],
    ),
    dict(
        id="rsa-pkcs1v15-encryption", severity="medium", title="RSA PKCS#1 v1.5 encryption padding",
        fix="Use RSA-OAEP with SHA-256, or a hybrid KEM. PKCS#1 v1.5 encryption is open to Bleichenbacher padding-oracle attacks.",
        patterns=[
            r"(?i)RSA/(?:ECB|NONE)/PKCS1Padding|\bRSA_PKCS1_PADDING\b|\bRSAEncryptionPadding\.Pkcs1\b",
            r"\bPKCS1_v1_5\.new\(|\bpadding\.PKCS1v15\(\)|\brsa\.(?:En|De)cryptPKCS1v15\(",
        ],
        unless=r"(?i)\bsign|verif",
    ),
    dict(
        id="tls-verification-disabled", severity="high", title="TLS certificate or hostname verification disabled",
        fix="Keep verification on. Trust a private CA by passing its bundle (verify='ca.pem', ca:, RootCAs) instead of disabling checks.",
        patterns=[
            r"\bverify\s*=\s*False\b|\bssl\._create_unverified_context\b|\bcheck_hostname\s*=\s*False\b|\bCERT_NONE\b",
            r"\brejectUnauthorized\s*:\s*false\b|\bNODE_TLS_REJECT_UNAUTHORIZED\W{0,6}0\b|\bInsecureSkipVerify\s*:\s*true\b",
            r"\b(?:ALLOW_ALL_HOSTNAME_VERIFIER|NoopHostnameVerifier|AllowAllHostnameVerifier|TrustAllStrategy"
            r"|TrustSelfSignedStrategy|InsecureTrustManagerFactory|trustAllCerts|TrustAllCerts)\b",
            r"(?i)hostnameVerifier\s*(?:=|\{|\()[^\n]*->\s*true",
            r"(?:ServerCertificateValidationCallback|ServerCertificateCustomValidationCallback)\s*\+?=[^\n]*(?:=>|return)\s*true",
            r"\bDangerousAcceptAnyServerCertificateValidator\b|\bVERIFY_NONE\b|\bdanger_accept_invalid_(?:certs|hostnames)\(\s*true\s*\)",
            r"\bCURLOPT_SSL_VERIFY(?:PEER|HOST)\s*,\s*(?:0|false)\b|[\"']verify_peer(?:_name)?[\"']\s*=>\s*false",
            r"\bcurl\b[^\n]*\s(?:-[A-Za-z]*k[A-Za-z]*|--insecure)\b|\bwget\b[^\n]*--no-check-certificate",
            r"(?i)\bsslVerify\s*=?\s*false\b|\bGIT_SSL_NO_VERIFY\b|\bPYTHONHTTPSVERIFY\W{0,4}0\b",
        ],
        unless=r"(?i)jwt",
    ),
    dict(
        id="legacy-tls", severity="high", title="SSL or TLS 1.0/1.1 enabled",
        fix="Require TLS 1.2 or later (TLS 1.3 preferred) and drop SSLv2/v3 and TLS 1.0/1.1 from protocol lists.",
        patterns=[
            r"\bPROTOCOL_(?:SSLv2|SSLv3|TLSv1|TLSv1_1)\b|\bTLSVersion\.(?:SSLv3|TLSv1|TLSv1_1)\b",
            r"\b(?:SSLv2|SSLv3|TLSv1|TLSv1_1)_(?:client_|server_)?method\b|\bVersion(?:SSL30|TLS10|TLS11)\b",
            r"\bSSLContext\.getInstance\(\s*\"(?:SSL|SSLv2|SSLv3|TLSv1|TLSv1\.1)\"",
            r"\bSecurityProtocolType\.(?:Ssl3|Tls|Tls11)\b|\bSslProtocols\.(?:Ssl2|Ssl3|Tls|Tls11)\b",
            r"(?i)\bminVersion\s*:\s*[\"']TLSv1(?:\.1)?[\"']|\bmin(?:imum)?_?tls_?version\s*[:=]\s*[\"']?(?:TLS)?v?1[._][01]\b",
            r"(?i)\b(?:ssl_protocols|SSLProtocol)\b[^;\n]*(?<![-!\w.])(?:SSLv2|SSLv3|TLSv1(?:\.1)?)(?![.\w])",
        ],
    ),
    dict(
        id="weak-tls-ciphers", severity="medium", title="Weak TLS cipher suite enabled",
        fix="Use a modern suite list (Mozilla 'intermediate' or 'modern') with ECDHE and AEAD ciphers only.",
        patterns=[
            r"(?i)\b(?:ssl_ciphers|SSLCipherSuite|set_ciphers|ciphers?|cipher_?suites?|cipherList)\b[^\n]*?(?<=[:\s\"',=])"
            r"(?:[A-Z0-9]+-)*(?:RC4|DES|3DES|EXPORT|EXP|NULL|aNULL|eNULL|ADH|AECDH|MD5)\b(?:-[A-Z0-9]+)*(?=[:\"'\s;,]|$)",
            r"\b(?:TLS|SSL)_\w*?WITH_(?:RC4|3DES|DES|NULL)\w*",
        ],
    ),
    dict(
        id="jwt-unverified", severity="high", title="JWT accepted without signature or claim verification",
        fix="Verify signatures with an explicit algorithm allow-list (e.g. ['RS256'] or ['EdDSA']), never 'none', and keep exp/aud/iss checks on.",
        patterns=[
            r"(?i)[\"']?\balg(?:orithms?)?[\"']?\s*[:=]\s*\[?\s*[\"']none[\"']",
            r"(?i)[\"']?verify_(?:signature|exp|aud|iss)[\"']?\s*:\s*false\b|\bignoreExpiration\s*:\s*true\b",
            r"\bjwt\.decode\([^)\n]*\bverify\s*=\s*False|\bjwt\.ParseUnverified\(|\bparseUnsecuredClaims\(",
        ],
    ),
    dict(
        id="timing-unsafe-compare", severity="medium", title="MAC or signature compared in variable time",
        fix="Compare in constant time: hmac.compare_digest, crypto.timingSafeEqual, MessageDigest.isEqual, subtle.ConstantTimeCompare, CryptographicOperations.FixedTimeEquals, hash_equals.",
        patterns=[
            r"\.(?:hex)?digest\([^)]*\)\s*(?:===?|!==?)|(?:===?|!==?)\s*[\w.]+\.(?:hex)?digest\([^)]*\)",
            r"(?i)\b(?:\w+_)?(?:signature|hmac|mac|digest|sig)\s*(?:===?|!==?)\s*(?:\w+_)?(?:signature|hmac|mac|digest|sig)\b",
            r"\bArrays\.equals\([^)\n]*(?i:mac|sig|digest)",
        ],
        context=r"(?i)hmac|signature|\bmac\b|_mac|mac_|\bsig\b|_sig|sig_",
        unless=r"(?i)\blast|prev|cache|state|queue",
    ),
    dict(
        id="weak-kdf", severity="medium", title="Key derivation with a low work factor",
        fix="PBKDF2-HMAC-SHA256 with at least 600,000 iterations, bcrypt cost of at least 10 (12 preferred), or Argon2id/scrypt. Never derive keys with EVP_BytesToKey.",
        patterns=[
            r"\bpbkdf2_hmac\(\s*[\"']\w+[\"']\s*,[^,]+,[^,]+,\s*(?:iterations\s*=\s*)?(?P<n>\d[\d_]*)",
            r"\bPBKDF2HMAC\([^)\n]*\biterations\s*=\s*(?P<n>\d[\d_]*)",
            r"\bpbkdf2(?:Sync|\.Key)?\([^,]+,[^,]+,\s*(?P<n>\d[\d_]*)",
            r"\b(?:PBEKeySpec|Rfc2898DeriveBytes(?:\.Pbkdf2)?)\([^,]+,[^,]+,\s*(?P<n>\d[\d_]*)",
            r"\bhash_pbkdf2\(\s*[\"']\w+[\"']\s*,[^,]+,[^,]+,\s*(?P<n>\d+)",
            r"(?i)\bgensalt\(\s*(?:(?:log_)?rounds\s*=\s*)?(?P<c>\d+)",
            r"\bbcrypt\.(?:hash|genSalt)(?:Sync)?\((?:[^,()]+,\s*)?(?P<c>\d+)\s*[,)]",
            r"\bbcrypt\.GenerateFromPassword\([^,]+,\s*(?P<c>\d+)\)",
            r"(?:[\"']cost[\"']\s*=>|\bBCryptPasswordEncoder\()\s*(?P<c>\d+)",
            r"\bEVP_BytesToKey\(",
        ],
        check=_work_factor_is_low,
    ),
    dict(
        id="deprecated-crypto-api", severity="high", title="Removed or deprecated crypto API",
        fix="Node: createCipheriv with a random IV. PHP: openssl or sodium instead of mcrypt. Python: SSLContext.wrap_socket from ssl.create_default_context(), and pycryptodome or cryptography instead of pycrypto.",
        patterns=[
            r"\bcreate(?:De)?[Cc]ipher\(|\bmcrypt_\w+\(|\bssl\.wrap_socket\(",
            r"(?i)(?<![\w-])pycrypto(?![\w-])",
        ],
    ),
    dict(
        id="quantum-vulnerable", severity="info", title="Quantum-vulnerable public-key crypto (post-quantum inventory)",
        fix="Inventory for post-quantum migration (CNSA 2.0, NIST IR 8547): plan hybrid or pure ML-KEM (FIPS 203) for key exchange and ML-DSA (FIPS 204) or SLH-DSA (FIPS 205) for signatures, and keep algorithms configurable.",
        patterns=[
            r"\b(?:rsa|ec|dsa|dh|ed25519|ed448|x25519|x448)\.generate_private_key\(|\b(?:Ed25519|Ed448|X25519|X448)PrivateKey\.generate\(|\bec\.(?:ECDSA|ECDH)\(",
            r"\b(?:RSA|DSA|ECC|ElGamal)\.(?:generate|import_key|construct)\(",
            r"\bKeyPairGenerator\.getInstance\(\s*\"(?i:rsa|ec|dsa|dh|diffiehellman|xdh|x25519|x448|ed25519|ed448|eddsa)\"",
            r"\bKeyAgreement\.getInstance\(\s*\"(?i:ecdh|dh|x25519|xdh)\"|\bSignature\.getInstance\(\s*\"(?i:\w*with(?:rsa|ecdsa|dsa)\w*|ed25519|eddsa)\"",
            r"\bgenerateKeyPair(?:Sync)?\(\s*[\"'](?:rsa|rsa-pss|ec|dsa|dh|ed25519|ed448|x25519|x448)[\"']|\bcreateECDH\(|\bcreateDiffieHellman(?:Group)?\(",
            r"\bname\s*:\s*[\"'](?:RSA-OAEP|RSASSA-PKCS1-v1_5|RSA-PSS|ECDSA|ECDH|Ed25519|X25519)[\"']",
            r"\b(?:rsa|ecdsa|ed25519|dsa)\.GenerateKey\(|\becdh\.(?:P256|P384|P521|X25519)\(\)",
            r"\b(?:RSA|ECDsa|ECDiffieHellman|DSA)\.Create\(|\bnew\s+(?:RSACryptoServiceProvider|DSACryptoServiceProvider|ECDsaCng|ECDiffieHellmanCng)\(",
            r"\b(?:RSA_generate_key(?:_ex)?|EC_KEY_generate_key|DH_generate_key)\b|\bEVP_PKEY_(?:RSA|EC|ED25519|X25519|DH|DSA)\b",
            r"(?i)\bopenssl\s+(?:genrsa|ecparam|genpkey\b[^\n]*-algorithm\s+(?:rsa|ec|ed25519|x25519))|\bssh-keygen\b[^\n]*-t\s+(?:rsa|ecdsa|ed25519|dsa)\b",
            r"\bRsaPrivateKey::new\b|\b(?:x25519_dalek|ed25519_dalek)\b|\b[pk]256::ecdsa\b",
            r"\bopenssl_pkey_new\(|\bsodium_crypto_(?:box|sign|kx)_keypair\(|\bOpenSSL::PKey::(?:RSA|EC|DSA|DH)\.(?:new|generate)\b",
            r"[\"'](?:RS|PS|ES)(?:256|384|512)[\"']|[\"']EdDSA[\"']",
        ],
    ),
]

for _rule in RULES:
    _rule["patterns"] = [re.compile(p) for p in _rule["patterns"]]
    for _key in ("where", "context", "unless"):
        _rule[_key] = re.compile(_rule[_key]) if _rule.get(_key) else None
    _rule.setdefault("check", None)
RULE = {r["id"]: r for r in RULES}


def _accepts(rule, line, match):
    if len(line) > MAX_LINE or IGNORE in line or COMMENT.match(line):
        return False
    if rule["context"] and not rule["context"].search(line):
        return False
    if rule["unless"] and rule["unless"].search(line):
        return False
    return not rule["check"] or rule["check"](match)


def _snippet(line, match):
    value = match.groupdict().get("v")
    if value:
        line = line.replace(value, value[:2] + "****")
    line = line.strip()
    return line if len(line) <= 160 else line[:157] + "..."


def _scan_file(path, rel, findings):
    try:
        if os.path.getsize(path) > MAX_BYTES:
            return False
        with open(path, "rb") as handle:
            data = handle.read()
    except OSError:
        return False
    if b"\0" in data[:8192]:
        return False
    text = data.decode("utf-8", "replace")
    lines = text.split("\n")
    starts = list(itertools.accumulate((len(line) + 1 for line in lines[:-1]), initial=0))
    test = bool(TESTS.search(rel))
    seen = set()
    for rule in RULES:
        if rule["where"] and not rule["where"].search(rel):
            continue
        for pattern in rule["patterns"]:
            for match in pattern.finditer(text):
                index = bisect.bisect_right(starts, match.start()) - 1
                line = lines[index].rstrip("\r")
                if (rule["id"], index) not in seen and _accepts(rule, line, match):
                    seen.add((rule["id"], index))
                    findings.append(dict(rule=rule["id"], path=rel, line=index + 1, test=test, snippet=_snippet(line, match)))
    return True


def scan(root):
    """Scan a folder or file; return (files_scanned, findings)."""
    root = os.path.abspath(os.path.expanduser(root))
    findings, scanned = [], 0
    if os.path.isfile(root):
        return int(_scan_file(root, os.path.basename(root), findings)), findings
    for folder, dirs, files in os.walk(root):
        dirs[:] = sorted(d for d in dirs if d not in SKIP_DIRS)
        for name in sorted(files):
            path = os.path.join(folder, name)
            rel = os.path.relpath(path, root).replace(os.sep, "/")
            if os.path.islink(path):
                continue
            if KEYSTORE.search(name):
                findings.append(dict(rule="keystore-file", path=rel, line=0, test=bool(TESTS.search(rel)), snippet=name))
            elif SOURCE.search(rel) and not name.endswith((".min.js", ".min.css")):
                scanned += _scan_file(path, rel, findings)
    return scanned, findings


def _git(*args, cwd=None, timeout=600):
    env = dict(os.environ, GIT_TERMINAL_PROMPT="0")
    env.setdefault("GIT_SSH_COMMAND", "ssh -o BatchMode=yes")
    result = subprocess.run(["git", *args], cwd=cwd, env=env, capture_output=True, text=True, timeout=timeout)
    if result.returncode:
        raise RuntimeError(f"git {args[0]} failed: {result.stderr.strip() or result.stdout.strip()}")
    return result.stdout.strip()


def clone(url, ref=None):
    """Shallow-clone a Git URL into a new temporary folder; return (path, short commit)."""
    if ref and ref.startswith("-"):
        raise ValueError(f"Invalid branch or tag: {ref}")
    name = re.sub(r"\.git$", "", re.split(r"[/:]", url.rstrip("/"))[-1]) or "repo"
    dest = os.path.join(tempfile.mkdtemp(prefix="crypto-audit-"), name)
    _git(
        "-c", "protocol.ext.allow=never", "-c", "protocol.file.allow=never",
        "clone", "--quiet", "--depth", "1", "--single-branch", "--no-tags",
        *([f"--branch={ref}"] if ref else []), "--", url, dest,
    )
    return dest, _git("rev-parse", "--short", "HEAD", cwd=dest)


def audit(target, ref=None, min_severity="info", limit=20):
    """Audit a folder, file or Git URL (optionally at branch/tag `ref`) and print a Markdown report."""
    if min_severity not in SEVERITIES:
        raise ValueError(f"min_severity must be one of {', '.join(SEVERITIES)}")
    path = os.path.expanduser(target)
    commit = None
    if not os.path.exists(path):
        if not GIT_URL.match(target):
            raise ValueError(f"Not an existing path or a Git URL: {target}")
        path, commit = clone(target, ref)
    scanned, findings = scan(path)

    allowed = SEVERITIES[: SEVERITIES.index(min_severity) + 1]
    rank = {r["id"]: (SEVERITIES.index(r["severity"]), i) for i, r in enumerate(RULES)}
    findings = sorted(
        (f for f in findings if RULE[f["rule"]]["severity"] in allowed),
        key=lambda f: (rank[f["rule"]], f["test"], f["path"], f["line"]),
    )
    totals = {s: sum(RULE[f["rule"]]["severity"] == s for f in findings) for s in allowed}

    where = os.path.abspath(path) + (f" (commit {commit})" if commit else "")
    summary = ", ".join(f"{n} {s}" for s, n in totals.items() if n) or "no pattern matches"
    out = [f"# Crypto audit: {target}", "", f"Scanned {scanned} files in {where}.", f"Findings: {summary}."]
    groups = {}
    for finding in findings:
        groups.setdefault(finding["rule"], []).append(finding)
    for rule_id, items in groups.items():
        rule = RULE[rule_id]
        out += ["", f"## {rule['severity'].upper()} · {rule_id} · {rule['title']} ({len(items)})", f"Fix: {rule['fix']}"]
        for f in items[:limit]:
            location = f"{f['path']}:{f['line']}" if f["line"] else f["path"]
            out.append(f"- {location}{' [test]' if f['test'] else ''}  {f['snippet']}")
        if len(items) > limit:
            out.append(f"- ... {len(items) - limit} more (raise `limit` to list them)")
    out += ["", "[test] marks tests, fixtures and examples. Matches are candidates: confirm each in context before reporting it."]
    print("\n".join(out))
