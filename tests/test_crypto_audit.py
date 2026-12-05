import os
import runpy
from pathlib import Path

import pytest

SCRIPT = Path(__file__).resolve().parents[1] / "skills/crypto-audit/scripts/crypto_audit.py"
AUDIT = runpy.run_path(str(SCRIPT))
PEM = "-----BEGIN " + "RSA PRIVATE KEY-----"
KEY_BODY = "MIICXAIBAAKBgQDNwqLEe9wgTXCbC7" + "+RPdDbBbeqjdbs4kOPOIGzqLpXvJXlxxW8"

FLAGGED = [
    ("key.pem", PEM + "\n" + KEY_BODY, "private-key"),
    ("settings.py", 'SECRET_KEY = "s3cr3t-v4lue-123"', "hardcoded-key"),
    ("Crypto.java", 'new SecretKeySpec("0123456789abcdef".getBytes(), "AES");', "hardcoded-key"),
    ("a.ts", "crypto.createHmac('sha256', 'pa4qacea4VK9t9nGv7yZ').update(d)", "hardcoded-key"),
    ("a.py", 'sig = hmac.new(b"hardcoded-mac-key", msg, "sha256")', "hardcoded-key"),
    ("a.go", 'mac := hmac.New(sha256.New, []byte("hardcoded-mac-key"))', "hardcoded-key"),
    ("a.js", "jwt.sign(payload, 'jwt-signing-secret')", "hardcoded-key"),
    ("a.py", "c = DES3.new(key, DES3.MODE_CBC, iv)", "weak-cipher"),
    ("A.java", 'Cipher.getInstance("DESede/CBC/PKCS5Padding")', "weak-cipher"),
    ("a.js", "crypto.createCipheriv('des-ede3-cbc', key, iv)", "weak-cipher"),
    ("a.go", "block, _ := des.NewTripleDESCipher(key)", "weak-cipher"),
    ("a.cs", "var d = TripleDES.Create();", "weak-cipher"),
    ("a.c", "EVP_EncryptInit_ex(ctx, EVP_rc4(), NULL, key, NULL);", "weak-cipher"),
    ("a.php", "openssl_encrypt($d, 'bf-cbc', $k)", "weak-cipher"),
    ("a.rb", "c = OpenSSL::Cipher.new('des-ede3-cbc')", "weak-cipher"),
    ("a.py", "Cipher(algorithms.AES(k), modes.ECB())", "ecb-mode"),
    ("A.java", 'Cipher.getInstance("AES")', "ecb-mode"),
    ("a.js", "crypto.createCipheriv('aes-128-ecb', key, null)", "ecb-mode"),
    ("a.cs", "aes.Mode = CipherMode.ECB;", "ecb-mode"),
    ("a.py", "cipher = AES.new(key, AES.MODE_CBC, iv)", "unauthenticated-mode"),
    ("a.go", "mode := cipher.NewCBCEncrypter(block, iv)", "unauthenticated-mode"),
    ("a.py", 'iv = b"0123456789abcdef"', "static-iv"),
    ("a.py", "nonce = bytes(12)", "static-iv"),
    ("A.java", "IvParameterSpec spec = new IvParameterSpec(new byte[16]);", "static-iv"),
    ("a.js", "const iv = Buffer.alloc(16);", "static-iv"),
    ("a.cs", "aes.IV = new byte[16];", "static-iv"),
    ("a.py", 'salt = b"pepper-salt"', "static-salt"),
    ("a.py", "hashlib.sha1(x).hexdigest()", "weak-hash"),
    ("a.js", "crypto.createHash('md5')", "weak-hash"),
    ("A.java", 'MessageDigest.getInstance("SHA-1")', "weak-hash"),
    ("A.java", 'Signature.getInstance("SHA1withRSA")', "weak-hash"),
    ("a.go", "sum := md5.Sum(data)", "weak-hash"),
    ("a.cs", "using var h = MD5.Create();", "weak-hash"),
    ("a.rb", "Digest::MD5.hexdigest(x)", "weak-hash"),
    ("a.php", "$h = md5($password);", "weak-hash-php"),
    ("a.py", "hashed = hashlib.sha256(password.encode()).hexdigest()", "fast-password-hash"),
    ("a.ts", "const hash = crypto.createHash('md5').update(password).digest('hex')", "fast-password-hash"),
    ("A.java", "String h = DigestUtils.sha256Hex(password);", "fast-password-hash"),
    ("a.py", "token = ''.join(random.choice(chars) for _ in range(32))", "insecure-random"),
    ("a.js", "const resetToken = Math.random().toString(36)", "insecure-random"),
    ("a.go", "otp := rand.Intn(999999)", "insecure-random"),
    ("A.java", "long sessionId = new Random().nextLong();", "insecure-random"),
    ("a.php", "$token = mt_rand();", "insecure-random"),
    ("a.py", "rsa.generate_private_key(public_exponent=65537, key_size=1024)", "weak-key-size"),
    ("a.go", "rsa.GenerateKey(rand.Reader, 1024)", "weak-key-size"),
    ("A.java", "kpg.initialize(1024);", "weak-key-size"),
    ("a.sh", "openssl genrsa -out k.pem 1024", "weak-key-size"),
    ("a.py", "ec.generate_private_key(ec.SECP192R1())", "weak-key-size"),
    ("A.java", 'Cipher.getInstance("RSA/ECB/NoPadding")', "rsa-no-padding"),
    ("A.java", 'Cipher.getInstance("RSA/ECB/PKCS1Padding")', "rsa-pkcs1v15-encryption"),
    ("a.py", "ct = key.encrypt(msg, padding.PKCS1v15())", "rsa-pkcs1v15-encryption"),
    ("a.py", "requests.get(url, verify=False)", "tls-verification-disabled"),
    ("a.py", "ctx.verify_mode = ssl.CERT_NONE", "tls-verification-disabled"),
    ("a.js", "new https.Agent({ rejectUnauthorized: false })", "tls-verification-disabled"),
    ("a.go", "&tls.Config{InsecureSkipVerify: true}", "tls-verification-disabled"),
    ("A.java", "b.setSSLHostnameVerifier(NoopHostnameVerifier.INSTANCE);", "tls-verification-disabled"),
    ("a.cs", "h.ServerCertificateCustomValidationCallback = (m, c, ch, e) => true;", "tls-verification-disabled"),
    ("a.php", "curl_setopt($ch, CURLOPT_SSL_VERIFYPEER, false);", "tls-verification-disabled"),
    ("a.sh", "curl -sSk https://example.com", "tls-verification-disabled"),
    ("a.rs", "Client::builder().danger_accept_invalid_certs(true)", "tls-verification-disabled"),
    ("a.py", "ssl.SSLContext(ssl.PROTOCOL_TLSv1)", "legacy-tls"),
    ("a.go", "MinVersion: tls.VersionTLS10,", "legacy-tls"),
    ("nginx.conf", "ssl_protocols TLSv1 TLSv1.1 TLSv1.2;", "legacy-tls"),
    ("A.java", 'SSLContext.getInstance("TLSv1.1")', "legacy-tls"),
    ("a.cs", "ServicePointManager.SecurityProtocol = SecurityProtocolType.Tls;", "legacy-tls"),
    ("main.tf", 'min_tls_version = "1.0"', "legacy-tls"),
    ("nginx.conf", "ssl_ciphers 'ECDHE-RSA-AES128-GCM-SHA256:DES-CBC3-SHA:RC4-SHA';", "weak-tls-ciphers"),
    ("a.go", "tls.TLS_RSA_WITH_RC4_128_SHA,", "weak-tls-ciphers"),
    ("a.py", 'jwt.decode(token, options={"verify_signature": False})', "jwt-unverified"),
    ("a.js", "jwt.verify(token, key, { algorithms: ['none'] })", "jwt-unverified"),
    ("a.go", "jwt.ParseUnverified(tok, claims)", "jwt-unverified"),
    ("a.py", "if hmac.new(k, m, hashlib.sha256).hexdigest() == sig:", "timing-unsafe-compare"),
    ("a.js", "if (signature === expected_signature) {", "timing-unsafe-compare"),
    ("a.py", "hashlib.pbkdf2_hmac('sha256', pw, salt, 1000)", "weak-kdf"),
    ("a.js", "crypto.pbkdf2Sync(pw, salt, 1000, 32, 'sha256')", "weak-kdf"),
    ("a.py", "bcrypt.gensalt(rounds=4)", "weak-kdf"),
    ("a.go", "bcrypt.GenerateFromPassword(pw, 4)", "weak-kdf"),
    ("a.c", "EVP_BytesToKey(cipher, md, salt, pw, len, 1, key, iv);", "weak-kdf"),
    ("a.js", "const c = crypto.createCipher('aes192', pw);", "deprecated-crypto-api"),
    ("a.php", "mcrypt_encrypt(MCRYPT_RIJNDAEL_128, $k, $d, MCRYPT_MODE_CBC);", "deprecated-crypto-api"),
    ("requirements.txt", "pycrypto==2.6.1", "deprecated-crypto-api"),
    ("a.py", "key = rsa.generate_private_key(public_exponent=65537, key_size=3072)", "quantum-vulnerable"),
    ("a.go", "priv, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)", "quantum-vulnerable"),
    ("a.js", "generateKeyPairSync('ed25519')", "quantum-vulnerable"),
    ("a.sh", "ssh-keygen -t ed25519 -f id", "quantum-vulnerable"),
    ("a.py", 'jwt.encode(p, k, algorithm="RS256")', "quantum-vulnerable"),
]

CLEAN = [
    ("a.py", "h = hashlib.md5(data, usedforsecurity=False)"),
    ("A.java", 'pem = pem.replace("' + PEM + '", "");'),
    ("a.py", "h = hashlib.sha256(data).hexdigest()"),
    ("a.py", "h = hashlib.md5(x)  # crypto-audit: ignore"),
    ("a.py", "# never use hashlib.md5 for passwords"),
    ("A.java", '// Cipher.getInstance("AES") defaults to ECB'),
    ("a.py", "nonce = os.urandom(12)"),
    ("a.js", "const iv = crypto.randomBytes(16);"),
    ("a.py", "cipher = AES.new(key, AES.MODE_GCM, nonce=nonce)"),
    ("A.java", 'Cipher.getInstance("AES/GCM/NoPadding")'),
    ("nginx.conf", "ssl_ciphers 'HIGH:!aNULL:!MD5:!RC4';"),
    ("nginx.conf", "ssl_protocols TLSv1.2 TLSv1.3;"),
    ("a.py", "ctx.minimum_version = ssl.TLSVersion.TLSv1_2"),
    ("a.py", 'SECRET_KEY = os.environ["SECRET_KEY"]'),
    ("settings.py", 'SECRET_KEY = "change-me-in-production"'),
    ("a.yaml", 'api_secret: "${API_SECRET}"'),
    ("a.py", 'secretary = "Jane Doe"'),
    ("a.py", "hashlib.pbkdf2_hmac('sha256', password, salt, 600_000)"),
    ("a.py", "bcrypt.gensalt(rounds=12)"),
    ("a.py", "requests.get(url, verify=True)"),
    ("a.py", "x = random.choice(colors)"),
    ("a.go", "rand.Read(key)"),
    ("a.ts", "comment: 'you use md5 for crypto, and every password leaks'"),
    ("a.py", 'DEFAULT_SECRETS_FILE = "usr/secrets.env"'),
    ("a.py", "if state_signature != last_state_signature:"),
    ("a.py", "if hashlib.sha256(data).hexdigest() != expected:"),
    ("a.py", "sig = rsa_key.sign(msg, padding.PKCS1v15(), hashes.SHA256())"),
]


def _rules(tmp_path, name, line):
    (tmp_path / name).write_text(line + "\n")
    return {f["rule"] for f in AUDIT["scan"](str(tmp_path))[1]}


@pytest.mark.parametrize("name,line,rule", FLAGGED)
def test_flags_weak_crypto(tmp_path, name, line, rule):
    assert rule in _rules(tmp_path, name, line)


@pytest.mark.parametrize("name,line", CLEAN)
def test_ignores_safe_or_marked_code(tmp_path, name, line):
    assert _rules(tmp_path, name, line) == set()


def test_every_line_rule_has_a_case():
    covered = {rule for _, _, rule in FLAGGED} | {"keystore-file"}
    assert covered == set(AUDIT["RULE"])


def test_walk_marks_tests_skips_noise_and_masks_secrets(tmp_path, capsys):
    (tmp_path / "tests").mkdir()
    (tmp_path / "tests" / "test_a.py").write_text("hashlib.md5(x)\n")
    (tmp_path / "node_modules").mkdir()
    (tmp_path / "node_modules" / "dep.js").write_text("crypto.createHash('md5')\n")
    (tmp_path / "blob.py").write_bytes(b"\0hashlib.md5(x)")
    (tmp_path / "app.py").write_text('aes_key = "SuperSecretValue123"\n')
    (tmp_path / "server.p12").write_bytes(b"\0")
    (tmp_path / "keys.ts").write_text("const k = '" + PEM + "\\n" + KEY_BODY + "'\n")
    os.symlink("/etc/hostname", tmp_path / "link.py")

    scanned, findings = AUDIT["scan"](str(tmp_path))
    found = {(f["rule"], f["path"], f["test"]) for f in findings}
    assert scanned == 3
    assert found == {
        ("weak-hash", "tests/test_a.py", True),
        ("hardcoded-key", "app.py", False),
        ("keystore-file", "server.p12", False),
        ("private-key", "keys.ts", False),
    }

    AUDIT["audit"](str(tmp_path), min_severity="high")
    report = capsys.readouterr().out
    assert "Findings: 1 critical, 2 high." in report
    assert "MIICXAIB" not in report
    assert "SuperSecretValue123" not in report and 'aes_key = "Su****"' in report
    assert "weak-hash" not in report


def test_rejects_unknown_targets_and_option_refs():
    for target in ("not/a/path/or/url", "-oProxyCommand=x@host:repo", "ext::sh -c x", "file:///etc"):
        with pytest.raises(ValueError):
            AUDIT["audit"](target)
    assert AUDIT["GIT_URL"].match("git@github.com:owner/repo.git")
    with pytest.raises(ValueError):
        AUDIT["clone"]("https://example.com/r.git", ref="--upload-pack=x")
