"""
reset.php POST parametrelerini kesif et.
Farkli field adi kombinasyonlari dene, response'lara gore hangi parametrelerin gecerli oldugunu anla.
"""
import sys
import urllib.request
import urllib.parse
import base64

# Force UTF-8 stdout
if hasattr(sys.stdout, 'reconfigure'):
    sys.stdout.reconfigure(encoding='utf-8')

URL = "https://api.rikadotnet.com/rika/reset.php"
HWID_RAW = "S-1-5-21-2704715683-1557069643-612513971-1001"


def rot13(s):
    result = []
    for c in s:
        if 'a' <= c <= 'z':
            result.append(chr((ord(c) - ord('a') + 13) % 26 + ord('a')))
        elif 'A' <= c <= 'Z':
            result.append(chr((ord(c) - ord('A') + 13) % 26 + ord('A')))
        else:
            result.append(c)
    return ''.join(result)


def enc(v: str) -> str:
    """value -> UTF8 -> b64 -> ROT13 -> UTF8 -> b64 -> URL-encode"""
    b = v.encode('utf-8')
    b64 = base64.b64encode(b).decode('utf-8')
    rot = rot13(b64)
    b2 = rot.encode('utf-8')
    b64_2 = base64.b64encode(b2).decode('utf-8')
    return urllib.parse.quote(b64_2, safe='')


def post(fields: dict) -> tuple:
    data = urllib.parse.urlencode(fields).encode('utf-8')
    req = urllib.request.Request(
        URL,
        data=data,
        headers={
            'User-Agent': 'Mozilla/5.0, (compatible; Rika/1.0)',
            'Content-Type': 'application/x-www-form-urlencoded',
        },
        method='POST'
    )
    try:
        with urllib.request.urlopen(req, timeout=10) as r:
            return r.status, r.read().decode('utf-8', errors='replace')
    except urllib.error.HTTPError as e:
        return e.code, e.read().decode('utf-8', errors='replace')
    except Exception as ex:
        return 0, str(ex)


# Bilinen lisans adaylari
TEST_KEYS = [
    "EMIRHANUCAN",
    "3e887cbc-7cba-4593-a1f5-249c4d27a32e",
    "4640b1ae-5ceb-4e9e-a0f1-ece21fb06865",
    "59a034ea-b784-49bb-a935-61e5d8aea8c6",
]

hwid_enc = enc(HWID_RAW)
lic_enc = enc("EMIRHANUCAN")

print("=" * 60)
print("HWID encoded: " + hwid_enc[:40] + "...")
print("LIC  encoded: " + lic_enc[:40] + "...")
print()

# 1) Once bos POST dene
print("[1] Bos POST:")
code, body = post({})
print("    %d | %r" % (code, body[:100]))
print()

# 2) Farkli field adi kombinasyonlari
combos = [
    [("license", lic_enc)],
    [("key", lic_enc)],
    [("license", lic_enc), ("hwid", hwid_enc)],
    [("key", lic_enc), ("hwid", hwid_enc)],
    [("license", lic_enc), ("hardware_id", hwid_enc)],
    [("license_key", lic_enc), ("hwid", hwid_enc)],
    [("lic", lic_enc), ("hwid", hwid_enc)],
    # Raw (encoded olmadan)
    [("license", "EMIRHANUCAN")],
    [("license", "EMIRHANUCAN"), ("hwid", HWID_RAW)],
    # Sadece hwid
    [("hwid", hwid_enc)],
    [("hwid", HWID_RAW)],
]

print("[2] Field kombinasyonlari:")
seen_responses = {}
for fields in combos:
    d = dict(fields)
    code, body = post(d)
    resp_key = "%d:%s" % (code, body[:80])
    marker = " *** YENI ***" if resp_key not in seen_responses else ""
    seen_responses[resp_key] = True
    field_str = ", ".join(
        ("%s=%s..." % (k, v[:20])) if len(v) > 20 else ("%s=%s" % (k, v))
        for k, v in fields
    )
    print("    [%s]" % field_str)
    print("    -> %d | %r%s" % (code, body[:100], marker))
    print()

# 3) Tum bilinen key'leri license field'iyla dene
print("[3] Tum key'leri test et:")
for test_key in TEST_KEYS:
    for field_combo in [
        {"license": enc(test_key)},
        {"license": enc(test_key), "hwid": hwid_enc},
        {"key": enc(test_key), "hwid": hwid_enc},
    ]:
        code, body = post(field_combo)
        fields_str = ", ".join(field_combo.keys())
        print("    key=%r fields=[%s] -> %d | %r" % (
            test_key[:20], fields_str, code, body[:80]
        ))

print()
print("Tamamlandi.")
