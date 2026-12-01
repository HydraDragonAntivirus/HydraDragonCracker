import base64
import urllib.parse

def rot13(s: str) -> str:
    result = []
    for c in s:
        if 'A' <= c <= 'Z':
            result.append(chr((ord(c) - ord('A') + 13) % 26 + ord('A')))
        elif 'a' <= c <= 'z':
            result.append(chr((ord(c) - ord('a') + 13) % 26 + ord('a')))
        else:
            result.append(c)
    return ''.join(result)

def encode_param(value: str) -> str:
    """pRZ: value -> utf8 bytes -> b64 -> ROT13 -> utf8 bytes -> b64 -> url_escape"""
    step1 = base64.b64encode(value.encode('utf-8')).decode('ascii')
    step2 = rot13(step1)
    step3 = base64.b64encode(step2.encode('utf-8')).decode('ascii')
    step4 = urllib.parse.quote(step3, safe='')
    return step4

def decode_param(encoded: str) -> str:
    """Reverse: url_decode -> b64decode -> un-ROT13 -> b64decode -> utf8"""
    step1 = urllib.parse.unquote(encoded)
    step2 = base64.b64decode(step1).decode('utf-8')
    step3 = rot13(step2)
    step4 = base64.b64decode(step3).decode('utf-8')
    return step4

print("=== License encoding verification ===")
# From log: license=bjJmPQ%3D%3D -> decode to find original key
captured_license = 'bjJmPQ%3D%3D'
try:
    decoded_key = decode_param(captured_license)
    print(f"Captured param '{captured_license}' -> original key: '{decoded_key}'")
except Exception as e:
    print(f"Decode failed: {e}")

# Also try the raw base64 without URL encoding
try:
    b64_direct = base64.b64decode(urllib.parse.unquote(captured_license)).decode('utf-8')
    print(f"Direct b64 decode: '{b64_direct}'")
    rot_undone = rot13(b64_direct)
    print(f"After un-ROT13: '{rot_undone}'")
    final = base64.b64decode(rot_undone).decode('utf-8')
    print(f"Final decoded key: '{final}'")
except Exception as e:
    print(f"Step failed: {e}")

print()
print("=== Encode test keys ===")
test_keys = ['test123', 'n2f=', '4640b1ae-5ceb-4e9e-a0f1-ece21fb06865']
for k in test_keys:
    enc = encode_param(k)
    print(f"encode('{k}') = '{enc}'")

print()
print("=== HWID: SID encoding ===")
sid = 'S-1-5-21-2704715683-1557069643-612513971-1001'
hwid_enc = encode_param(sid)
print(f"encode(SID) = '{hwid_enc}'")

# Compare with captured HWID
captured_hwid = 'SGwwa1lHSGdad1JnWndwakFRcGtBR0w0Wmwwa0FHSDNaUUw1QXdEbVlHTGtad0hrWm14M1pGMGtaUU5r'
print(f"captured HWID = '{captured_hwid}'")
print(f"Match: {hwid_enc == captured_hwid}")

try:
    decoded_hwid = decode_param(captured_hwid)
    print(f"decoded HWID: '{decoded_hwid}'")
except Exception as e:
    print(f"HWID decode failed: {e}")

print()
print("=== Response decoding ===")
resp_raw = 'Rko1MkxKa2NNUE9mbkpBeW9hQXk='
try:
    decoded_resp = decode_param(resp_raw)
    print(f"Response decoded: '{decoded_resp}'")
except Exception as e:
    print(f"Response decode step failed: {e}")
    # Try partial
    try:
        step2 = base64.b64decode(resp_raw).decode('utf-8')
        print(f"  b64decode: '{step2}'")
        step3 = rot13(step2)
        print(f"  un-ROT13: '{step3}'")
        step4 = base64.b64decode(step3).decode('utf-8')
        print(f"  final: '{step4}'")
    except Exception as e2:
        print(f"  partial decode: {e2}")
