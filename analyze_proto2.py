import base64
import urllib.parse

# ============================================================
# Amaç: license encoding zincirini tersine çevir
# URL: authorize.php?license=bjJmPQ%3D%3D&hwid=...
# bjJmPQ%3D%3D -> URL decode -> bjJmPQ== -> b64decode -> n2f= (4 bytes: 6e 32 66 3d)
# ============================================================

print("=== 1. License encoding analizi ===")
url_param = 'bjJmPQ%3D%3D'
b64_str = urllib.parse.unquote(url_param)
print(f"URL decode: {b64_str}")
raw = base64.b64decode(b64_str)
print(f"B64 decode: {raw}  hex: {raw.hex()}")
print(f"As ASCII: {raw.decode('ascii', errors='replace')}")

# n2f= -> bu da base64 olabilir mi?
try:
    lvl2 = base64.b64decode(raw)
    print(f"Double b64 decode: {lvl2}  hex: {lvl2.hex()}")
    print(f"As ASCII: {lvl2.decode('ascii', errors='replace')}")
except:
    print("Level-2 decode failed")

print()

# ============================================================
# Eğer uygulama key'i b64encode(key.encode('ascii')) yapıyorsa:
# n2f= = b64decode(bjJmPQ==), yani key = "n2f="
# Ama bu mantıklı değil çünkü lisans key "n2f=" formatında olmaz
# 
# Muhtemelen: key -> ASCII bytes -> base64 encode -> URL encode
# Yani girilen key "n2f=" ise: b64encode("n2f=".encode()) = "bjJmPQ=="  ✓
# ============================================================
print("=== 2. Tersine: eğer girilen key 'n2f=' ise ===")
key_candidate = "n2f="
encoded = base64.b64encode(key_candidate.encode('ascii')).decode()
print(f"b64encode('{key_candidate}') = '{encoded}'  (beklenen: bjJmPQ==)")
print(f"Match: {encoded == 'bjJmPQ=='}")

print()
print("=== 3. Eğer uygulama ASCIIEncoding + XOR + b64 yapıyorsa ===")
# rika.txt'ten gelen GUIDs - bunları encode edersek ne olur?
guids = [
    '4640b1ae-5ceb-4e9e-a0f1-ece21fb06865',
    '59a034ea-b784-49bb-a935-61e5d8aea8c6',
]
for g in guids:
    enc = base64.b64encode(g.encode('ascii')).decode()
    url_enc = urllib.parse.quote(enc)
    print(f"Key: {g}")
    print(f"  b64: {enc}")
    print(f"  url: {url_enc}")

print()
print("=== 4. HWID encoding analizi ===")
# HWID: SGwwa1lHSGdad1JnWndwakFRcGtBR0w0Wmwwa0FHSDNaUUw1QXdEbVlHTGtad0hrWm14M1pGMGtaUU5r
# -> b64decode -> Hl0kYGHgZwRgZwpjAQpkAGL4Zl0kAGH3ZQL5AwDmYGLkZwHkZmx3ZF0kZQNk (60 bytes)
# -> bu da b64 string gibi görünüyor: ASCII printable hex 48 6c 30 6b ...
hwid_raw = base64.b64decode('SGwwa1lHSGdad1JnWndwakFRcGtBR0w0Wmwwa0FHSDNaUUw1QXdEbVlHTGtad0hrWm14M1pGMGtaUU5r')
print(f"HWID lvl-1 ({len(hwid_raw)} bytes): {hwid_raw}")
print(f"HWID lvl-1 hex: {hwid_raw.hex()}")
# lvl-1 sonucu da base64 gibi görünüyor
hwid_lvl2 = base64.b64decode(hwid_raw)
print(f"HWID lvl-2 ({len(hwid_lvl2)} bytes): {hwid_lvl2}")
print(f"HWID lvl-2 hex: {hwid_lvl2.hex()}")

# Known SID
sid = 'S-1-5-21-2704715683-1557069643-612513971-1001'
sid_bytes = sid.encode('ascii')
print(f"\nSID: {sid} ({len(sid_bytes)} bytes)")

# XOR the lvl-2 bytes with SID — find key
xor = bytes(a ^ b for a, b in zip(hwid_lvl2, sid_bytes))
print(f"XOR(hwid_lvl2, SID[:44]): {xor.hex()}")
print(f"XOR as printable: {xor.decode('ascii', errors='.')}")

# Try cyclic XOR key detection
print("\n--- Cyclic XOR key candidates ---")
for klen in range(1, 20):
    k = xor[:klen]
    reconstructed = bytes(k[i % klen] for i in range(len(xor)))
    if reconstructed == xor:
        print(f"  Key len={klen}: {k.hex()} = '{k.decode('ascii', errors='.')}'")

print()
print("=== 5. Response analizi ===")
resp = 'Rko1MkxKa2NNUE9mbkpBeW9hQXk='
resp_bytes = base64.b64decode(resp)
print(f"Response ({len(resp_bytes)} bytes): {resp_bytes}  hex: {resp_bytes.hex()}")
# Response ASCII printable mi?
try:
    print(f"Response as ASCII: {resp_bytes.decode('ascii')}")
except:
    print("Response: not ASCII")
# XOR response with key candidates
for k_ascii in [b'Rika', b'rika', b'RIKA', b'RikaNET', b'auth']:
    xored = bytes(a ^ b for a, b in zip(resp_bytes, (k_ascii * 100)[:len(resp_bytes)]))
    try:
        print(f"XOR(resp, '{k_ascii.decode()}') = '{xored.decode('ascii')}'")
    except:
        print(f"XOR(resp, '{k_ascii.decode()}') = {xored.hex()}")

print()
print("=== 6. Startup GUIDs (rika.txt) ile auth URL simülasyonu ===")
# Eğer bu GUIDs'ler geçerli lisans key'leri ise
# Uygulama sadece b64encode(key.trim()) yapıyor
for g in guids:
    license_param = base64.b64encode(g.strip().encode('ascii')).decode()
    print(f"authorize.php?license={urllib.parse.quote(license_param)}&hwid=...")
