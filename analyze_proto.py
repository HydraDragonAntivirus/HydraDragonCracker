import base64

# === 1. License param ===
lic_b64 = 'bjJmPQ=='
lic_bytes = base64.b64decode(lic_b64)
print(f"License b64 decode ({len(lic_bytes)} bytes): {lic_bytes}")
print(f"License bytes hex: {lic_bytes.hex()}")
try:
    print(f"License as UTF-8: {lic_bytes.decode('utf-8')}")
except:
    print("License: not valid UTF-8")

print()

# === 2. HWID param ===
hwid_b64 = 'SGwwa1lHSGdad1JnWndwakFRcGtBR0w0Wmwwa0FHSDNaUUw1QXdEbVlHTGtad0hrWm14M1pGMGtaUU5r'
hwid_lvl1 = base64.b64decode(hwid_b64)
print(f"HWID level-1 decode ({len(hwid_lvl1)} bytes): {hwid_lvl1}")
print(f"HWID level-1 hex: {hwid_lvl1.hex()}")

# Known SID from strings.txt
sid = 'S-1-5-21-2704715683-1557069643-612513971-1001'
sid_bytes = sid.encode('ascii')
print(f"\nSID ({len(sid_bytes)} bytes): {sid}")
print(f"HWID level-1 length: {len(hwid_lvl1)}")

# Try XOR with SID to find key
print("\n--- XOR analysis (HWID ^ SID) ---")
xor_result = bytes(a ^ b for a, b in zip(hwid_lvl1, sid_bytes))
print(f"XOR result: {xor_result}")
print(f"XOR hex: {xor_result.hex()}")

# Detect cyclic key — look for repeating pattern in XOR output
print("\n--- Looking for repeating XOR key pattern ---")
for keylen in range(1, 17):
    candidate = xor_result[:keylen]
    reconstructed = bytes(candidate[i % keylen] for i in range(len(xor_result)))
    if reconstructed == xor_result[:len(reconstructed)]:
        print(f"  Possible XOR key (len={keylen}): {candidate} = {candidate.hex()}")
        try:
            print(f"  Key as ASCII: {candidate.decode('ascii')}")
        except:
            pass

print()

# === 3. Response body ===
resp_b64 = 'Rko1MkxKa2NNUE9mbkpBeW9hQXk='
resp_bytes = base64.b64decode(resp_b64)
print(f"Response b64 decode ({len(resp_bytes)} bytes): {resp_bytes}")
print(f"Response hex: {resp_bytes.hex()}")
try:
    print(f"Response as UTF-8: {resp_bytes.decode('utf-8')}")
except:
    print("Response: not valid UTF-8")

# Try double-decode response
try:
    resp_lvl2 = base64.b64decode(resp_bytes)
    print(f"Response double-decoded: {resp_lvl2}")
except:
    print("Response: not valid base64 at level 2")

print()

# === 4. rika.txt content analysis ===
# Body: 4640b1ae-5ceb-4e9e-a0f1-ece21fb06865|59a034ea-b784-49bb-a935-61e5d8aea8c6
# These look like two GUIDs — could be valid license keys
rika_txt = '4640b1ae-5ceb-4e9e-a0f1-ece21fb06865|59a034ea-b784-49bb-a935-61e5d8aea8c6'
guids = rika_txt.split('|')
print("=== rika.txt GUIDs (possibly valid license keys) ===")
for i, g in enumerate(guids):
    print(f"  GUID {i+1}: {g}")

# Encode them like the app would (if it base64-encodes license)
for g in guids:
    enc = base64.b64encode(g.encode('ascii')).decode()
    print(f"  b64({g}) = {enc}")
