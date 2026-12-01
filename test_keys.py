import base64
import urllib.parse
import urllib.request

def rot13(s):
    r = []
    for c in s:
        if 'A' <= c <= 'Z':
            r.append(chr((ord(c) - 65 + 13) % 26 + 65))
        elif 'a' <= c <= 'z':
            r.append(chr((ord(c) - 97 + 13) % 26 + 97))
        else:
            r.append(c)
    return ''.join(r)

def enc(v):
    s1 = base64.b64encode(v.encode('utf-8')).decode()
    s2 = rot13(s1)
    s3 = base64.b64encode(s2.encode('utf-8')).decode()
    return urllib.parse.quote(s3, safe='')

def dec(v):
    s1 = urllib.parse.unquote(v)
    s2 = base64.b64decode(s1).decode('utf-8')
    s3 = rot13(s2)
    s4 = base64.b64decode(s3).decode('utf-8')
    return s4

sid = 'S-1-5-21-2704715683-1557069643-612513971-1001'
hwid = enc(sid)
print(f"HWID: {hwid}")

test_keys = [
    '4640b1ae-5ceb-4e9e-a0f1-ece21fb06865',
    '59a034ea-b784-49bb-a935-61e5d8aea8c6',
    'EMIRHANUCAN',
    'd7e0085a-b622-4afc-9f66-bfd0fb87f7f7',
    '3e887cbc-7cba-4593-a1f5-249c4d27a32e',
]

for key in test_keys:
    lic = enc(key)
    url = f'https://api.rikadotnet.com/rika/authorize.php?license={lic}&hwid={hwid}'
    req = urllib.request.Request(url, headers={'User-Agent': 'Mozilla/5.0, (compatible; Rika/1.0)'})
    try:
        with urllib.request.urlopen(req, timeout=10) as resp:
            raw = resp.read().decode('utf-8').strip()
        try:
            decoded = dec(raw)
        except Exception as e:
            decoded = f'[decode_err: {e}] raw={raw}'
        print(f"[{key[:36]}]")
        print(f"  raw response: {raw}")
        print(f"  decoded:      {decoded}")
    except Exception as e:
        print(f"[{key[:36]}] REQUEST ERROR: {e}")
    print()
