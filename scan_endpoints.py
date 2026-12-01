import base64
import urllib.parse
import urllib.request

# Dispatcher key'lerini decode et
# String map'te çözümlenemeyen key'leri (NullReferenceException veya method proxy) analiz et

# Özellikle ilginç key'ler — ResolveEndpointAsync ve wgc_ static ctor'dan
interesting_keys = [
    # ResolveEndpointAsync MoveNext dispatcher key
    "ODQzOWcxMjkBAJYjBwEESAE=",
    # wgc_ static ctor
    "Zjc1NTcxbDJUVuXUUlRSRlQ=",
    # wgc_ instance ctor
    "NDgyNzQ3NzQAArBZBgAGEQA=",
    # wgc_ ILZ get
    "NGExZzQ2YTAEBqicAgQCCQQ=",
    # wgc_ yVP get  
    "MTc0NjdnN2NSUPzuVFJUXVI=",
    # Dhr CheckLicenseAsync MoveNext
    "OD1qb2dnOGZeXwJZWF5bcF4=",
    # Dhr SignInAsync dispatcher key
    "YjIzO2dhMGEDAlAbBQMGCgM=",
    # Dhr InitializeAsync dispatcher key
    "YTRhZzZkNjZXVjkiUVdSZVc=",  # CheckLicense task result
]

# Bunları RikaNET.WinUI strings.txt'ten decode edelim
# Ama onlar NullRef döndürüyor — method proxy key'ler

# Daha iyi yaklaşım: Dhr-.cs içindeki string literal'lerini çözelim
# wgc_.static_ctor içindeki static field'lara ne atanıyor?
# fTB_, Hcm_, KPQ_, LNN_, VqW_ = muhtemelen URL'ler

# Test: api.rikadotnet.com üzerinde daha fazla endpoint dene
endpoints_to_try = [
    "https://api.rikadotnet.com/rika/register.php",
    "https://api.rikadotnet.com/rika/create.php",
    "https://api.rikadotnet.com/rika/buy.php",
    "https://api.rikadotnet.com/rika/purchase.php",
    "https://api.rikadotnet.com/",
    "https://rikadotnet.com/rika/",
    "https://api.rikadotnet.com/rika/hwid.php",
    "https://api.rikadotnet.com/rika/reset.php",
    "https://api.rikadotnet.com/rika/resethwid.php",
    "https://api.rikadotnet.com/rika/reset_hwid.php",
    "https://api2.rikadotnet.com/rika/authorize.php",
    "https://api2.rikadotnet.com/",
]

def rot13(s):
    r = []
    for c in s:
        if 'A' <= c <= 'Z': r.append(chr((ord(c)-65+13)%26+65))
        elif 'a' <= c <= 'z': r.append(chr((ord(c)-97+13)%26+97))
        else: r.append(c)
    return ''.join(r)

def enc(v):
    s1 = base64.b64encode(v.encode()).decode()
    s2 = rot13(s1)
    s3 = base64.b64encode(s2.encode()).decode()
    return urllib.parse.quote(s3, safe='')

sid = 'S-1-5-21-2704715683-1557069643-612513971-1001'
hwid = enc(sid)

print("=== Endpoint taraması ===\n")
for ep in endpoints_to_try:
    req = urllib.request.Request(ep, headers={
        'User-Agent': 'RikaDotNetWinUI/1.0',
    })
    try:
        with urllib.request.urlopen(req, timeout=8) as resp:
            status = resp.status
            raw = resp.read(500).decode('utf-8', errors='replace').strip()
        print(f"[{status}] {ep}")
        if raw:
            print(f"  body: {repr(raw[:200])}")
    except urllib.error.HTTPError as e:
        print(f"[{e.code}] {ep}")
    except Exception as e:
        print(f"[ERR] {ep}: {type(e).__name__}: {e}")
    print()

# Ayrıca RikaNet web sitesinde lisans satın alma/kayıt sayfası var mı?
print("\n=== Ana site kontrol ===")
for url in [
    "https://rikadotnet.com/",
    "https://rikadotnet.com/license",
    "https://rikadotnet.com/register",
]:
    req = urllib.request.Request(url, headers={'User-Agent': 'Mozilla/5.0'})
    try:
        with urllib.request.urlopen(req, timeout=8) as resp:
            status = resp.status
            raw = resp.read(2000).decode('utf-8', errors='replace')
        print(f"[{status}] {url}")
        # Lisans/register linklerini bul
        import re
        links = re.findall(r'href=["\']([^"\']+)["\']', raw)
        for l in links[:20]:
            print(f"  link: {l}")
    except urllib.error.HTTPError as e:
        print(f"[{e.code}] {url}")
    except Exception as e:
        print(f"[ERR] {url}: {e}")
    print()
