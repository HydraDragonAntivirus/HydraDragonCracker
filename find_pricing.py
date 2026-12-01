import urllib.request
import re

req = urllib.request.Request(
    'https://rikadotnet.com',
    headers={'User-Agent': 'Mozilla/5.0'}
)
r = urllib.request.urlopen(req, timeout=10)
html = r.read().decode('utf-8', 'replace')

# Tum linkleri bul
links = re.findall(r'href=[\'"](.*?)[\'"]', html)
for l in sorted(set(links)):
    print(l)

# Pricing/buy/purchase iceren metinleri bul
print("\n--- pricing/buy/purchase ---")
for m in re.finditer(r'.{0,60}(pric|buy|purchas|plan|license|checkout).{0,60}', html, re.IGNORECASE):
    print(m.group(0).strip())
