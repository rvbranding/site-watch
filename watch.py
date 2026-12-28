"""SiteWatch: opens every site, and starts its Site Guard when the page changed, redirects or is down.
SITES (secret): JSON [[domain, "owner/repo"], ...]   GH_TOKEN (secret): may start workflows in those repos.
The log is public, so it only prints counts, never site names."""
import hashlib, json, os, re, sys, time, urllib.request, urllib.error
from collections import Counter
from concurrent.futures import ThreadPoolExecutor
from urllib.parse import urljoin, urlparse
STATE, MAX_START = 'state.json', 15
PC = {'User-Agent': 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 Chrome/140.0 Safari/537.36'}
BOT = {'User-Agent': 'Mozilla/5.0 (Linux; Android 14; Pixel 8) AppleWebKit/537.36 Chrome/140.0 Mobile Safari/537.36 (compatible; Googlebot/2.1; +http://www.google.com/bot.html)', 'Referer': 'https://www.google.com/'}
def get(u, h):
    with urllib.request.urlopen(urllib.request.Request(u, headers=h), timeout=25) as r: return r.read(6_000_000), r.geturl()
def clean(b):  # drop what GoDaddy and Cloudflare add to the page themselves
    t = b.decode('utf8', 'ignore')
    t = re.sub(r"<script>\s*'undefined'\s*===\s*typeof _trfq.*?</script>", '', t, flags=re.S)
    t = re.sub(r"<script[^>]+src=['\"]https://img1\.wsimg\.com/traffic-assets/[^>]*></script>", '', t)
    t = re.sub(r'<script[^>]*>(?:(?!</script>).)*/cdn-cgi/(?:(?!</script>).)*</script>|<script[^>]+(?:/cdn-cgi/|static\.cloudflareinsights\.com)[^>]*></script>', '', t, flags=re.S)
    return re.sub(r'\s+', '', t)
def host(u): return re.sub(r'^www\.', '', urlparse(u).netloc.lower())
def look(d):
    why = ''
    for n in range(2):
        try:
            a, ua = get(f'https://{d}/', PC); b, ub = get(f'https://{d}/', BOT); h = hashlib.sha256()
            t = clean(a); page = hashlib.sha256(t.encode()).hexdigest()
            for s in sorted(set(re.findall(r'(?:src|href)="([^"]+\.(?:js|css))"', a.decode('utf8', 'ignore')))):
                u = urljoin(ua, s)
                if host(u) == host(ua): h.update(get(u, PC)[0])
            bad = 'redirect' if host(ua) != host('//' + d) or host(ub) != host('//' + d) else 'bot-page' if clean(b) != t else ''
            return {'page': page, 'code': h.hexdigest(), 'bad': bad}
        except (urllib.error.URLError, OSError, ValueError) as e: why = 'down ' + str(getattr(e, 'code', '') or type(getattr(e, 'reason', e)).__name__); time.sleep(8)
    return {'page': '', 'code': '', 'bad': why}
def reason(new, old):
    if new['bad'] and new['bad'] != (old or {}).get('bad'): return new['bad']
    if not old or new['bad']: return ''
    return 'code changed' if new['code'] != old['code'] else 'page changed' if new['page'] != old['page'] else ''
def start(repo):
    q = urllib.request.Request(f'https://api.github.com/repos/{repo}/actions/workflows/guard.yml/dispatches', data=b'{"ref":"main","inputs":{"mode":"repair"}}', method='POST',
        headers={'Authorization': 'Bearer ' + os.environ['GH_TOKEN'], 'Accept': 'application/vnd.github+json', 'User-Agent': 'sitewatch'})
    try: urllib.request.urlopen(q, timeout=25); return True
    except (urllib.error.URLError, OSError): return False
def main():
    sites = json.loads(os.environ['SITES']); old = json.load(open(STATE)) if os.path.exists(STATE) else {}
    key = lambda d: hashlib.sha256(d.encode()).hexdigest()[:16]
    with ThreadPoolExecutor(12) as ex: now = dict(zip([s[0] for s in sites], ex.map(look, [s[0] for s in sites])))
    odd = lambda d: reason(now[d], old.get(key(d)))
    sus = [s for s in sites if odd(s[0])]
    if sus:  # look again: a short network problem or a running deploy is not an attack
        time.sleep(int(os.environ.get('PAUSE', 60)))
        with ThreadPoolExecutor(8) as ex: now.update(zip([s[0] for s in sus], ex.map(look, [s[0] for s in sus])))
        sus = [s for s in sus if odd(s[0])]
    # Servers sometimes answer the Googlebot check of this runner differently on every site: then judge only the normal page.
    bots = [d for d in now if now[d]['bad'] == 'bot-page']
    if len(bots) > 12:
        for d in bots: now[d]['bad'] = ''
        sus = [s for s in sus if odd(s[0])]; print('bot check not usable on this runner:', len(bots))
    print('reasons:', dict(Counter(odd(s[0]) for s in sus)))
    # Many sites at once is usually the network of this runner. Act only when it is still so in the third round.
    mass = old.get('_mass', 0) + 1 if len(sus) > 12 else 0
    if 0 < mass < 3:
        old['_mass'] = mass; json.dump(old, open(STATE, 'w')); print(f'sites {len(sites)} | {len(sus)} at once: waiting, round {mass}'); return 0
    started = failed = waiting = 0
    for d, repo in sus:
        if os.environ.get('SHOW'): print(' ', d, now[d], '| before', old.get(key(d)))
        if started >= MAX_START: now[d] = old.get(key(d)) or {'page': '', 'code': '', 'bad': ''}; waiting += 1  # next round
        elif os.environ.get('GH_TOKEN') and start(repo): started += 1
        else: failed += 1  # the run fails once, so GitHub sends an email
    json.dump({**{key(d): v for d, v in now.items()}, '_mass': mass if waiting else 0}, open(STATE, 'w'))
    print(f'sites {len(sites)} | problems {len(sus)} | guards started {started} | could not start {failed} | next round {waiting}')
    return 1 if failed else 0
if __name__ == '__main__': sys.exit(main())
