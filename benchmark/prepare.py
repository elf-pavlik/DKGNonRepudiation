"""Brings a freshly (re)created demo stack to the state the benchmark needs.

1. Waits until the wallet, both apps and the CSS are up; the CSS is ready once it answers a `didvc`
   request on the seeded dual-mode resource with a 401 carrying a DIDComm proof request.
2. Declines the proof requests left pending in the wallet.
3. Has the wallet request the degree credential from the issuer and accept it, unless it holds one.

usage: python3 prepare.py [timeout seconds, default 300]
"""
import json
import sys
import time
import urllib.error
import urllib.request

CSS = 'http://localhost:3002'
APPS = ['http://localhost:8081', 'http://localhost:8082']
WALLET = 'http://localhost:3007'
PROBE = f'{CSS}/my-pod/test-folder/dual-mode-resource.txt'



def all_headers(message):
    """The headers of a response as a dict; repeated fields (e.g. the two WWW-Authenticate challenges of an
    LWS server with VERA) are joined with ', ' as fetch does, instead of keeping only the first."""
    return {k: ', '.join(message.get_all(k)) for k in dict.fromkeys(message.keys())}

def call(url, method='GET', payload=None, headers=None):
    data = json.dumps(payload).encode() if payload is not None else None
    req = urllib.request.Request(url, method=method, data=data, headers={
        **({'Content-Type': 'application/json'} if data else {}), **(headers or {})})
    try:
        with urllib.request.urlopen(req, timeout=30) as r:
            return r.status, all_headers(r.headers), r.read().decode()
    except urllib.error.HTTPError as e:
        return e.code, all_headers(e.headers), e.read().decode()


def jcall(url, method='GET', payload=None):
    status, _, body = call(url, method, payload)
    if status >= 300:
        raise RuntimeError(f'{method} {url} -> {status}: {body[:200]}')
    return json.loads(body)


def wait(what, check, deadline):
    while True:
        try:
            if check():
                print(f'{what}: ready', flush=True)
                return
        except (OSError, RuntimeError, ValueError):
            pass
        if time.time() > deadline:
            raise SystemExit(f'{what}: not ready in time')
        time.sleep(2)


def css_challenges():
    identity = jcall(f'{APPS[0]}/api/identity')
    status, headers, _ = call(PROBE, headers={
        'didvc': 'true', 'agent': 'did:web:bboi.solidcommunity.net:public',
        'client': identity['client'], 'issuer': identity['issuer']})
    return status == 401 and 'proofRequest=' in next((v for k, v in headers.items() if k.lower() == 'www-authenticate'), '')


def main():
    deadline = time.time() + (int(sys.argv[1]) if len(sys.argv) > 1 else 300)
    wait('wallet', lambda: jcall(f'{WALLET}/api/state').get('ready', True), deadline)
    for app in APPS:
        wait(app, lambda app=app: 'client' in jcall(f'{app}/api/identity'), deadline)
    wait('css', css_challenges, deadline)

    for stale in jcall(f'{WALLET}/api/state')['proofRequests']:
        jcall(f'{WALLET}/api/proofs/{stale}/decline', 'POST', {})
    if jcall(f'{WALLET}/api/state')['credentials']:
        print('credential: already held')
        return
    jcall(f'{WALLET}/api/issuer/request-credential', 'POST', {})
    offer = None
    while offer is None and time.time() < deadline:
        time.sleep(1)
        offer = next(iter(jcall(f'{WALLET}/api/state')['credentialOffers'].values()), None)
    if offer is None:
        raise SystemExit('credential: no offer received')
    jcall(f"{WALLET}/api/credentials/{offer['id']}/accept", 'POST', {})
    while not jcall(f'{WALLET}/api/state')['credentials']:
        if time.time() > deadline:
            raise SystemExit('credential: not stored')
        time.sleep(1)
    print('credential: issued and stored')


if __name__ == '__main__':
    main()
