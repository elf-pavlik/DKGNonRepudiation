"""Latency benchmark of VERA against plain access to a resource, on the running demo stack.

For each operation (read, write), resource size and mode, it times each phase client-side:

  public   plain GET/PUT of a public resource (no authentication): the baseline
  oidc     GET/PUT authenticated with Solid-OIDC, the standard authentication of Solid: a DPoP-bound
           access token from the identity provider of the CSS (client credentials, renewed outside the
           timed part) and a fresh DPoP proof per request, on a resource whose ACR grants Read/Write
           to its WebID (only when OIDC_CREDENTIALS names the file written by oidc.py)
  vc       authenticated access via demo-app-2 (public hospital, plain Read/Write on the dual resource)
  nr       non-repudiable access via demo-app-1 (private clinic, NRRead/NRWrite), key released by the CSS
  nr-ttp   non-repudiable read via demo-app-1, key released by the TTP

Phases (vc / nr):
  challenge  first request -> 401 with the VPR (WWW-Authenticate)
  vp         the app asks the wallet for a VP and returns it double-signed (user approval excluded:
             the wallet is approved as soon as the request shows up, polled every POLL seconds)
  access     request with the VP -> 200 (vc: plaintext; nr read: E as the body, Y, h, h_K and the NRO
             in the encryptedresource header)
  release    nr read: the app verifies the NRO, signs the NRR and gets K_R from the CSS / TTP, decrypts
  write      nr write: the app encrypts, sends E + NRO, gets the NRR and releases K_W (one call)

The DID exchange (login) is timed separately, once per session; for oidc, the token request.

usage: [READ_SIZES=..] [WRITE_SIZES=..] python3 bench.py <iterations> <warmup> <out.jsonl> [read|write|login ...]
"""
import base64
import http.client
import json
import os
import re
import sys
import threading
import time
import urllib.error
import urllib.parse
import urllib.request

# Servers before the move of E into the body sent it in a response header.
http.client._MAXLINE = 64 * 1024 * 1024

CSS = 'http://localhost:3002/my-pod/bench'
APP_NR = 'http://localhost:8081'   # demo-app-1, private clinic
APP_VC = 'http://localhost:8082'   # demo-app-2, public hospital
WALLET = 'http://localhost:3007'
POLL = 0.01
# Comma-separated byte counts; the resources must exist (setup_pod.sh <sizes>).
OIDC_CREDENTIALS = os.environ.get('OIDC_CREDENTIALS')
MODES = ('public', 'oidc', 'vc', 'nr', 'nr-ttp') if OIDC_CREDENTIALS else ('public', 'vc', 'nr', 'nr-ttp')
READ_SIZES = [int(s) for s in os.environ.get('READ_SIZES', '1024,10240,102400').split(',')]
WRITE_SIZES = [int(s) for s in os.environ.get('WRITE_SIZES', '1024,10240,102400,1048576').split(',')]



def all_headers(message):
    """The headers of a response as a dict; repeated fields (e.g. the two WWW-Authenticate challenges of an
    LWS server with VERA) are joined with ', ' as fetch does, instead of keeping only the first."""
    return {k: ', '.join(message.get_all(k)) for k in dict.fromkeys(message.keys())}

def call(url, method='GET', headers=None, body=None, timeout=300):
    data = body.encode() if isinstance(body, str) else body
    req = urllib.request.Request(url, method=method, headers=headers or {}, data=data)
    try:
        with urllib.request.urlopen(req, timeout=timeout) as r:
            return r.status, all_headers(r.headers), r.read()
    except urllib.error.HTTPError as e:
        return e.code, all_headers(e.headers), e.read()


def jcall(url, method='GET', payload=None):
    headers = {'Content-Type': 'application/json'} if payload is not None else {}
    status, _, body = call(url, method, headers, json.dumps(payload) if payload is not None else None)
    if status >= 300:
        raise RuntimeError(f'{method} {url} -> {status}: {body[:300]!r}')
    return json.loads(body)


def header(headers, name):
    return next((v for k, v in headers.items() if k.lower() == name), None)


class Session:
    """A logged-in DIDComm connection between the wallet and one app."""

    def __init__(self, app):
        self.app = app
        self.identity = jcall(f'{app}/api/identity')
        t0 = time.perf_counter()
        inv = jcall(f'{app}/generateInvitation')
        jcall(f'{WALLET}/api/invitations', 'POST', {'invitationUrl': inv['url']})
        self.user = jcall(f"{app}/connectionIdentity?connectionId={urllib.parse.quote(inv['connectionId'])}")['did']
        self.login = time.perf_counter() - t0
        self.connection_id = inv['connectionId']
        self.credential_id = jcall(f'{WALLET}/api/state')['credentials'][0]['id']

    def challenge(self, url, method):
        status, headers, body = call(url, method, {
            'didvc': 'true', 'agent': self.user, 'client': self.identity['client'], 'issuer': self.identity['issuer'],
        })
        assert status == 401, (status, body[:300])
        serialized = re.search(r'proofRequest="([^"]*)"', header(headers, 'www-authenticate')).group(1)
        return serialized, json.loads(base64.urlsafe_b64decode(serialized + '=' * (-len(serialized) % 4)))

    def vp(self, serialized, pr):
        acp = pr['presentation_definition']['requestACP']
        form = {
            'challenge': pr['options']['challenge'], 'domain': pr['options']['domain'], 'target': acp.get('target'),
            'owner': acp.get('owner'), 'issuer': acp.get('issuer'), 'client': acp.get('client'),
            'agent': acp.get('agent'), 'connectionId': self.connection_id,
            'input_descriptors': json.dumps(pr['presentation_definition']['input_descriptors']), 'vpr': serialized,
        }
        form = {k: v for k, v in form.items() if v is not None}
        result = {}

        def request():
            result['r'] = call(f'{self.app}/requestUserCredential', 'POST',
                               {'Content-Type': 'application/x-www-form-urlencoded'}, urllib.parse.urlencode(form))

        thread = threading.Thread(target=request)
        t0 = time.perf_counter()
        thread.start()
        # Approve as soon as the request reaches the wallet: the time the user takes is not measured.
        while True:
            pending = jcall(f'{WALLET}/api/state')['proofRequests']
            if pending:
                t1 = time.perf_counter()
                jcall(f'{WALLET}/api/proofs/{next(iter(pending))}/accept', 'POST', {'credentialRecordId': self.credential_id})
                t2 = time.perf_counter()
                break
            time.sleep(POLL)
        thread.join()
        t3 = time.perf_counter()
        # request: the app signs the wrapped VPR and sends it to the wallet, until it shows up there;
        # accept: the wallet builds and signs the VP; return: DIDComm back to the app, which verifies
        # it, signs the wrapper and answers.
        self.vp_split = {'vp_request': (t1 - t0) * 1000, 'vp_accept': (t2 - t1) * 1000, 'vp_return': (t3 - t2) * 1000}
        status, _, body = result['r']
        assert status == 200, body[:300]
        return body.decode()


def timed(fn, *args):
    t0 = time.perf_counter()
    out = fn(*args)
    return out, (time.perf_counter() - t0) * 1000


def oidc_headers(sessions, method, url):
    sessions['oidc'].ensure_token()
    t0 = time.perf_counter()
    headers = sessions['oidc'].headers(method, url)
    return headers, (time.perf_counter() - t0) * 1000


def read(mode, size, sessions):
    url = f'{CSS}/{"dual" if mode not in ("public", "oidc") else mode}-{size}.txt'
    phases = {}
    if mode == 'oidc':
        headers, phases['proof'] = oidc_headers(sessions, 'GET', url)
        (status, _, body), phases['access'] = timed(call, url, 'GET', headers)
        assert status == 200 and len(body) == size, status
        return phases
    if mode == 'public':
        (status, _, body), phases['access'] = timed(call, url)
        assert status == 200 and len(body) == size, status
        return phases
    s = sessions['vc' if mode == 'vc' else 'nr']
    (serialized, pr), phases['challenge'] = timed(s.challenge, url, 'GET')
    vp, phases['vp'] = timed(s.vp, serialized, pr)
    phases['split'] = s.vp_split
    (status, headers, body), phases['access'] = timed(call, url, 'GET', {'vp': vp})
    assert status == 200, (status, body[:300])
    if mode == 'vc':
        assert len(body) == size, len(body)
        return phases
    enc = header(headers, 'encryptedresource')
    assert enc, 'no encryptedresource header'
    phases['header_bytes'] = len(enc)
    phases['body_bytes'] = len(body)
    out, phases['release'] = timed(jcall, f'{s.app}/completeNonRepudiableRelease', 'POST', {
        'url': url, 'agent': s.user, 'encryptedResource': enc, 'E': body.decode(), 'vpr': serialized,
        'useTtp': mode == 'nr-ttp'})
    assert len(out['content']) == size and out['releasedBy'] == ('ttp' if mode == 'nr-ttp' else 'css'), out.get('releasedBy')
    return phases


def write(mode, size, sessions):
    url = f'{CSS}/w{"dual" if mode not in ("public", "oidc") else mode}-{size}.txt'
    content = 'w' * size
    phases = {}
    if mode == 'oidc':
        headers, phases['proof'] = oidc_headers(sessions, 'PUT', url)
        (status, _, body), phases['access'] = timed(call, url, 'PUT', {**headers, 'Content-Type': 'text/plain'}, content)
        assert status in (200, 201, 205), (status, body[:300])
        return phases
    if mode == 'public':
        (status, _, body), phases['access'] = timed(call, url, 'PUT', {'Content-Type': 'text/plain'}, content)
        assert status in (200, 201, 205), (status, body[:300])
        return phases
    s = sessions['vc' if mode == 'vc' else 'nr']
    (serialized, pr), phases['challenge'] = timed(s.challenge, url, 'PUT')
    vp, phases['vp'] = timed(s.vp, serialized, pr)
    if mode == 'vc':
        (status, _, body), phases['access'] = timed(call, url, 'PUT', {'vp': vp, 'Content-Type': 'text/plain'}, content)
        assert status in (200, 201, 205), (status, body[:300])
        return phases
    out, phases['write'] = timed(jcall, f'{s.app}/completeNonRepudiableWrite', 'POST', {
        'url': url, 'agent': s.user, 'vpr': serialized, 'vp': vp, 'content': content,
        'contentType': 'text/plain', 'method': 'PUT', 'withholdKey': False})
    assert out['status'] == 'applied', out
    return phases


def main():
    iterations, warmup, out_path = int(sys.argv[1]), int(sys.argv[2]), sys.argv[3]
    what = sys.argv[4:] or ['login', 'read', 'write']
    # Proof requests left pending in the wallet by an interrupted run would be accepted in place of ours.
    for stale in jcall(f'{WALLET}/api/state')['proofRequests']:
        jcall(f'{WALLET}/api/proofs/{stale}/decline', 'POST', {})
    sessions = {'nr': Session(APP_NR), 'vc': Session(APP_VC)}
    if OIDC_CREDENTIALS:
        import oidc
        credentials = json.load(open(OIDC_CREDENTIALS))
        sessions['oidc'] = oidc.Client(credentials['id'], credentials['secret'])
    with open(out_path, 'a') as out:
        def record(**row):
            out.write(json.dumps(row) + '\n')
            out.flush()

        if 'login' in what:
            for i in range(iterations):
                for name, app in (('nr', APP_NR), ('vc', APP_VC)):
                    record(op='login', mode=name, size=0, i=i, phases={'login': Session(app).login * 1000})
                if OIDC_CREDENTIALS:
                    _, ms = timed(sessions['oidc'].login)
                    record(op='login', mode='oidc', size=0, i=i, phases={'login': ms})
            print('login done', flush=True)
        plan = []
        if 'read' in what:
            plan += [('read', read, m, s) for s in READ_SIZES for m in MODES]
        if 'write' in what:
            plan += [('write', write, m, s) for s in WRITE_SIZES for m in MODES if m != 'nr-ttp']
        # Modes interleaved within each iteration, so that background load spreads over all of them.
        for i in range(-warmup, iterations):
            for op, fn, mode, size in plan:
                phases = fn(mode, size, sessions)
                if i >= 0:
                    record(op=op, mode=mode, size=size, i=i, phases=phases)
            print(f'iteration {i} done', flush=True)


if __name__ == '__main__':
    main()
