"""End-to-end test of the non-repudiable write against the running demo stack.

Drives the same steps as demo-app/public/main.js VcBasedWriteDID, approving the proof request
through the demo-user wallet API instead of the UI.

usage: python3 nrwrite_e2e.py <content> [--withhold] [--app http://localhost:8081]
"""
import base64
import json
import os
import re
import sys
import threading
import time
import urllib.error
import urllib.parse
import urllib.request

APP = os.environ.get('APP', 'http://localhost:8081')
WALLET = os.environ.get('WALLET', 'http://localhost:3007')
URL = 'http://localhost:3002/my-pod/test-folder/dual-mode-resource.txt'

args = sys.argv[1:]
withhold = '--withhold' in args
if '--app' in args:
    APP = args[args.index('--app') + 1]
content = next((a for a in args if not a.startswith('--') and not a.startswith('http')), 'written by e2e test')



def all_headers(message):
    """The headers of a response as a dict; repeated fields (e.g. the two WWW-Authenticate challenges of an
    LWS server with VERA) are joined with ', ' as fetch does, instead of keeping only the first."""
    return {k: ', '.join(message.get_all(k)) for k in dict.fromkeys(message.keys())}

def call(url, method='GET', headers=None, body=None, timeout=120):
    data = body.encode() if isinstance(body, str) else body
    req = urllib.request.Request(url, method=method, headers=headers or {}, data=data)
    try:
        with urllib.request.urlopen(req, timeout=timeout) as r:
            return r.status, all_headers(r.headers), r.read().decode()
    except urllib.error.HTTPError as e:
        return e.code, all_headers(e.headers), e.read().decode()


def jcall(url, method='GET', payload=None, timeout=120):
    headers = {'Content-Type': 'application/json'} if payload is not None else {}
    status, _, text = call(url, method, headers, json.dumps(payload) if payload is not None else None, timeout)
    if status >= 300:
        raise SystemExit(f'{method} {url} -> {status}: {text}')
    return json.loads(text)


identity = jcall(f'{APP}/api/identity')
inv = jcall(f'{APP}/generateInvitation')
jcall(f'{WALLET}/api/invitations', 'POST', {'invitationUrl': inv['url']})
user = jcall(f"{APP}/connectionIdentity?connectionId={urllib.parse.quote(inv['connectionId'])}")['did']
print('logged in as', user)

status, headers, text = call(URL, 'PUT', {
    'didvc': 'true', 'agent': user, 'client': identity['client'], 'issuer': identity['issuer'],
})
print('initial PUT ->', status)
assert status == 401, text
www = next(v for k, v in headers.items() if k.lower() == 'www-authenticate')
serialized = re.search(r'proofRequest="([^"]*)"', www).group(1)
pr = json.loads(base64.urlsafe_b64decode(serialized + '=' * (-len(serialized) % 4)))
acp = pr['presentation_definition']['requestACP']
form = {
    'challenge': pr['options']['challenge'], 'domain': pr['options']['domain'], 'target': acp.get('target'),
    'owner': acp.get('owner'), 'issuer': acp.get('issuer'), 'client': acp.get('client'), 'agent': acp.get('agent'),
    'connectionId': inv['connectionId'],
    'input_descriptors': json.dumps(pr['presentation_definition']['input_descriptors']), 'vpr': serialized,
}
form = {k: v for k, v in form.items() if v is not None}

result = {}


def request_vp():
    s, _, t = call(f'{APP}/requestUserCredential', 'POST',
                   {'Content-Type': 'application/x-www-form-urlencoded'}, urllib.parse.urlencode(form), 180)
    result['vp'] = (s, t)


th = threading.Thread(target=request_vp)
th.start()
for _ in range(60):
    state = jcall(f'{WALLET}/api/state')
    if state['proofRequests']:
        proof_id = next(iter(state['proofRequests']))
        jcall(f'{WALLET}/api/proofs/{proof_id}/accept', 'POST', {'credentialRecordId': state['credentials'][0]['id']})
        print('wallet accepted proof', proof_id)
        break
    time.sleep(1)
th.join()
s, vp = result['vp']
assert s == 200, vp
print('got VP')

t0 = time.time()
out = jcall(f'{APP}/completeNonRepudiableWrite', 'POST', {
    'url': URL, 'agent': user, 'vpr': serialized, 'vp': vp, 'content': content,
    'contentType': 'text/plain', 'method': 'PUT', 'withholdKey': withhold,
})
print(f'completeNonRepudiableWrite ({time.time() - t0:.1f}s):', json.dumps(out, indent=1))
