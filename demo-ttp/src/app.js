// Trusted third party: K_ttp / K_at setup, and the resolution of reads and writes whose key the other party
// does not release. Credo 0.7 (VERA fork), agent built by lib/vera-agent.js.
const {
    NRR_TAG,
    createVeraAgent,
    importDidWeb,
    signWithDid,
    verifyCommitmentCredential: verifyCommitmentCredentialWithAgent,
    verifyDidSignature: verifyDidSignatureWithAgent,
} = require('./vera-agent')
const sys_config = require('config');
var bodyParser = require('body-parser');
const express = require('express');
const fs = require('fs');
const path = require('path');
const {randomUUID} = require("crypto");
const {NrrGraphService} = require('./audit/NrrGraphService');
const {
    TAG_KEX_CSS,
    TAG_KEX_TTP,
    TAG_TTP_WRITE_RECEIPT,
    toBase64Url,
    fromBase64Url,
    seal,
    hashKey,
    computeCommitment,
    computeWriteCommitment,
    splitKid,
    unwrapKey,
    unwrapWriteKey,
    generateEphemeralKeyPair,
    keyExchangePayload,
    deriveTtpKey,
} = require('./vera-crypto');

const nrrGraphService = new NrrGraphService({
    rootFilePath: path.join(__dirname, '..'),
});
// K_ttp shared with each CSS, keyed by key id. Persisted so that wrapped keys Y issued before a
// restart can still be opened.
const TTP_KEYS_PATH = path.join(__dirname, '..', '.internal', 'kttp', 'keys.json');
// The TTP reaches the CSS via the docker network, not via the browser-facing origin in URI.
const CSS_INTERNAL_BASE = process.env.CSS_INTERNAL_BASE || 'http://solid-css:3002';

const TTP_DID = process.env.TTP_DID || 'did:web:raw.githubusercontent.com:biagioboi:DKGNonRepudiation:main:demo-ttp:config';
let agent;
let startPromise;

const initializeTtpAgent = async (endPoint) => {
    const agent = createVeraAgent({
        label: 'TTP',
        store: {id: sys_config.get('wallet.id'), key: sys_config.get('wallet.key')},
        endpoints: [endPoint],
        inboundPort: 3070,
    })
    await agent.initialize()

    const {verificationMethodId} = await importDidWeb(agent, TTP_DID, sys_config.get('wallet.seed_private_key'))
    console.log(`TTP ready as ${TTP_DID} (${verificationMethodId})`)
    return agent
}

async function startEverything() {
    agent = await initializeTtpAgent(sys_config.get('wallet.endpoint'));
}

function ensureStarted() {
    if (!startPromise) {
        startPromise = startEverything();
    }

    return startPromise;
}

const app = express();
const PORT = 8082;
ensureStarted().then(result => {
    /* Empty */
}).catch((error) => {
    console.error('Failed to initialize demo-ttp agent', error);
})
const cors = require('cors');

app.use(cors());
app.use(express.static('public'))

app.use(express.json());
app.use(bodyParser.urlencoded({extended: false}));
app.get('/', (req, res) => {
    res.status(200);
    res.send("TTP Running.")
});

// Setup phase (m10/m11 in the ProVerif model): authenticated ephemeral Diffie-Hellman with the originator
// of a non-repudiable exchange, each half signed with the party's did:web key, yielding the long-term K_ttp
// shared with that party: K_vt with a CSS (read), K_at with an App (write). An App also registers the
// endpoint where it receives the NRR forwarded after a write resolution (w7).
app.post('/keyExchange', async (req, res) => {
    try {
        await ensureStarted();
        const {did, publicKey, signature, receiptEndpoint} = req.body ?? {};
        if (typeof did !== 'string' || typeof publicKey !== 'string' || typeof signature !== 'string') {
            res.status(400).json({error: 'Expected did, publicKey and signature.'});
            return;
        }

        const signedByCss = await verifyDidSignature(did, keyExchangePayload(TAG_KEX_CSS, did, publicKey), fromBase64Url(signature));
        if (!signedByCss) {
            throw new Error(`The key exchange request is not signed by ${did}.`);
        }

        const ephemeral = generateEphemeralKeyPair();
        const ttpSignature = await signWithDidKey(keyExchangePayload(TAG_KEX_TTP, TTP_DID, ephemeral.publicKey, publicKey));
        const {kid, key} = deriveTtpKey(ephemeral.privateKey, publicKey, publicKey, ephemeral.publicKey);
        await saveTtpKey({kid, key, cssDid: did, receiptEndpoint: typeof receiptEndpoint === 'string' ? receiptEndpoint : undefined});
        console.log(`K_ttp ${kid} established with ${did}`);

        res.status(200).json({did: TTP_DID, publicKey: ephemeral.publicKey, signature: toBase64Url(ttpSignature), kid});
    } catch (error) {
        console.error('TTP key exchange error', error);
        res.status(400).json({error: error.message ?? 'Unable to complete the key exchange.'});
    }
});

// TTP Resolution, first step: once the channel with the App is up (HTTPS, where the TTP authenticates as
// the server), the TTP sends its DID. The App puts it in NRR_2 / NRR_3 (trustedThirdParty).
app.get('/identity', (req, res) => {
    res.status(200).json({did: TTP_DID});
});

// TTP Resolution (paper Section 3.3, m15/m16/m17): the app submits DID_U, URI, n_c, H(E), Y, h, h_K, the
// NRO and NRR_2 or NRR_3 - but not E, which never leaves the app. The TTP opens Y with K_ttp, checks it
// against the submission, recomputes C, verifies both signatures on C and that the NRR carries one of the
// two tags given to the TTP and this TTP's DID, then forwards the NRR to the CSS (m16) and releases K_R
// to the app (m17).
app.post('/checkResource', async (req, res) => {
    try {
        await ensureStarted();
        const {didU, uri, nc, hE, Y, h, hK, nro, nrr} = req.body ?? {};
        for (const [name, value] of Object.entries({didU, uri, nc, hE, Y, h, hK})) {
            if (typeof value !== 'string') {
                throw new Error(`Missing ${name} in the request body.`);
            }
        }

        const {kid} = splitKid(Y);
        const ttpKey = await loadTtpKey(kid);
        if (!ttpKey) {
            throw new Error(`Unknown K_ttp key id ${kid}.`);
        }

        // The requesting app is the one that signed the NRR (and, once the channel uses mutual TLS,
        // the one presenting the client certificate).
        const appSignature = await verifyCommitmentCredential(nrr);
        const wrapped = unwrapKey(ttpKey.key, Y);
        if (wrapped.didA !== appSignature.issuer || wrapped.nc !== nc || wrapped.hE !== hE) {
            throw new Error('Y is not bound to the requesting app, the submitted nonce and the submitted H(E).');
        }
        if (hashKey(wrapped.kR) !== hK) {
            throw new Error('The key wrapped in Y does not match h_K.');
        }

        const commitment = computeCommitment({didV: ttpKey.cssDid, didA: wrapped.didA, didU, uri, nc, hE, Y, h, hK});
        const cssSignature = await verifyCommitmentCredential(nro);
        if (cssSignature.issuer !== ttpKey.cssDid || cssSignature.commitment !== commitment) {
            throw new Error('The NRO is not a signature of the CSS on C.');
        }
        if (appSignature.commitment !== commitment) {
            throw new Error('The NRR is not a signature of the app on C.');
        }
        // NRR_i = sig((NRR_tag_i, DID_T, C), sk_A), i = 2, 3: NRR_1 is only for the CSS.
        if (appSignature.nrrTag !== NRR_TAG.TTP_BEFORE_CSS && appSignature.nrrTag !== NRR_TAG.TTP_AFTER_CSS) {
            throw new Error(`The NRR given to the TTP must be NRR_2 or NRR_3, not ${appSignature.nrrTag}.`);
        }
        if (appSignature.trustedThirdParty !== TTP_DID) {
            throw new Error('The NRR is not bound to this TTP.');
        }

        const nrrRecord = await nrrGraphService.storeReceivedNrr({
            messageHash: commitment,
            receivedAt: new Date().toISOString(),
            signedResource: nrr,
        });

        // m16 before m17, but releasing K_R never waits for the CSS: it may be offline, or a party to the dispute.
        forwardNrrToCss(nrr, uri).catch((error) => {
            console.error(`Could not forward the NRR for commitment ${commitment} to the CSS`, error);
        });

        res.status(200).json({
            keyForDecrypt: toBase64Url(wrapped.kR),
            commitment,
            nrrTag: appSignature.nrrTag,
            nrrRecordId: nrrRecord.id,
        });
    } catch (error) {
        console.error('TTP resolution error', error);
        res.status(400).json({
            error: error.message ?? 'Unable to resolve the non-repudiable release.',
        });
    }
});

// Write Resolution (paper Section 2.3.3, w5/w6/w7): the App did not release K_W after receiving the NRR,
// so the server submits DID_U, URI, n_c, H(E), Y_w, h, h_K, the NRO of the App and its own NRR - but not
// E. The TTP opens Y_w with K_at, checks it against the submission, recomputes C_w, verifies both
// signatures on C_w, then releases K_W to the server and forwards the NRR to the App.
app.post('/resolveWrite', async (req, res) => {
    try {
        await ensureStarted();
        const {didU, uri, nc, hE, Y, h, hK, nro, nrr} = req.body ?? {};
        for (const [name, value] of Object.entries({didU, uri, nc, hE, Y, h, hK})) {
            if (typeof value !== 'string') {
                throw new Error(`Missing ${name} in the request body.`);
            }
        }

        const {kid} = splitKid(Y);
        const appKey = await loadTtpKey(kid);
        if (!appKey) {
            throw new Error(`Unknown K_at key id ${kid}.`);
        }
        const didA = appKey.cssDid;

        // The requesting server is the one that signed the NRR.
        const serverSignature = await verifyCommitmentCredential(nrr);
        const wrapped = unwrapWriteKey(appKey.key, Y);
        if (wrapped.didV !== serverSignature.issuer || wrapped.nc !== nc || wrapped.hE !== hE) {
            throw new Error('Y is not bound to the requesting server, the submitted nonce and the submitted H(E).');
        }
        if (hashKey(wrapped.kW) !== hK) {
            throw new Error('The key wrapped in Y does not match h_K.');
        }

        const commitment = computeWriteCommitment({didA, didV: wrapped.didV, didU, uri, nc, hE, Y, h, hK});
        const appSignature = await verifyCommitmentCredential(nro);
        if (appSignature.issuer !== didA || appSignature.commitment !== commitment) {
            throw new Error('The NRO is not a signature of the app on C.');
        }
        if (serverSignature.commitment !== commitment) {
            throw new Error('The NRR is not a signature of the server on C.');
        }

        const nrrRecord = await nrrGraphService.storeReceivedNrr({
            messageHash: commitment,
            receivedAt: new Date().toISOString(),
            signedResource: nrr,
        });

        // Releasing K_W never waits for the App: it may be offline, or a party to the dispute.
        forwardNrrToApp(appKey, nrr, uri, commitment).catch((error) => {
            console.error(`Could not forward the NRR for commitment ${commitment} to the app`, error);
        });

        res.status(200).json({
            keyForDecrypt: toBase64Url(wrapped.kW),
            commitment,
            nrrRecordId: nrrRecord.id,
        });
    } catch (error) {
        console.error('TTP write resolution error', error);
        res.status(400).json({
            error: error.message ?? 'Unable to resolve the non-repudiable write.',
        });
    }
});

app.listen(PORT, (error) => {
        if (!error)
            console.log("Server is Successfully Running, and App is listening on port " + PORT)
        else
            console.log("Error occurred, server can't start", error);
    }
);


async function readTtpKeys() {
    try {
        return JSON.parse(await fs.promises.readFile(TTP_KEYS_PATH, 'utf8'));
    } catch (error) {
        if (error.code === 'ENOENT') {
            return {};
        }
        throw error;
    }
}

async function saveTtpKey({kid, key, cssDid, receiptEndpoint}) {
    const keys = await readTtpKeys();
    keys[kid] = {key: toBase64Url(key), cssDid, receiptEndpoint, createdAt: new Date().toISOString()};
    await fs.promises.mkdir(path.dirname(TTP_KEYS_PATH), {recursive: true});
    await fs.promises.writeFile(TTP_KEYS_PATH, JSON.stringify(keys, null, 2), {encoding: 'utf8', mode: 0o600});
}

async function loadTtpKey(kid) {
    const entry = (await readTtpKeys())[kid];
    return entry
        ? {kid, key: fromBase64Url(entry.key), cssDid: entry.cssDid, receiptEndpoint: entry.receiptEndpoint}
        : undefined;
}

// w7: the NRR of the server travels to the App sealed under K_at, so the App knows it comes from this TTP.
async function forwardNrrToApp({kid, key, receiptEndpoint}, nrr, uri, commitment) {
    if (!receiptEndpoint) {
        throw new Error('The app did not register an endpoint for the NRR.');
    }
    const receipt = `${kid}.${seal(key, Buffer.from(JSON.stringify({nrr, uri, commitment}), 'utf8'), TAG_TTP_WRITE_RECEIPT)}`;
    const response = await fetch(receiptEndpoint, {
        method: 'POST',
        headers: {'content-type': 'application/json'},
        body: JSON.stringify({receipt}),
    });
    if (!response.ok) {
        throw new Error(`The app rejected the forwarded NRR with ${response.status}: ${await response.text()}`);
    }
}

// m16 = NRR_i: only the NRR, protected by the channel (HTTPS) and not sealed under K_ttp; the URI is the
// target of the request, and the CSS checks that the NRR names this TTP.
async function forwardNrrToCss(nrr, uri) {
    const receipt = JSON.stringify(nrr);
    const originalUrl = new URL(uri);
    const internalUrl = new URL(uri);
    const internalBase = new URL(CSS_INTERNAL_BASE);
    internalUrl.protocol = internalBase.protocol;
    internalUrl.host = internalBase.host;

    // Same X-Forwarded-* convention the app uses, so the CSS resolves the original resource identifier.
    const response = await fetch(internalUrl.toString(), {
        headers: {
            ttpreceipt: receipt,
            'x-forwarded-host': originalUrl.host,
            'x-forwarded-proto': originalUrl.protocol.replace(':', ''),
        },
    });
    if (!response.ok) {
        throw new Error(`The CSS rejected the forwarded NRR with ${response.status}: ${await response.text()}`);
    }
}

async function signWithDidKey(data) {
    return signWithDid(agent, TTP_DID, data);
}

async function verifyDidSignature(did, data, signature) {
    return verifyDidSignatureWithAgent(agent, did, data, signature);
}

// Verifies an NRO/NRR credential and extracts its issuer, the commitment C it signs (credentialSubject.signedHash)
// and, for an NRR of a read, its tag and the DID of the TTP it names.
async function verifyCommitmentCredential(signed) {
    const {issuer, commitment, nrrTag, trustedThirdParty} = await verifyCommitmentCredentialWithAgent(agent, signed);
    return {issuer, commitment, nrrTag, trustedThirdParty};
}

function parseJsonIfNeeded(value) {
    if (typeof value !== 'string') {
        return value;
    }

    try {
        return JSON.parse(value);
    } catch {
        return value;
    }
}
