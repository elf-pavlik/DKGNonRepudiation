// Clinic app (DIDComm verifier towards the user, VERA app towards the server). Credo 0.7 (VERA fork),
// agent built by lib/vera-agent.js.
const {JsonTransformer, W3cJsonLdVerifiablePresentation, W3cPresentationRequest} = require('@credo-ts/core')
const {
    DidCommConnectionEventTypes,
    DidCommDidExchangeState,
    DidCommProofEventTypes,
    DidCommProofState,
} = require('@credo-ts/didcomm')
const {
    SIGNATURE_PROOF_TYPE,
    createVeraAgent,
    importDidWeb,
    issueCommitmentCredential,
    signWithDid,
    verifyCommitmentCredential: verifyCommitmentCredentialWithAgent,
    verifyDidSignature: verifyDidSignatureWithAgent,
    NRR_TAG,
} = require('./vera-agent')
const sys_config = require('config');

// This app's own identity (client DID) - override per replica via env so multiple demo-app
// instances (e.g. demo-app-1 / demo-app-2) can each present a different client DID and get
// matched against different ACP policies on the same resource. The wallet key itself already
// comes from NODE_CONFIG's wallet.seed_private_key per replica; this just makes the DID label
// that goes with it configurable too.
// NOTE: the verification-method key fragment (the `#z6Mk...` suffix used where this app signs
// wrapped presentations) is NOT derived from this env var - it still needs to match whatever key
// was actually generated from this replica's wallet seed. Update APP_DID_VERIFICATION_FRAGMENT
// too when giving a replica a real new DID/key pair.
const APP_DID = process.env.APP_DID || 'did:web:privateclinic.solidcommunity.net:public';
const APP_DID_VERIFICATION_FRAGMENT = process.env.APP_DID_VERIFICATION_FRAGMENT || 'z6Mkg4kRxcfvWfqTV86RdBKHjTks5thJe7R4xsGTs5zASrB7';
const APP_VERIFICATION_METHOD = `${APP_DID}#${APP_DID_VERIFICATION_FRAGMENT}`;
// The holder (user) and issuer DIDs this app expects to deal with - also configurable per
// replica, exposed to the browser via GET /api/identity instead of being hardcoded in main.js.
const HOLDER_DID = process.env.APP_HOLDER_DID || 'did:web:bboi.solidcommunity.net:public';
const ISSUER_DID = process.env.APP_ISSUER_DID || 'did:web:secureissuer.solidcommunity.net:public';

// Purely cosmetic per-replica branding (org name shown in the UI, accent colors), so different
// demo-app instances can visibly represent different organizations (e.g. a private vs a public
// hospital) even though they run the same code.
const ORG_NAME = process.env.APP_ORG_NAME || 'Private Clinic';
const ORG_EYEBROW = process.env.APP_ORG_EYEBROW || 'Private Clinic Gateway';
const THEME_PRIMARY = process.env.APP_THEME_PRIMARY || '#0a7c86';
const THEME_PRIMARY_STRONG = process.env.APP_THEME_PRIMARY_STRONG || '#075f68';

const QRCode = require('qrcode');
const fs = require('fs');
const path = require('path');

const express = require('express');
var bodyParser = require('body-parser');
const {NroGraphService} = require('./audit/NroGraphService');
function normalizeHostInvitationUrl(invitationUrl) {
    console.log("Normalizing invitation URL A: " + invitationUrl)
    const dockerHostGateway = process.env.DOCKER_HOST_GATEWAY || 'host.docker.internal'
    try {
        const parsedUrl = new URL(invitationUrl)
        if (['localhost', '127.0.0.1', '0.0.0.0'].includes(parsedUrl.hostname)) {
            parsedUrl.hostname = dockerHostGateway
            return parsedUrl.toString()
        }
    } catch (error) {
        console.warn(`Unable to normalize invitation URL: ${error.message}`)
    }
    return invitationUrl
}

function decodeBase64UrlUtf8(value) {
    const normalized = value.replace(/-/g, '+').replace(/_/g, '/');
    const padding = '='.repeat((4 - (normalized.length % 4)) % 4);
    return Buffer.from(normalized + padding, 'base64').toString('utf8');
}

function deserializeProofRequest(serializedProofRequest) {
    if (!serializedProofRequest) {
        return undefined;
    }

    if (typeof serializedProofRequest !== 'string') {
        return serializedProofRequest;
    }

    try {
        return JSON.parse(serializedProofRequest);
    } catch (error) {
        try {
            return JSON.parse(decodeBase64UrlUtf8(serializedProofRequest));
        } catch (decodeError) {
            throw new Error('Unable to deserialize the proof request from the DIDComm header.');
        }
    }
}

function populateRequestBodyFromProofRequest(requestBody) {
    const proofRequest = deserializeProofRequest(requestBody.vpr ?? requestBody.proofRequest);
    if (!proofRequest) {
        return undefined;
    }

    const requestAcp = proofRequest.presentation_definition?.requestACP ?? {};
    requestBody.vpr = JSON.stringify(proofRequest);
    requestBody.challenge ??= proofRequest.options?.challenge;
    requestBody.domain ??= proofRequest.options?.domain;
    requestBody.target ??= requestAcp.target;
    requestBody.owner ??= requestAcp.owner;
    requestBody.issuer ??= requestAcp.issuer;
    requestBody.creator ??= requestAcp.creator;
    requestBody.client ??= requestAcp.client;
    requestBody.agent ??= requestAcp.agent;
    requestBody.resource ??= requestAcp.target;

    if (requestBody.input_descriptors === undefined && proofRequest.presentation_definition?.input_descriptors) {
        requestBody.input_descriptors = JSON.stringify(proofRequest.presentation_definition.input_descriptors);
    }

    return proofRequest;
}

function runAsyncTask(label, task) {
    setImmediate(() => {
        void Promise.resolve()
            .then(task)
            .catch((error) => {
                console.error(`[${label}] ${error.stack || error.message}`)
            })
    })
}

// Verification method of this app's did:web, set once its key is imported into the KMS.
let appVerificationMethodId = APP_VERIFICATION_METHOD

const initializeAppAgent = async (endPoint) => {
    const agent = createVeraAgent({
        label: ORG_NAME,
        store: {id: sys_config.get('wallet.id'), key: sys_config.get('wallet.key')},
        endpoints: [endPoint],
        inboundPort: 3010,
    })
    await agent.initialize()

    const {verificationMethodId} = await importDidWeb(agent, APP_DID, sys_config.get('wallet.seed_private_key'))
    appVerificationMethodId = verificationMethodId
    console.log(`App ready as ${APP_DID} (${verificationMethodId})`)
    return agent
}

let agent

const NON_REPUDIATION_CONTEXT_URL = 'https://privateclinic.solidcommunity.net/public/NonRepudiationContext.jsonld';
// NRR of a read (signed by this app): a type defined by the NonRepudiation context (JSON-LD safe mode).
const APP_NRR_CREDENTIAL_TYPE = 'NonRepudiableDestination';
const TTP_API_BASE = process.env.TTP_API_BASE || 'http://demo-ttp:8082';
const TTP_CHECK_RESOURCE_URL = `${TTP_API_BASE}/checkResource`;
// Where the TTP, once the channel with this app is up, sends its DID for NRR_2 / NRR_3.
const TTP_IDENTITY_URL = `${TTP_API_BASE}/identity`;
const TTP_DID = process.env.TTP_DID || 'did:web:raw.githubusercontent.com:biagioboi:DKGNonRepudiation:main:demo-ttp:config';
// Where the TTP reaches this app to forward the NRR of a write it resolved (w7), via the docker network.
const APP_INTERNAL_BASE = process.env.APP_INTERNAL_BASE || 'http://demo-app-1:8080';
const APP_NRO_CREDENTIAL_TYPE = 'NonRepudiableOrigin';
// The browser reaches the CSS via its published host/port (e.g. http://localhost:3002), but
// this backend runs inside its own container and must reach the CSS via the docker network
// instead - same pattern as TTP_API_BASE above.
const CSS_INTERNAL_BASE = process.env.CSS_INTERNAL_BASE || 'http://solid-css:3002';

// Rewrites a browser-facing CSS resource URL to the internal (docker network) origin,
// keeping path/query intact, for server-to-server calls from this backend.
function toInternalCssUrl(url) {
    try {
        const target = new URL(url);
        const internalBase = new URL(CSS_INTERNAL_BASE);
        target.protocol = internalBase.protocol;
        target.host = internalBase.host;
        return target.toString();
    } catch {
        return url;
    }
}

const nroGraphService = new NroGraphService({
    rootFilePath: path.join(__dirname, '..'),
});
const {
    TAG_KEX_CSS,
    TAG_KEX_TTP,
    TAG_TTP_WRITE_RECEIPT,
    toBase64Url,
    fromBase64Url,
    open,
    hashCiphertext,
    hashKey,
    computeCommitment,
    computeWriteCommitment,
    encryptResource,
    wrapWriteKey,
    splitKid,
    generateEphemeralKeyPair,
    keyExchangePayload,
    deriveTtpKey,
    decryptResource,
} = require('./vera-crypto');

async function startEverything() {
    agent = await initializeAppAgent(sys_config.get('wallet.endpoint'));
    //await activateListener(agent, false, true)
}

const {randomUUID} = require("crypto");
const app = express();
const PORT = 8080;
startEverything().then(result => {
    /* Empty */
})
app.use(express.static('public'))
const crypto = require("crypto");
app.use(express.json({limit: '50mb'}));
app.use(express.json({limit: '50mb'}));
app.use(bodyParser.json({limit: '50mb'}));
app.use(bodyParser.urlencoded({limit: '50mb',extended: true, parameterLimit: 50000}));

// Lets the browser pick up this replica's identity (agent/issuer/client DIDs) instead of
// hardcoding them in main.js - each demo-app replica can be configured with its own via
// APP_HOLDER_DID / APP_ISSUER_DID / APP_DID.
app.get('/api/identity', (req, res) => {
    res.json({
        agent: HOLDER_DID,
        issuer: ISSUER_DID,
        client: APP_DID,
        orgName: ORG_NAME,
        orgEyebrow: ORG_EYEBROW,
        themePrimary: THEME_PRIMARY,
        themePrimaryStrong: THEME_PRIMARY_STRONG,
    });
});

app.get('/.internal/nro-audit/query', async (req, res) => {
    try {
        const requestedResource = typeof req.query.resource === 'string' ? req.query.resource : undefined;
        const requesterDid = typeof req.query.requesterDid === 'string' ? req.query.requesterDid : undefined;
        const messageHash = typeof req.query.messageHash === 'string' ? req.query.messageHash : undefined;
        const issuerDid = typeof req.query.issuerDid === 'string' ? req.query.issuerDid : undefined;
        const records = await nroGraphService.findVerifiedNro({
            requestedResource,
            requesterDid,
            messageHash,
            issuerDid,
        });

        res.status(200).json({
            count: records.length,
            records,
        });
    } catch (error) {
        res.status(500).json({
            error: error.message ?? 'Unable to query the NRO audit graph.',
        });
    }
});

app.get('/', (req, res) => {
    res.status(200);
    //let url = `/index.html?user=${user}&application=${application}&vcissuer=${vcissuer}&nonce=${encodeURIComponent(nonce)}&domain=${domain}&redirect_uri=${redirect_uri}&code=${encodeURIComponent(code)}`;
    let url = 'index.html'
    res.redirect(url);
});

// The wallet connects with its public did:web (DID exchange with `ourDid`), and the VERA fork of Credo
// accepts the request only if it is sent with a key of that DID: theirDid is the authenticated DID of the
// user. A did:peer means the wallet did not present a public DID.
function extractTheirPublicDid(connectionRecord) {
    const theirDid = connectionRecord?.theirDid
    return theirDid && !theirDid.startsWith('did:peer:') ? theirDid : undefined;
}

// Waits for the wallet to complete the DID Exchange for the given OOB invitation and reports
// back the DID it authenticated with. Used by the frontend to learn *who* is connecting before
// ever asking the CSS for a resource, instead of assuming a single hardcoded patient DID.
app.get('/connectionIdentity', async (req, res) => {
    const oobId = req.query.connectionId;
    if (!oobId) {
        res.status(400).json({error: 'Missing connectionId.'});
        return;
    }

    const respondIfCompleted = (connectionRecord) => {
        if (res.headersSent || !connectionRecord || connectionRecord.state !== DidCommDidExchangeState.Completed) {
            return false;
        }
        const did = extractTheirPublicDid(connectionRecord);
        if (!did) {
            res.status(422).json({error: 'The wallet did not present an authenticated DID during connection.'});
        } else {
            res.json({did});
        }
        return true;
    };

    const handleConnectionStateChanged = ({payload}) => {
        runAsyncTask('demo-app connection identity listener', async () => {
            if (payload.connectionRecord.outOfBandId !== oobId) return;
            if (respondIfCompleted(payload.connectionRecord)) {
                agent.events.off(DidCommConnectionEventTypes.DidCommConnectionStateChanged, handleConnectionStateChanged);
            }
        });
    };
    agent.events.on(DidCommConnectionEventTypes.DidCommConnectionStateChanged, handleConnectionStateChanged);
    res.on('close', () => agent.events.off(DidCommConnectionEventTypes.DidCommConnectionStateChanged, handleConnectionStateChanged));

    // The connection may already be Completed by the time this is polled/awaited.
    const existing = (await agent.didcomm.connections.findAllByOutOfBandId(oobId))
        .find((connection) => connection.state === DidCommDidExchangeState.Completed);
    if (respondIfCompleted(existing)) {
        agent.events.off(DidCommConnectionEventTypes.DidCommConnectionStateChanged, handleConnectionStateChanged);
    }
});

app.get('/generateInvitation', async (req, res) => {
    res.status(200);

    const outOfBandRecord = await agent.didcomm.oob.createInvitation({
        label: ORG_NAME,
        autoAcceptConnection: true,
        handshake: true,
        invitationDid: APP_DID,
    })

    const invitationUrl = outOfBandRecord.outOfBandInvitation.toUrl({domain: sys_config.get('wallet.endpoint')})
    let qrcode_png
    await QRCode.toDataURL(invitationUrl, {version: 22}).then(qrcode_generated => {
        qrcode_png = qrcode_generated
    })
    res.json({url: invitationUrl, connectionId: outOfBandRecord.id, qrcode: qrcode_png})
});

async function ourListener(payload, requestBody, onFlowReady, onProofReady) {
    if (payload.connectionRecord.state === DidCommDidExchangeState.Completed) {
        if (payload.connectionRecord.outOfBandId !== requestBody.connectionId) return

        onFlowReady()
        const proofConnectionId = payload.connectionRecord.id

        const handleProofStateChanged = ({payload: proofPayload}) => {
            runAsyncTask('demo-app proof completion listener', async () => {
                if (proofPayload.proofRecord.connectionId !== proofConnectionId) return
                if (proofPayload.proofRecord.state !== DidCommProofState.Done) return
                if (proofPayload.proofRecord.isVerified !== true) return

                /* We are sure that the presentation has been signed and contains the same challenge and we can now produce a new VP containing our singature or maybe not*/
                let entire_vp = await agent.didcomm.proofs.getFormatData(proofPayload.proofRecord.id)

                const presentationParsed = JsonTransformer.fromJSON(entire_vp.presentation.presentationExchange, W3cJsonLdVerifiablePresentation);
                let wrapPresentation = true;
                let presentationToSend = presentationParsed
                if (wrapPresentation) {
                    let wrappedVP = await agent.w3cCredentials.createPresentationWrapper({
                        id: `urn:uuid:${randomUUID()}`,
                        // The holder's presentation as received: the app signs it verbatim.
                        vp: entire_vp.presentation.presentationExchange,
                    })
                    // The app signs the holder's presentation, bound to the same challenge and domain.
                    presentationToSend = await agent.w3cCredentials.signWrappedPresentation({
                        presentation: wrappedVP,
                        verificationMethod: appVerificationMethodId,
                        challenge: presentationParsed.proof.challenge,
                        domain: presentationParsed.proof.domain,
                        proofType: SIGNATURE_PROOF_TYPE,
                    })
                }

                agent.events.off(DidCommProofEventTypes.ProofStateChanged, handleProofStateChanged)

                await onProofReady?.(presentationToSend)
            })
        }

        agent.events.on(DidCommProofEventTypes.ProofStateChanged, handleProofStateChanged)

        try {
        if (requestBody.vpr === undefined) {
            const proof_request = await agent.didcomm.proofs.requestProof({
                protocolVersion: 'v2',
                connectionId: proofConnectionId,
                proofFormats: {
                    presentationExchange: {
                        type: ["VerifiablePresentationRequest"],
                        '@context': ["https://bboi.solidcommunity.net/public/schemas/2024/presexchange.jsonld"],
                        presentationDefinition: {
                            "id": "32f54163-7166-48f1-93d8-ff217bdb0653",
                            "input_descriptors": JSON.parse(requestBody.input_descriptors),
                            "format": { // Which format we want for the signature? Currently, we are using ldp_vp
                                "ldp_vc": {
                                    "proof_type": [
                                        "JsonWebSignature2020",
                                        "Ed25519Signature2018",
                                    ]
                                },
                                "ldp_vp": {
                                    "proof_type": ["Ed25519Signature2018"]
                                },
                            },
                            "requestACP": {
                                "type": ["ACPContext"],
                                "target": requestBody.target,
                                "agent": requestBody.agent,
                                "creator": requestBody.creator,
                                "owner": requestBody.owner,
                                "client": requestBody.client,
                                "issuer": requestBody.issuer
                            }
                        },
                        options: {
                            challenge: requestBody.challenge,
                            domain: requestBody.domain,
                        },
                    }

                }
            });
        } else {
            // The server's request, forwarded to the user wrapped with its ACP terms and signed by this app,
            // so that the user knows which app is asking (double-signed VPR).
            const vpr = JSON.parse(requestBody.vpr)
            const wrappedVpr = await agent.w3cCredentials.createPresentationRequestWrapper({
                id: `urn:uuid:${randomUUID()}`,
                vpr,
                termsAndCondition: vpr.presentation_definition.requestACP,
            })
            const wrappedVprSigned = await agent.w3cCredentials.signWrappedPresentationRequest({
                wrappedVPR: wrappedVpr,
                proofType: SIGNATURE_PROOF_TYPE,
                verificationMethod: appVerificationMethodId,
            })
            await agent.didcomm.proofs.requestProof({
                protocolVersion: 'v2',
                connectionId: proofConnectionId,
                proofFormats: {
                    presentationExchange: {
                        requestWrapper: wrappedVprSigned.toJSON(),
                    },
                },
            })

        }
        } catch (error) {
            agent.events.off(DidCommProofEventTypes.ProofStateChanged, handleProofStateChanged)
            throw error
        }

    }
}

app.post('/requestUserCredential', async (req, res) => {
    res.status(200);
    const requestBody = {...req.body}
    try {
        populateRequestBodyFromProofRequest(requestBody)
    } catch (error) {
        return res.status(400).json({
            error: error.message ?? 'Unable to deserialize the proof request.',
        })
    }
    let flowFinished = false


    /* Is the domain what we want for the request (VPR)? */
    /* To attach the listner only to the current connection, checks on outOfBandId field  */
    /*agent.events.on(OutOfBandEventTypes.HandshakeReused, async ({payload}) => {
            await agent.didcomm.connections.rotate({connectionId: payload.connectionRecord.id})
    });*/

    const removeFlowListeners = () => {
        agent.events.off(DidCommConnectionEventTypes.DidCommConnectionStateChanged, handleConnectionStateChanged)
    }

    // Guards against handling the same connection twice - it may already be Completed by the
    // time this endpoint runs (the frontend now establishes the wallet connection up front, via
    // /generateInvitation + /connectionIdentity, before ever asking the CSS for a proof request),
    // in which case the ConnectionStateChanged listener below would never fire on its own.
    let connectionHandled = false
    const handleConnectionReady = (connectionRecord) => {
        if (connectionHandled) return
        if (connectionRecord.outOfBandId !== requestBody.connectionId) return
        if (connectionRecord.state !== DidCommDidExchangeState.Completed) return
        connectionHandled = true

        runAsyncTask('demo-app request user credential connection listener', async () => {
            await ourListener({connectionRecord}, requestBody, () => {
                if (flowFinished) return
                flowFinished = true
                agent.events.off(DidCommConnectionEventTypes.DidCommConnectionStateChanged, handleConnectionStateChanged)
            }, async (proof) => {
                if (res.headersSent) return
                res.json(proof)
                removeFlowListeners()
            })
        })
    }

    const handleConnectionStateChanged = ({payload}) => handleConnectionReady(payload.connectionRecord)

    agent.events.on(DidCommConnectionEventTypes.DidCommConnectionStateChanged, handleConnectionStateChanged)
    res.on('close', removeFlowListeners)

    if (requestBody.connectionId) {
        const existingConnection = (await agent.didcomm.connections.findAllByOutOfBandId(requestBody.connectionId))
            .find((connection) => connection.state === DidCommDidExchangeState.Completed)
        if (existingConnection) {
            handleConnectionReady(existingConnection)
        }
    }
})

// Completes the non-repudiable release (paper Section 3.3): the browser already holds the response to a
// `vp`-authenticated GET, i.e. E (the body) and the `encryptedresource` header (Y, h, h_K, NRO), plus the
// VPR it answered. A header that still carries E (older servers) is accepted too.
// The app recomputes C, checks the NRO and obtains K_R either from the CSS, giving it NRR_1 (`signedresource`
// header), or from the TTP, giving it NRR_2 when `useTtp` is set (no NRR goes to the CSS) or NRR_3 when the
// CSS, after receiving NRR_1, fails to release a key matching h_K. NRR_2 / NRR_3 carry the DID of the TTP.
// It then decrypts E and checks it against h.
app.post('/completeNonRepudiableRelease', async (req, res) => {
    try {
        const {url, agent: didU, encryptedResource, E, vpr, useTtp} = req.body;
        const parsed = parseJsonIfNeeded(encryptedResource);
        const release = parsed && (parsed.E === undefined ? {...parsed, E} : parsed);
        const proofRequest = vpr ? deserializeProofRequest(vpr) : undefined;
        if (!url || !didU || !release || !proofRequest) {
            return res.status(400).json({error: 'Missing url, agent, vpr or encryptedResource.'});
        }
        if (typeof release.E !== 'string' || release.E.length === 0) {
            return res.status(400).json({error: 'Missing E (the body of the non-repudiable read).'});
        }

        const requestAcp = proofRequest.presentation_definition?.requestACP ?? {};
        if (requestAcp.target !== url) {
            throw new Error('The VPR does not refer to the requested resource.');
        }
        const context = {
            didV: requestAcp.owner,
            didA: APP_DID,
            didU,
            uri: url,
            nc: proofRequest.options?.challenge,
        };
        const {commitment, hE} = await verifyReleaseAndComputeCommitment(agent, release, context);
        await nroGraphService.storeVerifiedNro({
            nro: release.nro,
            requestedResource: url,
            requesterDid: APP_DID,
            messageHash: commitment,
            issuerDid: context.didV,
            verifiedAt: new Date().toISOString(),
        });
        let kR;
        let releasedBy = 'ttp';
        // First "To TTP?": with useTtp the app goes to the TTP before giving any NRR to the CSS (NRR_2).
        let ttpNrrTag = NRR_TAG.TTP_BEFORE_CSS;
        if (!useTtp) {
            try {
                // m13: NRR_1 = sig((NRR_tag_1, C), sk_A)
                const nrr1 = await createCommitmentCredential(context.didV, commitment, APP_NRR_CREDENTIAL_TYPE, {nrrTag: NRR_TAG.CSS});
                // Second "To TTP?": from here on NRR_1 may have reached the CSS, so the TTP gets NRR_3.
                ttpNrrTag = NRR_TAG.TTP_AFTER_CSS;
                kR = await requestKeyFromCss(url, nrr1);
                if (hashKey(kR) !== release.hK) {
                    throw new Error('The key released by the CSS does not match h_K.');
                }
                releasedBy = 'css';
            } catch (error) {
                console.warn(`[demo-app completeNonRepudiableRelease] CSS release failed, turning to the TTP: ${error.message}`);
                kR = undefined;
            }
        }
        if (kR === undefined) {
            kR = await requestKeyFromTtp({...context, hE, release, commitment, nrrTag: ttpNrrTag});
            if (hashKey(kR) !== release.hK) {
                throw new Error('The key released by the TTP does not match h_K.');
            }
        }

        // A key matching h_K that does not open E into a plaintext matching h is an inconsistent
        // release by the CSS: the stored NRO is the evidence of it.
        const {resource} = decryptResource(release.E, kR, release.h);
        res.json({content: resource, releasedBy, nrrTag: releasedBy === 'css' ? NRR_TAG.CSS : ttpNrrTag, commitment});
    } catch (error) {
        console.error(`[demo-app completeNonRepudiableRelease] ${error.stack || error.message}`);
        res.status(400).json({error: error.message ?? 'Unable to complete the non-repudiable release.'});
    }
})

// Non-repudiable write (paper Section 2.3.3): the browser already holds the VP for a `didvc` PUT/POST,
// plus the VPR it answered. The app encrypts the resource under a fresh K_W, wraps K_W for the TTP under
// K_at, signs the NRO on C_w and sends E, Y_w, h, h_K and the NRO to the server (w1). It verifies the NRR
// the server answers with (w2), and releases K_W (w3) - unless `withholdKey` is set, simulating an app
// that goes offline: the server then recovers K_W from the TTP, which forwards the NRR to this app (w7).
app.post('/completeNonRepudiableWrite', async (req, res) => {
    try {
        const {url, agent: didU, vpr, vp, content, contentType = 'text/plain', method = 'PUT', withholdKey} = req.body;
        const proofRequest = vpr ? deserializeProofRequest(vpr) : undefined;
        if (!url || !didU || !proofRequest || !vp || typeof content !== 'string') {
            return res.status(400).json({error: 'Missing url, agent, vpr, vp or content.'});
        }

        const requestAcp = proofRequest.presentation_definition?.requestACP ?? {};
        if (requestAcp.target !== url) {
            throw new Error('The VPR does not refer to the requested resource.');
        }
        const context = {
            didV: requestAcp.owner,
            didA: APP_DID,
            didU,
            uri: url,
            nc: proofRequest.options?.challenge,
        };

        const kAt = await ensureAppTtpKey();
        const {key: kW, E, hE, h, hK} = encryptResource(content);
        const Y = wrapWriteKey(kAt, kW, context.didV, context.nc, hE);
        const commitment = computeWriteCommitment({...context, hE, Y, h, hK});
        const nro = await createCommitmentCredential(context.didV, commitment, APP_NRO_CREDENTIAL_TYPE);

        // w1: E in the body, everything else in the `encryptedresource` header.
        const originalUrl = new URL(url);
        const forwardedHeaders = {
            'x-forwarded-host': originalUrl.host,
            'x-forwarded-proto': originalUrl.protocol.replace(':', ''),
        };
        const writeResponse = await fetch(toInternalCssUrl(url), {
            method,
            headers: {
                ...forwardedHeaders,
                'content-type': 'text/plain',
                vp: typeof vp === 'string' ? vp : JSON.stringify(vp),
                encryptedresource: JSON.stringify({Y, h, hK, nro, contentType}),
            },
            body: E,
        });
        const nrrHeader = writeResponse.headers.get('signedresource');
        if (writeResponse.status !== 202 || !nrrHeader) {
            throw new Error(`The server did not answer with an NRR (${writeResponse.status}): ${await writeResponse.text()}`);
        }

        // w2: the NRR must be a signature of the server on the same C_w.
        const nrr = JSON.parse(nrrHeader);
        const serverSignature = await verifyCommitmentCredential(agent, nrr);
        if (serverSignature.issuer !== context.didV || serverSignature.commitment !== commitment) {
            throw new Error('The NRR is not a signature of the server on C.');
        }
        await nroGraphService.storeVerifiedNro({
            nro: nrr,
            requestedResource: url,
            requesterDid: APP_DID,
            messageHash: commitment,
            issuerDid: context.didV,
            verifiedAt: new Date().toISOString(),
        });

        if (withholdKey) {
            return res.json({
                status: 'pending',
                commitment,
                message: 'K_W withheld: the server will recover it from the TTP, which forwards the NRR to this app.',
            });
        }

        // w3/w4: release K_W, the server applies the write.
        const keyResponse = await fetch(toInternalCssUrl(url), {
            method: 'POST',
            headers: {
                ...forwardedHeaders,
                keyfordecrypt: JSON.stringify({commitment, key: toBase64Url(kW)}),
            },
        });
        if (!keyResponse.ok) {
            throw new Error(`The server did not apply the write (${keyResponse.status}): ${await keyResponse.text()}`);
        }
        res.json({status: 'applied', serverStatus: keyResponse.status, commitment});
    } catch (error) {
        console.error(`[demo-app completeNonRepudiableWrite] ${error.stack || error.message}`);
        res.status(400).json({error: error.message ?? 'Unable to complete the non-repudiable write.'});
    }
})

// w7: the TTP forwards the NRR of a write it resolved, sealed under K_at.
app.post('/ttpWriteReceipt', async (req, res) => {
    try {
        const {kid, sealed} = splitKid(req.body?.receipt ?? '');
        const kAt = await ensureAppTtpKey();
        if (kid !== kAt.kid) {
            throw new Error(`Unknown K_at key id ${kid}.`);
        }
        const {nrr, uri, commitment} = JSON.parse(open(kAt.key, sealed, TAG_TTP_WRITE_RECEIPT).toString('utf8'));
        const serverSignature = await verifyCommitmentCredential(agent, nrr);
        if (serverSignature.commitment !== commitment) {
            throw new Error('The forwarded NRR does not sign the announced commitment.');
        }
        await nroGraphService.storeVerifiedNro({
            nro: nrr,
            requestedResource: uri,
            requesterDid: APP_DID,
            messageHash: commitment,
            issuerDid: serverSignature.issuer,
            verifiedAt: new Date().toISOString(),
        });
        console.log(`Stored the NRR forwarded by the TTP for commitment ${commitment}.`);
        res.status(200).json({stored: true});
    } catch (error) {
        console.error(`[demo-app ttpWriteReceipt] ${error.stack || error.message}`);
        res.status(400).json({error: error.message ?? 'Unable to store the forwarded NRR.'});
    }
})

// Setup phase of the write (paper Section 2.3.1): the app derives K_at with the TTP exactly as the CSS
// derives K_vt, through an authenticated ephemeral Diffie-Hellman signed with the did:web keys. Done once
// and cached. The app also registers where the TTP forwards the NRR of a resolved write.
let appTtpKeyPromise;
function ensureAppTtpKey() {
    if (!appTtpKeyPromise) {
        appTtpKeyPromise = performAppTtpKeyExchange().catch((error) => {
            appTtpKeyPromise = undefined;
            throw error;
        });
    }
    return appTtpKeyPromise;
}

async function performAppTtpKeyExchange() {
    const ephemeral = generateEphemeralKeyPair();
    const signature = await signWithAppDidKey(keyExchangePayload(TAG_KEX_CSS, APP_DID, ephemeral.publicKey));
    const response = await fetch(`${TTP_API_BASE}/keyExchange`, {
        method: 'POST',
        headers: {'content-type': 'application/json'},
        body: JSON.stringify({
            did: APP_DID,
            publicKey: ephemeral.publicKey,
            signature: toBase64Url(signature),
            receiptEndpoint: `${APP_INTERNAL_BASE}/ttpWriteReceipt`,
        }),
    });
    if (!response.ok) {
        throw new Error(`TTP key exchange failed with ${response.status}: ${await response.text()}`);
    }

    const body = await response.json();
    if (body.did !== TTP_DID || typeof body.publicKey !== 'string' || typeof body.signature !== 'string') {
        throw new Error('Malformed TTP key exchange response.');
    }
    const signedByTtp = await verifyDidSignature(
        TTP_DID,
        keyExchangePayload(TAG_KEX_TTP, TTP_DID, body.publicKey, ephemeral.publicKey),
        fromBase64Url(body.signature),
    );
    if (!signedByTtp) {
        throw new Error('The TTP key exchange response is not signed by the TTP.');
    }

    const kAt = deriveTtpKey(ephemeral.privateKey, body.publicKey, ephemeral.publicKey, body.publicKey);
    if (body.kid !== kAt.kid) {
        throw new Error('The TTP derived a different K_at key id.');
    }
    console.log(`K_at ${kAt.kid} established with ${TTP_DID}`);
    return kAt;
}

async function signWithAppDidKey(data) {
    return signWithDid(agent, APP_DID, data);
}

async function verifyDidSignature(did, data, signature) {
    return verifyDidSignatureWithAgent(agent, did, data, signature);
}

// sig(C, sk_A), issued as a credential whose subject is the server: the NRR of a read, or the NRO of a write.
// The NRR of a read also carries its tag and, for NRR_2 / NRR_3, the DID of the TTP.
async function createCommitmentCredential(didV, commitment, type, {nrrTag, trustedThirdParty} = {}) {
    return issueCommitmentCredential(agent, {
        issuerDid: APP_DID,
        verificationMethodId: appVerificationMethodId,
        subjectId: didV,
        commitment,
        type,
        contextUrl: NON_REPUDIATION_CONTEXT_URL,
        nrrTag,
        trustedThirdParty,
    });
}

// Verifies an NRO/NRR credential and extracts the commitment C it signs (credentialSubject.signedHash).
async function verifyCommitmentCredential(_agent, signed) {
    return verifyCommitmentCredentialWithAgent(agent, signed);
}

app.listen(PORT, (error) => {
        if (!error)
            console.log("Server is Successfully Running, and App is listening on port " + PORT)
        else
            console.log("Error occurred, server can't start", error);


    }
);


// Recomputes C from the received E, Y, h, h_K and from the identities and nonce of the VPR, and checks
// that the NRO is a signature of the CSS on that value.
async function verifyReleaseAndComputeCommitment(agent, release, context) {
    for (const [name, value] of Object.entries({...context, E: release?.E, Y: release?.Y, h: release?.h, hK: release?.hK})) {
        if (typeof value !== 'string') {
            throw new Error(`Missing ${name} for the non-repudiable release.`);
        }
    }

    const hE = hashCiphertext(release.E);
    const commitment = computeCommitment({...context, hE, Y: release.Y, h: release.h, hK: release.hK});
    const nro = await verifyCommitmentCredential(agent, release.nro);
    if (nro.issuer !== context.didV || nro.commitment !== commitment) {
        throw new Error('The NRO is not a signature of the CSS on C.');
    }

    return {commitment, hE};
}

async function requestKeyFromCss(url, nrr) {
    // Connect via the docker network, but tell the CSS the original Host/protocol via
    // X-Forwarded-*: the CSS resolves resource identifiers against the Host header (or
    // its Forwarded/X-Forwarded-Host override) - a raw `host` header can't be spoofed
    // through fetch() (forbidden by the Fetch spec even server-side), so use the
    // reverse-proxy convention CSS already supports instead (OriginalUrlExtractor).
    const originalUrl = new URL(url);
    const releaseResponse = await fetch(toInternalCssUrl(url), {
        headers: {
            signedresource: JSON.stringify(nrr),
            'x-forwarded-host': originalUrl.host,
            'x-forwarded-proto': originalUrl.protocol.replace(':', ''),
        },
    });
    if (!releaseResponse.ok) {
        throw new Error(await releaseResponse.text());
    }

    const keyForDecrypt = releaseResponse.headers.get('keyfordecrypt');
    if (!keyForDecrypt) {
        throw new Error('The CSS did not release a key.');
    }
    return fromBase64Url(keyForDecrypt);
}

// TTP Resolution: the TTP first sends its DID over the channel, which goes into
// NRR_i = sig((NRR_tag_i, DID_T, C), sk_A), i = 2, 3; then m15 carries everything the TTP needs to
// recompute C, but not the ciphertext E, and the TTP answers with K_R (m17).
async function requestKeyFromTtp({didV, didU, uri, nc, hE, release, commitment, nrrTag, ttpCheckResourceUrl = TTP_CHECK_RESOURCE_URL}) {
    const identityResponse = await fetch(TTP_IDENTITY_URL, {headers: {'Accept': 'application/json'}});
    if (!identityResponse.ok) {
        throw new Error(`The TTP did not send its identity (${identityResponse.status}).`);
    }
    const {did: didT} = await identityResponse.json();
    if (typeof didT !== 'string') {
        throw new Error('The TTP did not send its DID.');
    }
    const nrr = await createCommitmentCredential(didV, commitment, APP_NRR_CREDENTIAL_TYPE, {nrrTag, trustedThirdParty: didT});

    const response = await fetch(ttpCheckResourceUrl, {
        method: 'POST',
        headers: {
            'Accept': 'application/json',
            'Content-Type': 'application/json',
        },
        body: JSON.stringify({
            didU,
            uri,
            nc,
            hE,
            Y: release.Y,
            h: release.h,
            hK: release.hK,
            nro: release.nro,
            nrr,
        }),
    });

    let responseJson = {};
    try {
        responseJson = await response.json();
    } catch {
        responseJson = {};
    }

    if (!response.ok) {
        throw new Error(responseJson.error || `TTP checkResource failed with status ${response.status}.`);
    }
    if (typeof responseJson.keyForDecrypt !== 'string') {
        throw new Error('The TTP did not release a key.');
    }

    return fromBase64Url(responseJson.keyForDecrypt);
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
