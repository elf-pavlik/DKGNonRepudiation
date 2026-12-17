// Shared Credo 0.7 agent setup for the VERA demo services (app, wallet, TTP, issuer).
//
// This file is copied verbatim into each service by its Dockerfile (like vera-crypto.js): keep a single
// source here, in lib/. It needs the VERA fork of @credo-ts/core and @credo-ts/didcomm (lib/credo-ts-*-0.7.5.tgz),
// which add the double-signed presentation requests and presentations, requestACP, and the binding of a DID
// exchange request to its public DID.
//
// Credo 0.7 is published as ES modules only: requiring it from CommonJS needs Node >= 22.12.

const {
    Agent,
    ClaimFormat,
    ConsoleLogger,
    DidsModule,
    JsonTransformer,
    KeyDidResolver,
    Kms,
    LogLevel,
    PeerDidResolver,
    TypedArrayEncoder,
    W3cCredential,
    W3cCredentialsModule,
    W3cJsonLdVerifiableCredential,
    WebDidResolver,
    defaultDocumentLoader,
    getPublicJwkFromVerificationMethod,
    parseDid,
} = require('@credo-ts/core')
const {
    DidCommAutoAcceptCredential,
    DidCommAutoAcceptProof,
    DidCommCredentialV2Protocol,
    DidCommDifPresentationExchangeProofFormatService,
    DidCommHttpOutboundTransport,
    DidCommJsonLdCredentialFormatService,
    DidCommModule,
    DidCommProofV2Protocol,
} = require('@credo-ts/didcomm')
const {agentDependencies, DidCommHttpInboundTransport} = require('@credo-ts/node')
const {AskarModule, transformPrivateKeyToPrivateJwk} = require('@credo-ts/askar')
const {askarNodeJS} = require('@openwallet-foundation/askar-nodejs')

const SIGNATURE_PROOF_TYPE = 'Ed25519Signature2018'

// JSON-LD contexts the VERA exchanges use, served locally (from lib/vera-contexts, copied next to this file)
// instead of fetched: did-host uses a self-signed certificate, and signing must not depend on the network.
const VERA_CONTEXT_FILES = {
    'https://privateclinic.solidcommunity.net/public/NonRepudiationContext.jsonld': 'NonRepudiationContext.jsonld',
    'https://secureapp.solidcommunity.net/public/NonRepudiationContext.jsonld': 'NonRepudiationContext.jsonld',
    'https://bboi.solidcommunity.net/public/schemas/2024/presexchange.jsonld': 'presexchange.jsonld',
    'https://bboi.solidcommunity.net/public/schemas/2024/protocol.jsonld': 'protocol.jsonld',
    'https://bboi.solidcommunity.net/public/schemas/2024/wrappedvp.jsonld': 'wrappedvp.jsonld',
    'https://bboi.solidcommunity.net/public/schemas/2024/wrappedvpr.jsonld': 'wrappedvpr.jsonld',
    'https://www.w3.org/2018/credentials/examples/v1': 'credentials-examples-v1.jsonld',
}

/** Loads the VERA JSON-LD contexts from a directory (default: vera-contexts next to this file). */
function loadVeraContexts(directory = require('path').join(__dirname, 'vera-contexts')) {
    const fs = require('fs')
    const path = require('path')
    const contexts = {}
    for (const [url, file] of Object.entries(VERA_CONTEXT_FILES)) {
        const filePath = path.join(directory, file)
        if (fs.existsSync(filePath)) contexts[url] = JSON.parse(fs.readFileSync(filePath, 'utf8'))
    }
    return contexts
}

/**
 * Builds (but does not initialize) an agent with DIDComm (connections, out-of-band, proofs with DIF
 * Presentation Exchange, credentials with JSON-LD), an Askar store and the KMS.
 *
 * @param {object} options
 * @param {{id: string, key: string}} options.store - Askar store id and key (the former walletConfig).
 * @param {string[]} options.endpoints - DIDComm endpoints of this agent.
 * @param {number} [options.inboundPort] - Port of the DIDComm HTTP inbound transport.
 * @param {object} [options.inboundApp] - Express app to mount the inbound transport on (instead of a port).
 * @param {Record<string, object>} [options.contexts] - JSON-LD contexts served locally, by URL.
 * @param {boolean} [options.autoAcceptProofs] - Accept presentations whose content matches the request.
 */
function createVeraAgent({store, endpoints, inboundPort, inboundApp, contexts = loadVeraContexts(), logLevel = LogLevel.Info}) {
    const inbound = inboundPort || inboundApp
        ? [new DidCommHttpInboundTransport({port: inboundPort, app: inboundApp})]
        : []

    return new Agent({
        // The DIDComm label is set per invitation (createInvitation / receiveInvitation).
        config: {
            logger: new ConsoleLogger(logLevel),
        },
        dependencies: agentDependencies,
        modules: {
            didcomm: new DidCommModule({
                endpoints,
                transports: {
                    inbound,
                    outbound: [new DidCommHttpOutboundTransport()],
                },
                connections: {autoAcceptConnections: true},
                credentials: {
                    autoAcceptCredentials: DidCommAutoAcceptCredential.Never,
                    credentialProtocols: [
                        new DidCommCredentialV2Protocol({credentialFormats: [new DidCommJsonLdCredentialFormatService()]}),
                    ],
                },
                proofs: {
                    autoAcceptProofs: DidCommAutoAcceptProof.ContentApproved,
                    proofProtocols: [
                        new DidCommProofV2Protocol({proofFormats: [new DidCommDifPresentationExchangeProofFormatService()]}),
                    ],
                },
            }),
            dids: new DidsModule({
                resolvers: [new WebDidResolver(), new KeyDidResolver(), new PeerDidResolver()],
            }),
            w3cCredentials: new W3cCredentialsModule({
                documentLoader: (agentContext) => defaultDocumentLoader(agentContext, contexts),
            }),
            askar: new AskarModule({
                askar: askarNodeJS,
                store,
            }),
        },
    })
}

/**
 * Imports the Ed25519 key of a did:web (from its 32-byte seed) into the KMS and the DID itself, with its
 * document resolved from did-host. Idempotent: re-importing on every start is fine.
 *
 * @returns {Promise<{did: string, verificationMethodId: string, kmsKeyId: string}>}
 */
async function importDidWeb(agent, did, seed) {
    const {privateJwk} = transformPrivateKeyToPrivateJwk({
        type: {kty: 'OKP', crv: 'Ed25519'},
        privateKey: TypedArrayEncoder.fromUtf8String(seed),
    })

    let kmsKeyId
    try {
        ;({keyId: kmsKeyId} = await agent.kms.importKey({privateJwk}))
    } catch (error) {
        // Already imported: the key id is derived from the public key.
        kmsKeyId = Kms.PublicJwk.fromPublicJwk(Kms.publicJwkFromPrivateJwk(privateJwk)).legacyKeyId
        if (!(await agent.kms.getPublicKey({keyId: kmsKeyId}).catch(() => undefined))) throw error
    }

    const {didDocument} = await agent.dids.resolve(did, {useCache: false})
    if (!didDocument) throw new Error(`Unable to resolve ${did}`)
    const verificationMethod = didDocument.verificationMethod?.[0]
    if (!verificationMethod) throw new Error(`No verification method in ${did}`)

    await agent.dids.import({
        did,
        didDocument,
        overwrite: true,
        keys: [{didDocumentRelativeKeyId: `#${verificationMethod.id.split('#')[1]}`, kmsKeyId}],
    })

    return {did, verificationMethodId: verificationMethod.id, kmsKeyId}
}

/** Signs bytes with the KMS key of one of our DIDs (e.g. the halves of the K_ttp / K_at exchange). */
async function signWithDid(agent, did, data) {
    const {didDocument, keys} = await agent.dids.resolveCreatedDidDocumentWithKeys(did)
    const kmsKeyId = keys?.[0]?.kmsKeyId
    if (!kmsKeyId) throw new Error(`No key of ${didDocument.id} in the KMS`)
    const {signature} = await agent.kms.sign({keyId: kmsKeyId, algorithm: 'EdDSA', data: Uint8Array.from(data)})
    return Buffer.from(signature)
}

/** Verifies a signature with the first verification method of a (resolved) DID. */
async function verifyDidSignature(agent, did, data, signature) {
    const didDocument = await agent.dids.resolveDidDocument(did)
    const verificationMethod = didDocument.verificationMethod?.[0]
    if (!verificationMethod) throw new Error(`No verification method found for ${did}.`)
    const publicJwk = getPublicJwkFromVerificationMethod(verificationMethod)
    const {verified} = await agent.kms.verify({
        key: {publicJwk: publicJwk.toJson()},
        algorithm: 'EdDSA',
        data: Uint8Array.from(data),
        signature: Uint8Array.from(signature),
    })
    return verified
}

/**
 * Tags of the NRR of a read (ProVerif model of 10 December): NRR_1 is given to the CSS (m13); NRR_2 to the
 * TTP when the App goes there before sending any NRR to the CSS, NRR_3 when it goes there after having sent
 * NRR_1. NRR_2 and NRR_3 also carry the DID of the TTP they are given to (`trustedThirdParty`), the one the
 * TTP sent over the channel to the App: NRR_i = sig((NRR_tag_i, DID_T, C), sk_A), i = 2, 3.
 */
const NRR_TAG = Object.freeze({CSS: 'NRR_1', TTP_BEFORE_CSS: 'NRR_2', TTP_AFTER_CSS: 'NRR_3'})

/**
 * Issues sig(C, sk) as a JSON-LD credential: the NRO / NRR of the VERA exchanges. The subject is the other
 * party, and `signedHash` is the commitment C. The NRR of a read also carries `nrrTag` and, for NRR_2 and
 * NRR_3, `trustedThirdParty` (DID_T), so the signature covers them.
 */
async function issueCommitmentCredential(agent, {issuerDid, verificationMethodId, subjectId, commitment, type, contextUrl, nrrTag, trustedThirdParty}) {
    const credential = JsonTransformer.fromJSON({
        '@context': ['https://www.w3.org/2018/credentials/v1', contextUrl],
        id: `urn:uuid:${require('crypto').randomUUID()}`,
        type: ['VerifiableCredential', type],
        issuer: issuerDid,
        issuanceDate: new Date().toISOString().replace(/\.\d{3}Z$/, 'Z'),
        credentialSubject: {
            id: subjectId,
            signedHash: commitment,
            ...(nrrTag === undefined ? {} : {nrrTag}),
            ...(trustedThirdParty === undefined ? {} : {trustedThirdParty}),
        },
    }, W3cCredential)

    const signed = await agent.w3cCredentials.signCredential({
        format: ClaimFormat.LdpVc,
        credential,
        proofType: SIGNATURE_PROOF_TYPE,
        verificationMethod: verificationMethodId,
    })
    return signed.toJson()
}

/**
 * Verifies an NRO / NRR credential and returns its issuer, signer and the commitment C it signs, plus the
 * tag and the TTP of an NRR of a read (undefined when absent).
 */
async function verifyCommitmentCredential(agent, signed) {
    const json = typeof signed === 'string' ? JSON.parse(signed) : signed
    if (!json || typeof json !== 'object' || Array.isArray(json)) {
        throw new Error('Expected a verifiable credential.')
    }

    const credential = JsonTransformer.fromJSON(json, W3cJsonLdVerifiableCredential)
    const result = await agent.w3cCredentials.verifyCredential({credential})
    if (!result.isValid) {
        throw new Error(result.error?.message ?? 'The credential could not be verified.')
    }

    const issuer = typeof json.issuer === 'string' ? json.issuer : json.issuer?.id
    const proof = Array.isArray(json.proof) ? json.proof[0] : json.proof
    const subject = Array.isArray(json.credentialSubject) ? json.credentialSubject[0] : json.credentialSubject
    const commitment = subject?.signedHash
    if (typeof issuer !== 'string' || typeof proof?.verificationMethod !== 'string' || typeof commitment !== 'string') {
        throw new Error('The credential does not carry an issuer, a proof and a signed commitment.')
    }
    if (parseDid(proof.verificationMethod).did !== issuer) {
        throw new Error('The credential is not signed with a key of its issuer.')
    }
    const nrrTag = typeof subject?.nrrTag === 'string' ? subject.nrrTag : undefined
    const trustedThirdParty = typeof subject?.trustedThirdParty === 'string' ? subject.trustedThirdParty : undefined
    return {issuer, signerId: proof.verificationMethod, commitment, nrrTag, trustedThirdParty, credential: json}
}

module.exports = {
    SIGNATURE_PROOF_TYPE,
    NRR_TAG,
    loadVeraContexts,
    createVeraAgent,
    importDidWeb,
    signWithDid,
    verifyDidSignature,
    issueCommitmentCredential,
    verifyCommitmentCredential,
}
