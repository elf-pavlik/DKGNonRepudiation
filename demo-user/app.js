// Patient wallet (DIDComm holder). Credo 0.7 (VERA fork), agent built by lib/vera-agent.js.
const {
    DidCommConnectionEventTypes,
    DidCommCredentialEventTypes,
    DidCommCredentialState,
    DidCommDidExchangeState,
    DidCommProofEventTypes,
    DidCommProofState,
} = require('@credo-ts/didcomm')
const sys_config = require('config');
const http = require('http')
const fs = require('fs')
const path = require('path')
const {createVeraAgent, importDidWeb} = require('./vera-agent')

const holderPublicDid = process.env.DEMO_USER_PUBLIC_DID || 'did:web:bboi.solidcommunity.net:public'
// Label sent to the other party in DID exchange requests.
const WALLET_LABEL = 'Patient Wallet'
let holderDidDocumentJson
let holderVerificationMethodId

function normalizeHostInvitationUrl(invitationUrl) {
    console.log("Normalizing invitation URL: " + invitationUrl)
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

let current_connection = {
    label: undefined,
    did: undefined,
    connection_id: undefined
}

let walletAgent
const walletState = {
    ready: false,
    did: undefined,
    currentConnection: current_connection,
    activities: [],
    credentialOffers: {},
    proofRequests: {},
}

function addActivity(type, message, details = undefined) {
    walletState.activities.unshift({
        id: `${Date.now()}-${Math.random().toString(16).slice(2)}`,
        type,
        message,
        details,
        createdAt: new Date().toISOString(),
    })
    walletState.activities = walletState.activities.slice(0, 50)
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

async function requestCredentialFromSecureIssuer(agent, issuerBaseUrl) {
    const invitationEndpoint = new URL('/generateInvitation', issuerBaseUrl).toString()
    const response = await fetch(invitationEndpoint)

    let responseJson = {}
    try {
        responseJson = await response.json()
    } catch (error) {
        responseJson = {}
    }

    if (!response.ok) {
        throw new Error(responseJson.error || `Issuer request failed with status ${response.status}.`)
    }

    if (!responseJson.url) {
        throw new Error('Issuer did not provide an invitation URL.')
    }

    const normalizedInvitationUrl = normalizeHostInvitationUrl(responseJson.url)
    const invitation = await agent.didcomm.oob.receiveInvitationFromUrl(normalizedInvitationUrl, {ourDid: holderPublicDid, label: WALLET_LABEL})

    addActivity('issuer-request', 'Credential requested from secure issuer.', {
        issuerBaseUrl,
        connectionId: invitation?.connectionRecord?.id,
        invitationUrl: responseJson.url,
        normalizedInvitationUrl,
    })

    return {
        connectionId: invitation?.connectionRecord?.id,
        invitationUrl: responseJson.url,
        normalizedInvitationUrl,
    }
}

function snapshotConnection(connectionRecord) {
    if (!connectionRecord) {
        return {
            id: undefined,
            did: undefined,
            invitationDid: undefined,
            label: undefined,
        }
    }

    return {
        id: connectionRecord.id,
        did: connectionRecord.did,
        invitationDid: connectionRecord.invitationDid,
        label: connectionRecord.theirLabel,
    }
}

function getCredentialSummary(credential) {
    const types = Array.isArray(credential?.type) ? credential.type.filter((type) => type !== 'VerifiableCredential') : []
    const issuer = typeof credential?.issuer === 'string' ? credential.issuer : credential?.issuer?.id
    const subject = Array.isArray(credential?.credentialSubject)
        ? credential.credentialSubject[0]
        : credential?.credentialSubject

    return {
        issuer,
        types,
        subject,
    }
}

function getCredentialSubjectId(credential) {
    const subject = Array.isArray(credential?.credentialSubject)
        ? credential.credentialSubject[0]
        : credential?.credentialSubject

    return subject?.id
}

function sortByCreatedAtDescending(left, right) {
    const leftTimestamp = new Date(left?.createdAt ?? 0).getTime()
    const rightTimestamp = new Date(right?.createdAt ?? 0).getTime()
    return rightTimestamp - leftTimestamp
}

function serializeStoredCredential(record) {
    const credential = record?.encoded
    const summary = getCredentialSummary(credential)

    return {
        id: record.id,
        recordId: record.id,
        credentialId: credential?.id,
        claimFormat: credential?.claimFormat,
        issuer: summary.issuer,
        types: summary.types,
        subjectId: getCredentialSubjectId(credential),
        summary,
        createdAt: record.createdAt,
        credential,
    }
}

async function getWalletSnapshot(agent) {
    const credentialRecords = agent
        ? await agent.w3cCredentials.getAll()
        : []

    const credentials = credentialRecords
        .slice()
        .sort(sortByCreatedAtDescending)
        .map(serializeStoredCredential)

    return {
        ...walletState,
        credentials,
        stats: {
            credentials: credentials.length,
            pendingOffers: Object.keys(walletState.credentialOffers).length,
            pendingProofs: Object.keys(walletState.proofRequests).length,
            activities: walletState.activities.length,
        },
        updatedAt: new Date().toISOString(),
    }
}

async function buildProofRequestState(agent, proofRecord) {
    const proofRecordId = proofRecord.id
    const formatData = await agent.didcomm.proofs.getFormatData(proofRecordId)

    return {
        id: proofRecordId,
        connection: snapshotConnection({
            id: proofRecord.connectionId,
            did: current_connection.did,
            invitationDid: current_connection.invitationDid,
            theirLabel: current_connection.label,
        }),
        acpRequest: getACPRequest(formatData),
        areRequirementsSatisfied: false,
        requirements: [],
        availableCredentials: [],
        isLoadingCredentials: true,
        credentialsLoadError: undefined,
        createdAt: new Date().toISOString(),
    }
}

async function loadProofRequestCredentials(agent, proofRecordId) {
    const credentialsForRequest = await agent.didcomm.proofs.getCredentialsForRequest({
        proofExchangeRecordId: proofRecordId,
    })
    const presentationExchange = credentialsForRequest.proofFormats.presentationExchange
    const availableCredentialsById = {}

    for (const requirement of presentationExchange.requirements) {
        for (const submissionEntry of requirement.submissionEntry) {
            for (const credentialEntry of submissionEntry.verifiableCredentials) {
                const credentialRecord = credentialEntry.credentialRecord
                const credentialSubjectId = getCredentialSubjectId(credentialRecord.encoded)

                if (credentialSubjectId && credentialSubjectId !== holderPublicDid) {
                    continue
                }

                const existing = availableCredentialsById[credentialRecord.id]
                const descriptor = {
                    id: submissionEntry.inputDescriptorId,
                    name: submissionEntry.name,
                    purpose: submissionEntry.purpose,
                }

                if (existing) {
                    existing.descriptors.push(descriptor)
                    continue
                }

                availableCredentialsById[credentialRecord.id] = {
                    id: credentialRecord.id,
                    type: credentialEntry.claimFormat,
                    credential: credentialRecord.encoded,
                    summary: getCredentialSummary(credentialRecord.encoded),
                    descriptors: [descriptor],
                }
            }
        }
    }

    return {
        areRequirementsSatisfied: presentationExchange.areRequirementsSatisfied,
        requirements: presentationExchange.requirements.map((requirement) => ({
            name: requirement.name,
            purpose: requirement.purpose,
            needsCount: requirement.needsCount,
            rule: requirement.rule,
            isRequirementSatisfied: requirement.isRequirementSatisfied,
            submissionEntry: requirement.submissionEntry.map((entry) => ({
                inputDescriptorId: entry.inputDescriptorId,
                name: entry.name,
                purpose: entry.purpose,
                credentialIds: entry.verifiableCredentials.map((credentialEntry) => credentialEntry.credentialRecord.id),
            })),
        })),
        availableCredentials: Object.values(availableCredentialsById),
        isLoadingCredentials: false,
        credentialsLoadError: undefined,
    }
}

async function buildProofAcceptanceFormats(agent, proofRecordId, credentialRecordId) {
    const selectedCredentials = await agent.didcomm.proofs.selectCredentialsForRequest({
        proofExchangeRecordId: proofRecordId,
    })
    const selectedProofFormats = selectedCredentials.proofFormats
    const selectedPresentationExchange = selectedProofFormats?.presentationExchange

    if (!selectedPresentationExchange?.credentials) {
        return selectedProofFormats
    }

    const credentialsForRequest = await agent.didcomm.proofs.getCredentialsForRequest({
        proofExchangeRecordId: proofRecordId,
    })

    let matched = false
    for (const requirement of credentialsForRequest.proofFormats.presentationExchange.requirements) {
        for (const submissionEntry of requirement.submissionEntry) {
            const selectedCredential = submissionEntry.verifiableCredentials.find(
                (credentialEntry) => credentialEntry.credentialRecord.id === credentialRecordId
            )

            if (!selectedCredential) continue

            const selectedCredentialSubjectId = getCredentialSubjectId(selectedCredential.credentialRecord.encoded)
            if (selectedCredentialSubjectId && selectedCredentialSubjectId !== holderPublicDid) {
                throw new Error(
                    `Selected credential subject ${selectedCredentialSubjectId} does not match wallet DID ${holderPublicDid}.`
                )
            }

            selectedPresentationExchange.credentials[submissionEntry.inputDescriptorId] = [selectedCredential]
            matched = true
        }
    }

    if (!matched) {
        throw new Error('Selected credential does not satisfy this proof request.')
    }

    return selectedProofFormats
}

const initializeUserAgentWeb = async (endPoint) => {
    const agent = createVeraAgent({
        label: WALLET_LABEL,
        store: {id: sys_config.get('wallet.id'), key: sys_config.get('wallet.key')},
        endpoints: [endPoint],
        inboundPort: 3006,
    })
    await agent.initialize()

    // The DID document (with its DIDComm service) is served by did-host: the wallet only imports its key.
    const {verificationMethodId} = await importDidWeb(agent, holderPublicDid, sys_config.get('wallet.seed_private_key'))
    holderVerificationMethodId = verificationMethodId
    walletState.did = holderPublicDid
    console.log(`Wallet ready as ${holderPublicDid} (${verificationMethodId})`)

    return agent
}


async function startEverything() {
    console.log("Welcome to your wallet")
    const agent = await initializeUserAgentWeb(sys_config.get('wallet.endpoint'));
    walletAgent = agent
    walletState.ready = true
    await setUpListners(agent)
    startWalletWebApp(agent)
    addActivity('ready', 'Wallet ready. Submit an invitation URL from the web console.')

}

async function setUpListners(agent) {
    agent.events.on(DidCommConnectionEventTypes.DidCommConnectionStateChanged, ({payload}) => {
        runAsyncTask('wallet connection state change', async () => {
            console.log(payload)
            if (payload.connectionRecord.state !== DidCommDidExchangeState.Completed) return

            current_connection.id = payload.connectionRecord.id
            current_connection.did = payload.connectionRecord.did
            current_connection.label = payload.connectionRecord.theirLabel
            current_connection.invitationDid = payload.connectionRecord.invitationDid
            walletState.currentConnection = current_connection
            addActivity('connection-ready', 'Connection completed.', snapshotConnection(payload.connectionRecord))
        })
    })

    agent.events.on(DidCommCredentialEventTypes.DidCommCredentialStateChanged, ({payload}) => {
        runAsyncTask('wallet credential state change', async () => {
            const status = payload.credentialExchangeRecord.state
            const credentialRecordId = payload.credentialExchangeRecord.id

            if (status === DidCommCredentialState.OfferReceived) {
                console.log("You are going to receive these credentials: ")
                const formatData = await agent.didcomm.credentials.getFormatData(credentialRecordId)
                const credential = formatData.offer.jsonld.credential
                console.log(JSON.stringify(credential, undefined, 2))
                walletState.credentialOffers[credentialRecordId] = {
                    id: credentialRecordId,
                    recordId: credentialRecordId,
                    credentialId: credential?.id,
                    connectionId: payload.credentialExchangeRecord.connectionId,
                    state: status,
                    credential,
                    createdAt: new Date().toISOString(),
                }
                addActivity('credential-offer', 'Credential offer received.', walletState.credentialOffers[credentialRecordId])
            }

            if (status === DidCommCredentialState.CredentialReceived) {
                await agent.didcomm.credentials.acceptCredential({credentialExchangeRecordId: credentialRecordId})
                delete walletState.credentialOffers[credentialRecordId]
                addActivity('credential-received', 'Credential received and stored.', {credentialRecordId})
            }
        })
    })

    agent.events.on(DidCommProofEventTypes.ProofStateChanged, ({payload}) => {
        runAsyncTask('wallet proof state change', async () => {
            const proofRecordId = payload.proofRecord.id
            const status = payload.proofRecord.state
            if (status !== DidCommProofState.RequestReceived) return

            console.clear()
            console.log(
                "I received the following VPR (Connection Record: " +
                    current_connection.id +
                    " with DID " +
                    current_connection.invitationDid +
                    " and label " +
                    current_connection.label +
                    "): "
            )

            const proofRequestState = await buildProofRequestState(agent, payload.proofRecord)
            walletState.proofRequests[proofRecordId] = proofRequestState
            addActivity('proof-request', 'Proof request received.', proofRequestState)

            runAsyncTask('wallet proof credential lookup', async () => {
                try {
                    const credentialDetails = await loadProofRequestCredentials(agent, proofRecordId)
                    const currentProofState = walletState.proofRequests[proofRecordId]
                    if (!currentProofState) return

                    for (const availableCredential of credentialDetails.availableCredentials) {
                        console.log("cred_ex_id: " + availableCredential.id)
                        console.log(JSON.stringify(availableCredential.credential, undefined, 2))
                    }

                    walletState.proofRequests[proofRecordId] = {
                        ...currentProofState,
                        ...credentialDetails,
                    }
                    addActivity('proof-credentials-ready', 'Wallet checked credentials for the proof request.', {
                        proofRecordId,
                        availableCredentials: credentialDetails.availableCredentials.length,
                        areRequirementsSatisfied: credentialDetails.areRequirementsSatisfied,
                    })
                } catch (error) {
                    const currentProofState = walletState.proofRequests[proofRecordId]
                    if (!currentProofState) return

                    walletState.proofRequests[proofRecordId] = {
                        ...currentProofState,
                        isLoadingCredentials: false,
                        credentialsLoadError: error.message,
                    }
                    addActivity('proof-credentials-error', 'Wallet could not load matching credentials for the proof request.', {
                        proofRecordId,
                        error: error.message,
                    })
                    console.error(`[wallet proof credential lookup] ${error.stack || error.message}`)
                }
            })
        })
    })
}


// Replaces only genuine cycles (an object that is its own ancestor along the current path) with
// '[Circular]', tracked via a path stack - not a "seen anywhere in the whole tree" set, which
// would (and did) wrongly flag the same object reference appearing twice in a DAG (e.g. the same
// acpRequest object attached to both an activity log entry and the live proof record) as circular,
// blanking out perfectly valid, non-circular data.
function decycle(value, ancestors) {
    if (typeof value === 'bigint') return value.toString()
    if (value === null || typeof value !== 'object') return value
    if (ancestors.includes(value)) return '[Circular]'

    ancestors.push(value)
    let result
    if (Array.isArray(value)) {
        result = value.map((item) => decycle(item, ancestors))
    } else {
        result = {}
        for (const key of Object.keys(value)) {
            result[key] = decycle(value[key], ancestors)
        }
    }
    ancestors.pop()
    return result
}

function sendJson(res, statusCode, data) {
    res.writeHead(statusCode, {'Content-Type': 'application/json'})
    res.end(JSON.stringify(decycle(data, [])))
}

async function readJsonBody(req) {
    const chunks = []
    for await (const chunk of req) {
        chunks.push(chunk)
    }
    const rawBody = Buffer.concat(chunks).toString('utf8')
    return rawBody ? JSON.parse(rawBody) : {}
}

function serveStaticFile(res, filePath) {
    const ext = path.extname(filePath)
    const contentTypes = {
        '.html': 'text/html; charset=utf-8',
        '.css': 'text/css; charset=utf-8',
        '.js': 'application/javascript; charset=utf-8',
    }
    fs.readFile(filePath, (error, content) => {
        if (error) {
            sendJson(res, 404, {error: 'Not found'})
            return
        }
        res.writeHead(200, {'Content-Type': contentTypes[ext] || 'application/octet-stream'})
        res.end(content)
    })
}

function startWalletWebApp(agent) {
    const publicDir = path.join(__dirname, 'public')
    const port = Number(process.env.WALLET_WEB_PORT || 3007)
    const secureIssuerApiBase = process.env.SECURE_ISSUER_API_BASE || 'http://secure-issuer:8080'

    const server = http.createServer(async (req, res) => {
        try {
            const requestUrl = new URL(req.url, `http://${req.headers.host}`)

            if (req.method === 'GET' && requestUrl.pathname === '/api/state') {
                sendJson(res, 200, await getWalletSnapshot(agent))
                return
            }

            if (req.method === 'POST' && requestUrl.pathname === '/api/invitations') {
                const {invitationUrl} = await readJsonBody(req)
                if (!invitationUrl) {
                    sendJson(res, 400, {error: 'invitationUrl is required'})
                    return
                }
                const normalizedInvitationUrl = normalizeHostInvitationUrl(invitationUrl)
                // The connection uses the wallet's public did:web, so the app learns (and verifies) who is connecting.
                const invitation = await agent.didcomm.oob.receiveInvitationFromUrl(normalizedInvitationUrl, {ourDid: holderPublicDid, label: WALLET_LABEL})
                addActivity('invitation', 'Invitation URL received.', {
                    connectionId: invitation?.connectionRecord?.id,
                    invitationUrl,
                    normalizedInvitationUrl,
                })
                sendJson(res, 200, {
                    ok: true,
                    connectionId: invitation?.connectionRecord?.id,
                })
                return
            }

            if (req.method === 'POST' && requestUrl.pathname === '/api/issuer/request-credential') {
                const requestBody = await readJsonBody(req)
                const issuerBaseUrl = requestBody.issuerBaseUrl || secureIssuerApiBase
                const result = await requestCredentialFromSecureIssuer(agent, issuerBaseUrl)

                sendJson(res, 200, {
                    ok: true,
                    issuerBaseUrl,
                    ...result,
                })
                return
            }

            const credentialMatch = requestUrl.pathname.match(/^\/api\/credentials\/([^/]+)\/(accept|decline)$/)
            if (req.method === 'POST' && credentialMatch) {
                const [, credentialRecordId, action] = credentialMatch
                if (!credentialRecordId || credentialRecordId === 'undefined') {
                    sendJson(res, 400, {error: 'credentialRecordId is required'})
                    return
                }
                if (action === 'accept') {
                    await agent.didcomm.credentials.acceptOffer({credentialExchangeRecordId: credentialRecordId})
                    addActivity('credential-accepted', 'Credential offer accepted.', {credentialRecordId})
                } else {
                    await agent.didcomm.credentials.declineOffer({credentialExchangeRecordId: credentialRecordId})
                    addActivity('credential-declined', 'Credential offer declined.', {credentialRecordId})
                }
                delete walletState.credentialOffers[credentialRecordId]
                sendJson(res, 200, {ok: true})
                return
            }

            const proofMatch = requestUrl.pathname.match(/^\/api\/proofs\/([^/]+)\/(accept|decline)$/)
            if (req.method === 'POST' && proofMatch) {
                const [, proofRecordId, action] = proofMatch
                if (action === 'accept') {
                    const {credentialRecordId} = await readJsonBody(req)
                    if (!credentialRecordId) {
                        sendJson(res, 400, {error: 'credentialRecordId is required'})
                        return
                    }
                    const proofFormats = await buildProofAcceptanceFormats(agent, proofRecordId, credentialRecordId)
                    await agent.didcomm.proofs.acceptRequest({
                        proofExchangeRecordId: proofRecordId,
                        proofFormats,
                    })
                    addActivity('proof-accepted', 'Proof request accepted.', {proofRecordId, credentialRecordId})
                } else {
                    await agent.didcomm.proofs.declineRequest({
                        proofExchangeRecordId: proofRecordId,
                        problemReportDescription: "I don't want to exchange these credentials.",
                    })
                    addActivity('proof-declined', 'Proof request declined.', {proofRecordId})
                }
                delete walletState.proofRequests[proofRecordId]
                sendJson(res, 200, {ok: true})
                return
            }

            const safePath = requestUrl.pathname === '/' ? '/index.html' : requestUrl.pathname
            const filePath = path.normalize(path.join(publicDir, safePath))
            if (!filePath.startsWith(publicDir)) {
                sendJson(res, 403, {error: 'Forbidden'})
                return
            }
            serveStaticFile(res, filePath)
        } catch (error) {
            console.error(error)
            sendJson(res, 500, {error: error.message})
        }
    })

    server.listen(port, () => {
        console.log(`Wallet web console is running on port ${port}`)
    })
}

startEverything();


// The ACP context of a proof request: from the request itself, or - when the app forwarded the verifier's
// request wrapped and signed by itself - from the wrapped request, with the terms the app signed.
function getACPRequest(formatData) {
    const request = formatData.request.presentationExchange
    const isWrapped = Array.isArray(request?.type) && request.type.includes('VerifiablePresentationRequestWrapper')
    const innerRequest = isWrapped ? request.wrappedVPR : request
    const acpContext = innerRequest?.presentation_definition?.requestACP ?? request?.termsAndCondition ?? {}
    const normalizedContext = acpContext.type?.[0] === 'NonRepudiableACPContext' ? acpContext.definedACPContext : acpContext

    console.log("ACP Policy:")
    console.log("For the target: " + normalizedContext.target + " with the client (app): " + normalizedContext.client)

    return {
        type: acpContext.type,
        target: normalizedContext.target,
        client: normalizedContext.client,
        agent: normalizedContext.agent,
        owner: normalizedContext.owner,
        issuer: normalizedContext.issuer,
        creator: normalizedContext.creator,
        // Who forwarded and signed the request (the app), when it is wrapped.
        signedBy: isWrapped ? request.proof?.verificationMethod : undefined,
        termsAndCondition: isWrapped ? request.termsAndCondition : undefined,
        raw: acpContext,
    }
}
