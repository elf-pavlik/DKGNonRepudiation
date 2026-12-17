// Secure issuer: offers the demo credential (ExampleDegreeCredential, JSON-LD) to the patient's wallet as
// soon as a DIDComm connection completes. Credo 0.7 (VERA fork), agent built by lib/vera-agent.js.
const {
    DidCommConnectionEventTypes,
    DidCommCredentialEventTypes,
    DidCommCredentialState,
    DidCommDidExchangeState,
} = require('@credo-ts/didcomm')
const QRCode = require('qrcode')
const sys_config = require('config')
const express = require('express')
const bodyParser = require('body-parser')
const {createVeraAgent, importDidWeb, SIGNATURE_PROOF_TYPE} = require('./vera-agent')

const ISSUER_DID = process.env.ISSUER_DID || 'did:web:secureissuer.solidcommunity.net:public'
const DEFAULT_HOLDER_DID = process.env.DEMO_USER_SUBJECT_DID || 'did:web:bboi.solidcommunity.net:public'

function runAsyncTask(label, task) {
    setImmediate(() => {
        void Promise.resolve()
            .then(task)
            .catch((error) => {
                console.error(`[${label}] ${error.stack || error.message}`)
            })
    })
}

let agent
let startPromise
let issuerVerificationMethodId

async function startEverything() {
    const endpoint = sys_config.get('wallet.endpoint')
    agent = createVeraAgent({
        label: 'SecureIssuer',
        store: {id: sys_config.get('wallet.id'), key: sys_config.get('wallet.key')},
        endpoints: [endpoint],
        inboundPort: 3011,
    })
    await agent.initialize()

    const {verificationMethodId} = await importDidWeb(agent, ISSUER_DID, sys_config.get('wallet.seed_private_key'))
    issuerVerificationMethodId = verificationMethodId
    console.log(`Secure issuer ready as ${ISSUER_DID} (${verificationMethodId})`)

    activateListener(agent)
    return agent
}

function ensureStarted() {
    if (!startPromise) {
        startPromise = startEverything().catch((error) => {
            startPromise = undefined
            throw error
        })
    }
    return startPromise
}

function activateListener(agent) {
    // Offer the credential as soon as the wallet completes the connection.
    agent.events.on(DidCommConnectionEventTypes.DidCommConnectionStateChanged, ({payload}) => {
        runAsyncTask('secure issuer connection state change', async () => {
            if (payload.connectionRecord.state !== DidCommDidExchangeState.Completed) return

            await agent.didcomm.basicMessages.sendMessage(payload.connectionRecord.id, 'Hello, we can start to communicate')

            await agent.didcomm.credentials.offerCredential({
                connectionId: payload.connectionRecord.id,
                protocolVersion: 'v2',
                credentialFormats: {
                    jsonld: {
                        credential: {
                            '@context': [
                                'https://www.w3.org/2018/credentials/v1',
                                'https://www.w3.org/2018/credentials/examples/v1',
                            ],
                            id: `urn:uuid:${require('crypto').randomUUID()}`,
                            // Types and claims defined by the examples context: Credo 0.7 signs JSON-LD in safe
                            // mode, which rejects terms the contexts do not define.
                            type: ['VerifiableCredential', 'UniversityDegreeCredential'],
                            issuer: ISSUER_DID,
                            // The time the credential is offered, as an xsd:dateTime without milliseconds.
                            issuanceDate: new Date().toISOString().replace(/\.\d{3}Z$/, 'Z'),
                            credentialSubject: {
                                id: DEFAULT_HOLDER_DID,
                                degree: {
                                    type: 'BachelorDegree',
                                    name: 'Engineering',
                                },
                            },
                        },
                        options: {
                            proofPurpose: 'assertionMethod',
                            proofType: SIGNATURE_PROOF_TYPE,
                        },
                    },
                },
            })
        })
    })

    // Sign and issue the credential once the wallet accepts the offer.
    agent.events.on(DidCommCredentialEventTypes.DidCommCredentialStateChanged, ({payload}) => {
        runAsyncTask('secure issuer credential state change', async () => {
            if (payload.credentialExchangeRecord.state !== DidCommCredentialState.RequestReceived) return

            await agent.didcomm.credentials.acceptRequest({
                credentialExchangeRecordId: payload.credentialExchangeRecord.id,
                credentialFormats: {
                    jsonld: {
                        verificationMethod: issuerVerificationMethodId,
                    },
                },
            })
        })
    })
}

const app = express()
const PORT = 8080
ensureStarted().catch((error) => {
    console.error('Failed to initialize the secure issuer agent', error)
})
app.use(express.static('public'))
app.use(bodyParser.json())
app.use(bodyParser.urlencoded({extended: false}))

app.get('/', (req, res) => {
    res.redirect('index.html')
})

app.get('/generateInvitation', async (req, res) => {
    try {
        await ensureStarted()
        const outOfBandRecord = await agent.didcomm.oob.createInvitation({
            label: 'SecureIssuer',
            autoAcceptConnection: true,
            handshake: true,
            invitationDid: ISSUER_DID,
        })
        const invitationUrl = outOfBandRecord.outOfBandInvitation.toUrl({domain: sys_config.get('wallet.endpoint')})
        const qrcode = await QRCode.toDataURL(invitationUrl, {version: 22})
        res.json({url: invitationUrl, connectionId: outOfBandRecord.id, qrcode})
    } catch (error) {
        console.error('[generateInvitation]', error)
        res.status(500).json({error: error.message})
    }
})

app.listen(PORT, (error) => {
    if (!error) console.log(`Server is Successfully Running, and App is listening on port ${PORT}`)
    else console.log("Error occurred, server can't start", error)
})
