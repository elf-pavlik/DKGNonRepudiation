const searchBar = document.querySelector('#searchBar');
const getBtn = document.querySelector('#getBtn');
const writeBtn = document.querySelector('#writeBtn');
const writeContent = document.querySelector('#writeContent');
const withholdKey = document.querySelector('#withholdKey');
const responseArea = document.querySelector('#responseArea');
const invitationContainer = document.querySelector('#invitation');
let connectInvitationButton = document.querySelector('#connectInvitationButton');
let invitationAssistMessage = document.querySelector('#invitationAssistMessage');
const labelLoader = document.querySelector('.label-loader');
const loader = document.querySelector('.loader');
const workflowProgressFill = document.querySelector('#workflowProgressFill');
const resourceStage = document.querySelector('#resourceStage');
const resourceStateLabel = document.querySelector('#resourceStateLabel');
const resourceOverlay = document.querySelector('#resourceOverlay');
const resourceOverlayEyebrow = document.querySelector('#resourceOverlayEyebrow');
const resourceOverlayTitle = document.querySelector('#resourceOverlayTitle');
const resourceOverlayMessage = document.querySelector('#resourceOverlayMessage');
const auditGraphStatus = document.querySelector('#auditGraphStatus');
const auditGraphRecords = document.querySelector('#auditGraphRecords');
const auditGraphCount = document.querySelector('#auditGraphCount');
const refreshAuditGraphButton = document.querySelector('#refreshAuditGraphButton');
const appBaseUrl = window.location.origin;
let appName;
let user;
let issuer;
let resourceRevealTimeoutId;
let auditGraphRequestId = 0;
let thisAppIdentityPromise;

// Fetches this replica's own identity (agent/issuer/client DIDs) from the backend instead of
// hardcoding it here - each demo-app replica can be configured with a different one (see
// GET /api/identity and the APP_DID / APP_HOLDER_DID / APP_ISSUER_DID env vars in src/app.js).
function fetchThisAppIdentity() {
    if (!thisAppIdentityPromise) {
        thisAppIdentityPromise = fetch(`${appBaseUrl}/api/identity`).then((response) => response.json());
    }
    return thisAppIdentityPromise;
}

//VP may be in the URL parameters after redirecting from User to App
let params = new URLSearchParams(location.search);
const USER_WALLET_EXTENSION_ID = 'migfelocbajkglnebkgkliphjomnfnik';
const USER_WALLET_EXTENSION_URL = `chrome-extension://${USER_WALLET_EXTENSION_ID}/popup.html`;
const WORKFLOW_STEP_ORDER = ['request', 'login', 'approve', 'view'];
const workflowSteps = new Map(
    Array.from(document.querySelectorAll('.workflow-step')).map((stepElement) => [stepElement.dataset.step, stepElement])
);
const RESOURCE_LOCKED_PLACEHOLDER = [
    'Protected patient file preview',
    '',
    'Access is granted only after SSI login and credential approval.',
    '',
    'The content will appear here once the secure exchange is completed.'
].join('\n');

function buildWalletExtensionUrl(invitationUrl) {
    const query = new URLSearchParams({
        invitationUrl,
        autoConnect: '1',
    });
    return `${USER_WALLET_EXTENSION_URL}?${query.toString()}`;
}

function delay(ms) {
    return new Promise((resolve) => window.setTimeout(resolve, ms));
}

function buildFormBody(payload) {
    const searchParams = new URLSearchParams();

    Object.entries(payload).forEach(([key, value]) => {
        if (value !== undefined && value !== null) {
            searchParams.append(key, value);
        }
    });

    return searchParams.toString();
}

async function fetchJson(url, options = {}) {
    const response = await fetch(url, options);

    if (!response.ok) {
        const errorMessage = await response.text().catch(() => '');
        throw new Error(errorMessage || `Request failed with status ${response.status}.`);
    }

    return await response.json();
}

async function fetchJsonBody(url, options = {}) {
    const response = await fetch(url, options);
    const responseText = await response.text();

    if (!responseText) {
        return {
            ok: response.ok,
            status: response.status,
            headers: response.headers,
            data: undefined,
        };
    }

    try {
        return {
            ok: response.ok,
            status: response.status,
            headers: response.headers,
            data: JSON.parse(responseText),
        };
    } catch (error) {
        if (!response.ok) {
            throw new Error(responseText || `Request failed with status ${response.status}.`);
        }

        throw new Error('The server returned an invalid JSON response.');
    }
}

function parseDidcommAuthenticateHeader(wwwAuthenticateHeader) {
    if (!wwwAuthenticateHeader) {
        return {};
    }

    const headerValue = wwwAuthenticateHeader.replace(/^\s*didcomm\b/i, '');
    const params = {};
    const parameterPattern = /([A-Za-z][A-Za-z0-9_-]*)=(?:"([^"]*)"|([^,\s]+))/g;
    let match;

    while ((match = parameterPattern.exec(headerValue)) !== null) {
        const [, key, quotedValue, rawValue] = match;
        params[key] = quotedValue ?? rawValue;
    }

    if (!params.invitationUrl) {
        const urlMatch = wwwAuthenticateHeader.match(/\b(?:https?|didcomm):\/\/\S+/i);
        params.invitationUrl = urlMatch?.[0]?.replace(/[;,]+$/, '');
    }

    return params;
}

function deserializeProofRequest(serializedProofRequest) {
    if (!serializedProofRequest) {
        return undefined;
    }

    try {
        return JSON.parse(serializedProofRequest);
    } catch (error) {
        const normalized = serializedProofRequest.replace(/-/g, '+').replace(/_/g, '/');
        const padding = '='.repeat((4 - (normalized.length % 4)) % 4);
        const decoded = atob(normalized + padding);
        return JSON.parse(decoded);
    }
}

function buildProofRequestPayload(proofRequest, serializedProofRequest, connectionId, extraFields = {}) {
    const requestAcp = proofRequest.presentation_definition?.requestACP ?? {};
    const payload = {
        challenge: proofRequest.options?.challenge,
        domain: proofRequest.options?.domain,
        target: requestAcp.target,
        owner: requestAcp.owner,
        issuer: requestAcp.issuer,
        creator: requestAcp.creator,
        client: requestAcp.client,
        agent: requestAcp.agent,
        connectionId,
        ...extraFields,
    };

    if (proofRequest.presentation_definition?.input_descriptors) {
        payload.input_descriptors = JSON.stringify(proofRequest.presentation_definition.input_descriptors);
    }

    if (serializedProofRequest) {
        payload.vpr = serializedProofRequest;
    }

    return payload;
}

async function postFormJson(url, payload) {
    return await fetchJson(url, {
        method: 'POST',
        headers: {
            'Content-Type': 'application/x-www-form-urlencoded; charset=UTF-8',
        },
        body: buildFormBody(payload),
    });
}

function formatResourceContent(content) {
    if (typeof content === 'string') {
        return content;
    }

    return JSON.stringify(content, null, 2);
}

function escapeHtml(value) {
    return String(value ?? '')
        .replace(/&/g, '&amp;')
        .replace(/</g, '&lt;')
        .replace(/>/g, '&gt;')
        .replace(/"/g, '&quot;')
        .replace(/'/g, '&#39;');
}

function truncateMiddle(value, start = 18, end = 12) {
    const normalizedValue = String(value ?? '');
    if (normalizedValue.length <= start + end + 1) {
        return normalizedValue;
    }

    return `${normalizedValue.slice(0, start)}…${normalizedValue.slice(-end)}`;
}

function formatAuditDate(value) {
    if (!value) {
        return 'Unknown time';
    }

    const date = new Date(value);
    if (Number.isNaN(date.getTime())) {
        return value;
    }

    return new Intl.DateTimeFormat('it-IT', {
        dateStyle: 'medium',
        timeStyle: 'short',
    }).format(date);
}

function formatDidOrUri(value) {
    if (!value) {
        return 'Not available';
    }

    const stringValue = String(value);
    try {
        const parsedUrl = new URL(stringValue);
        const lastPathSegment = parsedUrl.pathname
            .split('/')
            .filter(Boolean)
            .pop();
        return lastPathSegment || parsedUrl.hostname;
    } catch (error) {
        return truncateMiddle(stringValue, 16, 10);
    }
}

function buildAuditQueryUrl({requestedResource}) {
    const url = new URL('/.internal/nro-audit/query', appBaseUrl);
    const normalizedResource = requestedResource?.trim();

    if (normalizedResource) {
        url.searchParams.set('resource', normalizedResource);
    }

    return url.toString();
}

function setAuditGraphStatus(message, tone = 'neutral') {
    auditGraphStatus.textContent = message;
    auditGraphStatus.dataset.tone = tone;
}

function setAuditGraphCountLabel(label) {
    auditGraphCount.textContent = label;
}

function getCredentialTypes(credential) {
    const types = credential?.type;
    if (Array.isArray(types)) {
        return types.filter((value) => typeof value === 'string' && value !== 'VerifiableCredential');
    }

    if (typeof types === 'string' && types !== 'VerifiableCredential') {
        return [types];
    }

    return [];
}

function getPrimaryCredentialSubject(credential) {
    const credentialSubject = credential?.credentialSubject;
    if (credentialSubject && !Array.isArray(credentialSubject) && typeof credentialSubject === 'object') {
        return credentialSubject;
    }

    if (Array.isArray(credentialSubject)) {
        return credentialSubject.find((subject) => subject && typeof subject === 'object') ?? credentialSubject[0];
    }

    return undefined;
}

function getCredentialSubjectId(credential) {
    const credentialSubject = getPrimaryCredentialSubject(credential);
    return typeof credentialSubject?.id === 'string' ? credentialSubject.id : undefined;
}

function getCredentialVerificationMethod(credential) {
    const proof = Array.isArray(credential?.proof) ? credential.proof[0] : credential?.proof;
    return typeof proof?.verificationMethod === 'string' ? proof.verificationMethod : undefined;
}

function getPrimaryProof(credential) {
    const proof = credential?.proof;
    if (proof && !Array.isArray(proof) && typeof proof === 'object') {
        return proof;
    }

    if (Array.isArray(proof)) {
        return proof.find((entry) => entry && typeof entry === 'object') ?? proof[0];
    }

    return undefined;
}

// What a stored record is evidence of. The records are the credentials signed by the server and
// verified by this app: the NRO of a read, or the NRR of a write.
function describeEvidence(credential) {
    const types = getCredentialTypes(credential);
    if (types.some((type) => /Destination/i.test(type))) {
        return {kind: 'NRR', operation: 'write', label: 'Receipt of a write',
            meaning: 'The server acknowledges that it received the resource written by this app.'};
    }
    return {kind: 'NRO', operation: 'read', label: 'Origin of a read',
        meaning: 'The server attests that it released the resource to this app.'};
}

function lastSegment(value) {
    try {
        const parsed = new URL(String(value));
        return parsed.pathname.split('/').filter(Boolean).pop() || parsed.hostname;
    } catch {
        return String(value ?? '');
    }
}

// Short, human-readable name of a did:web (its host and path), or just the fragment of a key id.
function shortDid(value) {
    if (!value) {
        return 'Not available';
    }
    const [did, fragment] = String(value).split('#');
    const parts = did.split(':');
    const name = parts[0] === 'did' && parts[1] === 'web' ? parts.slice(2).join(':') : did;
    const readable = name.replace(/^raw\.githubusercontent\.com:biagioboi:/, '').replace(/:public$/, '').replace(/:main$/, '');
    return fragment ? `#${fragment}` : readable;
}

// Node values are cut to what fits in the box (13px monospace); the full value is in the tooltip.
const NODE_VALUE_CHARS = 26;

function svgNode({x, y, w = 230, h = 58, caption, value, full, variant}) {
    return `
        <g class="evidence-node evidence-node--${variant}">
            <title>${escapeHtml(`${caption}: ${full ?? value}`)}</title>
            <rect x="${x}" y="${y}" width="${w}" height="${h}" rx="10"></rect>
            <text class="evidence-node-caption" x="${x + 14}" y="${y + 21}">${escapeHtml(caption)}</text>
            <text class="evidence-node-value" x="${x + 14}" y="${y + 42}">${escapeHtml(truncateMiddle(value, NODE_VALUE_CHARS - 9, 8))}</text>
        </g>`;
}

// Straight edge between the borders of two nodes, with its predicate on a pill at the midpoint.
function svgEdge(from, to, label) {
    const x1 = from.x + (to.x > from.x + from.w / 2 ? from.w : to.x + to.w < from.x + from.w / 2 ? 0 : from.w / 2);
    const y1 = from.y + (x1 === from.x + from.w / 2 ? (to.y > from.y ? from.h : 0) : from.h / 2);
    const x2 = to.x + (from.x > to.x + to.w / 2 ? to.w : from.x + from.w < to.x + to.w / 2 ? 0 : to.w / 2);
    const y2 = to.y + (x2 === to.x + to.w / 2 ? (from.y > to.y ? to.h : 0) : to.h / 2);
    const mx = (x1 + x2) / 2;
    const my = (y1 + y2) / 2;
    const width = label.length * 6.4 + 14;
    return `
        <g class="evidence-edge">
            <line x1="${x1}" y1="${y1}" x2="${x2}" y2="${y2}" marker-end="url(#evidence-arrow)"></line>
            <rect x="${mx - width / 2}" y="${my - 11}" width="${width}" height="22" rx="11"></rect>
            <text x="${mx}" y="${my + 4}">${escapeHtml(label)}</text>
        </g>`;
}

// One graph for the whole credential: who signed it, about whom, on which commitment, and with which proof.
function buildEvidenceGraphSvg(record) {
    const credential = record.nro ?? {};
    const evidence = describeEvidence(credential);
    const proof = getPrimaryProof(credential) ?? {};
    const issuerDid = record.issuerDid ?? credential.issuer;
    const subjectDid = getCredentialSubjectId(credential) ?? record.requesterDid;
    const commitment = getPrimaryCredentialSubject(credential)?.signedHash ?? record.messageHash;
    const verificationMethod = getCredentialVerificationMethod(credential) ?? record.signerKid;

    const n = {
        issuer: {x: 20, y: 40, caption: 'Signed by (server)', value: shortDid(issuerDid), full: issuerDid, variant: 'identity'},
        credential: {x: 385, y: 40, caption: `${evidence.kind} credential`, value: getCredentialTypes(credential)[0] ?? evidence.kind,
            full: credential.id, variant: 'credential'},
        subject: {x: 750, y: 40, caption: 'Issued to (app)', value: shortDid(subjectDid), full: subjectDid, variant: 'identity'},
        commitment: {x: 750, y: 160, caption: 'Commitment C', value: commitment ?? 'Not available', full: commitment, variant: 'hash'},
        proof: {x: 385, y: 160, caption: 'Proof', value: `${proof.type ?? 'Not available'}`, full: JSON.stringify(proof), variant: 'proof'},
        key: {x: 20, y: 160, caption: 'Verification key', value: shortDid(verificationMethod), full: verificationMethod, variant: 'identity'},
        signature: {x: 385, y: 280, caption: 'Signature (JWS)',
            value: proof.jws ?? 'Not available', full: proof.jws, variant: 'signature'},
    };
    for (const node of Object.values(n)) {
        node.w = 230;
        node.h = 58;
    }

    return `
        <svg class="evidence-graph" viewBox="0 0 1000 356" role="img" aria-label="Graph of the ${escapeHtml(evidence.kind)} credential ${escapeHtml(credential.id ?? '')}">
            <defs>
                <marker id="evidence-arrow" viewBox="0 0 10 10" refX="9" refY="5" markerWidth="7" markerHeight="7" orient="auto-start-reverse">
                    <path d="M0,0 L10,5 L0,10 z"></path>
                </marker>
            </defs>
            ${svgEdge(n.credential, n.issuer, 'issuer')}
            ${svgEdge(n.credential, n.subject, 'credentialSubject')}
            ${svgEdge(n.subject, n.commitment, 'signedHash')}
            ${svgEdge(n.credential, n.proof, 'proof')}
            ${svgEdge(n.proof, n.key, 'verificationMethod')}
            ${svgEdge(n.proof, n.signature, 'jws')}
            ${Object.values(n).map(svgNode).join('')}
        </svg>`;
}

function buildDetailRow(label, value, {mono = true} = {}) {
    return `
        <dt>${escapeHtml(label)}</dt>
        <dd class="${mono ? 'is-mono' : ''}">${escapeHtml(value ?? 'Not available')}</dd>`;
}

function buildAuditCardMarkup(record, index) {
    const credential = record.nro ?? {};
    const evidence = describeEvidence(credential);
    const proof = getPrimaryProof(credential) ?? {};
    const issuerDid = record.issuerDid ?? credential.issuer;
    const subjectDid = getCredentialSubjectId(credential) ?? record.requesterDid;
    const commitment = getPrimaryCredentialSubject(credential)?.signedHash ?? record.messageHash;

    return `
        <details class="evidence-card evidence-card--${evidence.kind.toLowerCase()}"${index === 0 ? ' open' : ''}>
            <summary class="evidence-summary">
                <span class="evidence-badge">${escapeHtml(evidence.kind)}</span>
                <span class="evidence-summary-main">
                    <strong>${escapeHtml(evidence.label)} · ${escapeHtml(lastSegment(record.requestedResource))}</strong>
                    <span>${escapeHtml(evidence.meaning)}</span>
                </span>
                <span class="evidence-summary-meta">
                    <span>${escapeHtml(formatAuditDate(record.verifiedAt))}</span>
                    <code title="${escapeHtml(commitment)}">C ${escapeHtml(truncateMiddle(commitment, 8, 6))}</code>
                </span>
            </summary>
            <div class="evidence-body">
                <div class="evidence-graph-frame">${buildEvidenceGraphSvg(record)}</div>
                <dl class="evidence-details">
                    ${buildDetailRow('Resource', record.requestedResource)}
                    ${buildDetailRow('Signed by', issuerDid)}
                    ${buildDetailRow('Issued to', subjectDid)}
                    ${buildDetailRow('Commitment C', commitment)}
                    ${buildDetailRow('Credential ID', credential.id)}
                    ${buildDetailRow('Issued', formatAuditDate(credential.issuanceDate), {mono: false})}
                    ${buildDetailRow('Verified by this app', formatAuditDate(record.verifiedAt), {mono: false})}
                    ${buildDetailRow('Proof', `${proof.type ?? 'Not available'} · ${proof.proofPurpose ?? ''}`, {mono: false})}
                    ${buildDetailRow('Verification key', proof.verificationMethod ?? record.signerKid)}
                </dl>
                <details class="evidence-raw">
                    <summary>Raw credential (JSON)</summary>
                    <pre>${escapeHtml(JSON.stringify(credential, null, 2))}</pre>
                </details>
            </div>
        </details>
    `;
}

function renderAuditGraphRecords(records, requestedResource) {
    if (!records.length) {
        auditGraphRecords.innerHTML = '';
        auditGraphStatus.hidden = false;
        setAuditGraphCountLabel('No evidence');
        setAuditGraphStatus(
            requestedResource
                ? `No evidence stored yet for ${lastSegment(requestedResource)}. Complete a non-repudiable read or write and refresh.`
                : 'No evidence stored yet. Complete a non-repudiable read or write and refresh.',
            'neutral'
        );
        return;
    }

    const sortedRecords = [...records].sort((firstRecord, secondRecord) => {
        const firstTimestamp = new Date(firstRecord.verifiedAt ?? 0).getTime();
        const secondTimestamp = new Date(secondRecord.verifiedAt ?? 0).getTime();
        return secondTimestamp - firstTimestamp;
    });

    auditGraphRecords.innerHTML = sortedRecords
        .map((record, index) => buildAuditCardMarkup(record, index))
        .join('');

    const reads = sortedRecords.filter((record) => describeEvidence(record.nro).kind === 'NRO').length;
    const writes = sortedRecords.length - reads;
    setAuditGraphCountLabel(`${reads} NRO · ${writes} NRR`);
    auditGraphStatus.hidden = true;
}

async function refreshAuditGraphs({requestedResource = searchBar.value} = {}) {
    const normalizedResource = requestedResource?.trim() ?? '';
    const currentRequestId = ++auditGraphRequestId;

    refreshAuditGraphButton.disabled = true;
    setAuditGraphCountLabel('Loading...');
    auditGraphStatus.hidden = false;
    setAuditGraphStatus('Loading the stored evidence...', 'loading');

    try {
        const response = await fetchJson(buildAuditQueryUrl({requestedResource: normalizedResource}));
        if (currentRequestId !== auditGraphRequestId) {
            return;
        }

        renderAuditGraphRecords(Array.isArray(response.records) ? response.records : [], normalizedResource);
    } catch (error) {
        console.error('Unable to load audit graphs.', error);
        if (currentRequestId !== auditGraphRequestId) {
            return;
        }

        auditGraphRecords.innerHTML = '';
        setAuditGraphCountLabel('Query failed');
        auditGraphStatus.hidden = false;
        setAuditGraphStatus('Unable to load the stored evidence from the internal audit endpoint.', 'error');
    } finally {
        if (currentRequestId === auditGraphRequestId) {
            refreshAuditGraphButton.disabled = false;
        }
    }
}

function setLoaderState(state) {
    loader.classList.remove('loader-almost-load', 'loader-loaded');

    if (state === 'hidden') {
        loader.style.display = 'none';
        return;
    }

    if (state === 'almost') {
        loader.classList.add('loader-almost-load');
    }

    if (state === 'loaded') {
        loader.classList.add('loader-loaded');
    }

    loader.style.display = 'block';
}

function setWorkflowStatus(message) {
    labelLoader.textContent = message;
    labelLoader.style.display = message ? 'block' : 'none';
}

function setWorkflowProgress(stepName, markCurrentAsComplete = false) {
    const currentStepIndex = WORKFLOW_STEP_ORDER.indexOf(stepName);

    WORKFLOW_STEP_ORDER.forEach((currentName, index) => {
        const stepElement = workflowSteps.get(currentName);
        if (!stepElement) {
            return;
        }

        stepElement.classList.remove('is-current', 'is-complete');

        if (index < currentStepIndex || (markCurrentAsComplete && index === currentStepIndex)) {
            stepElement.classList.add('is-complete');
            return;
        }

        if (index === currentStepIndex) {
            stepElement.classList.add('is-current');
        }
    });

    const stepsDone = markCurrentAsComplete ? currentStepIndex + 1 : currentStepIndex;
    setProgressPercent((stepsDone / WORKFLOW_STEP_ORDER.length) * 100, markCurrentAsComplete && currentStepIndex === WORKFLOW_STEP_ORDER.length - 1);
}

// Lets sub-steps that don't have their own chip (e.g. releasing the decryption key from the
// CSS/TTP after the "view" step) still move the bar instead of leaving it stuck.
function setProgressPercent(percent, complete = false) {
    if (!workflowProgressFill) {
        return;
    }
    workflowProgressFill.style.width = `${Math.max(0, Math.min(100, percent))}%`;
    workflowProgressFill.classList.toggle('is-complete', complete);
}

function setResourceOverlayState({
    label,
    eyebrow = 'Protected Resource',
    title,
    message,
    state = 'locked',
    hideAfterMs = 0,
}) {
    window.clearTimeout(resourceRevealTimeoutId);
    resourceStateLabel.textContent = label;
    resourceOverlayEyebrow.textContent = eyebrow;
    resourceOverlayTitle.textContent = title;
    resourceOverlayMessage.textContent = message;
    resourceStage.dataset.state = state;
    resourceOverlay.classList.remove('is-hidden');

    if (hideAfterMs > 0) {
        resourceRevealTimeoutId = window.setTimeout(() => {
            resourceOverlay.classList.add('is-hidden');
        }, hideAfterMs);
    }
}

function resetResourcePreview() {
    responseArea.textContent = RESOURCE_LOCKED_PLACEHOLDER;
    resourceStage.classList.remove('has-content');
    setResourceOverlayState({
        label: 'Locked until SSI approval',
        title: 'Resource locked',
        message: 'The patient file stays hidden until the user logs in with SSI and accepts the credential exchange.',
        state: 'locked',
    });
}

function showPreparationState() {
    responseArea.textContent = RESOURCE_LOCKED_PLACEHOLDER;
    resourceStage.classList.remove('has-content');
    setResourceOverlayState({
        label: 'Preparing secure access',
        title: 'Creating SSI verification request',
        message: 'The resource remains locked while the wallet invitation is being prepared.',
        state: 'preparing',
    });
    setWorkflowProgress('request');
    setWorkflowStatus('Preparing the SSI verification request...');
    setLoaderState('loading');
}

function showInvitationPendingState() {
    setResourceOverlayState({
        label: 'Waiting for SSI login',
        title: 'Waiting for wallet connection',
        message: 'The file will remain locked until the user logs in with SSI and approves the credential exchange.',
        state: 'awaiting-login',
    });
    setWorkflowProgress('login');
    setWorkflowStatus('Invitation ready. Ask the user to log in with SSI and approve the credential exchange.');
    setLoaderState('loading');
}

function showInvitationSetupState() {
    ensureInvitationControls();
    invitationContainer.hidden = false;
    invitationContainer.innerHTML = '';

    const invitationCard = document.createElement('div');
    invitationCard.className = 'invitation-card';

    const invitationTitle = document.createElement('strong');
    invitationTitle.textContent = 'Invitation received';
    invitationCard.appendChild(invitationTitle);

    const invitationText = document.createElement('p');
    invitationText.textContent = 'The protected resource returned an invitation. Preparing the SSI wallet sign-in now.';
    invitationCard.appendChild(invitationText);

    invitationContainer.appendChild(invitationCard);
    connectInvitationButton.hidden = false;
    connectInvitationButton.disabled = true;
    connectInvitationButton.textContent = 'Log in with SSI';
    connectInvitationButton.dataset.invitationUrl = '';
    setInvitationAssistMessage('Preparing the wallet sign-in. The button will become available in a moment.');
    setResourceOverlayState({
        label: 'Preparing SSI login',
        title: 'Invitation received from the resource',
        message: 'We received the invitation URL and are preparing the SSI wallet handoff.',
        state: 'awaiting-login',
    });
    setWorkflowProgress('login');
    setWorkflowStatus('Invitation URL received. Preparing the SSI wallet login...');
    setLoaderState('loading');
}

function showWalletApprovalState() {
    setResourceOverlayState({
        label: 'Awaiting credential approval',
        title: 'Waiting for credential exchange approval',
        message: 'The protected resource will appear here as soon as the SSI wallet accepts the exchange.',
        state: 'awaiting-approval',
    });
    setWorkflowProgress('approve');
    setWorkflowStatus('Wallet opened. Waiting for the user to approve the credential exchange.');
    setLoaderState('loading');
}

function showResourceUnlockingState() {
    setResourceOverlayState({
        label: 'Fetching protected resource',
        eyebrow: 'Verification Complete',
        title: 'SSI verification succeeded',
        message: 'Access has been granted. Retrieving the protected patient file now.',
        state: 'unlocking',
    });
    setWorkflowProgress('view');
    setWorkflowStatus('Credential exchange approved. Retrieving the protected resource...');
    setLoaderState('almost');
}

function finalizeUnlockedState(resourceContent) {
    responseArea.textContent = formatResourceContent(resourceContent);
    resourceStage.classList.add('has-content');
    setResourceOverlayState({
        label: 'Protected resource unlocked',
        eyebrow: 'Access Granted',
        title: 'Resource unlocked',
        message: 'SSI verification succeeded. The patient file is now visible.',
        state: 'unlocked',
        hideAfterMs: 900,
    });
    setWorkflowProgress('view', true);
    setWorkflowStatus('Access granted. The protected resource is now visible.');
    setLoaderState('loaded');
    setActionsEnabled(true);
    setFlowPhase('done');
    void refreshAuditGraphs({requestedResource: searchBar.value});
}

// End of a non-repudiable write: either applied by the server (key released by this app), or
// pending until the server recovers the key from the TTP.
function finalizeWriteState(result) {
    const applied = result.status === 'applied';
    responseArea.textContent = applied
        ? `Write applied by the server (HTTP ${result.serverStatus}).\n\nCommitment C\n${result.commitment}\n\nThe NRR signed by the server is stored below, in the evidence.`
        : `NRR received, key withheld.\n\nCommitment C\n${result.commitment}\n\n${result.message}`;
    resourceStage.classList.add('has-content');
    setResourceOverlayState({
        label: applied ? 'Write applied' : 'Write pending (TTP)',
        eyebrow: applied ? 'Write completed' : 'Waiting for the TTP',
        title: applied ? 'Resource written' : 'Key withheld',
        message: applied
            ? 'The server verified the NRO, returned its NRR and applied the write.'
            : 'The server holds the encrypted resource and will recover the key from the TTP.',
        state: 'unlocked',
        hideAfterMs: 1200,
    });
    setWorkflowProgress('view', true);
    setWorkflowStatus(applied
        ? 'Write applied. The NRR of the server is stored in the evidence.'
        : 'NRR received. The server will apply the write once the TTP releases the key.');
    setLoaderState('loaded');
    setActionsEnabled(true);
    setFlowPhase('done');
    void refreshAuditGraphs({requestedResource: searchBar.value});
}

function setActionsEnabled(enabled) {
    getBtn.disabled = !enabled;
    writeBtn.disabled = !enabled;
}

// The Read/Write controls are shown only before an exchange starts. While it runs they are hidden,
// and once it is over they are replaced by a "New request" button; after an error they come back
// directly, so that the request can be retried.
function setFlowPhase(phase) {
    const card = document.querySelector('.resource-card');
    card.dataset.phase = phase;
    searchBar.readOnly = phase !== 'idle';
    document.querySelector('.restart-row').hidden = phase !== 'done';
}

function handleAccessError(error, fallbackMessage = 'Unable to unlock the protected resource.') {
    console.error(error);
    let detail = '';

    if (error?.message) {
        try {
            const parsedMessage = JSON.parse(error.message);
            if (parsedMessage?.invitationUrl) {
                detail = ' The invitation was received, but the SSI wallet handoff could not be prepared.';
            } else {
                detail = ` ${error.message}`;
            }
        } catch (parseError) {
            detail = ` ${error.message}`;
        }
    }

    clearInvitation();
    responseArea.textContent = RESOURCE_LOCKED_PLACEHOLDER;
    resourceStage.classList.remove('has-content');
    setResourceOverlayState({
        label: 'Resource still locked',
        eyebrow: 'Verification Needed',
        title: 'SSI verification not completed',
        message: `${fallbackMessage}${detail}`,
        state: 'locked',
    });
    setWorkflowProgress('request');
    setWorkflowStatus(`${fallbackMessage}${detail}`);
    setLoaderState('hidden');
    setActionsEnabled(true);
    setFlowPhase('idle');
}

function ensureInvitationControls() {
    if (!connectInvitationButton) {
        connectInvitationButton = document.createElement('button');
        connectInvitationButton.type = 'button';
        connectInvitationButton.id = 'connectInvitationButton';
        connectInvitationButton.className = 'invitation-connect-button';
        connectInvitationButton.textContent = 'Log in with SSI';
        connectInvitationButton.hidden = true;
        invitationContainer.insertAdjacentElement('afterend', connectInvitationButton);
    }

    if (!invitationAssistMessage) {
        invitationAssistMessage = document.createElement('p');
        invitationAssistMessage.id = 'invitationAssistMessage';
        invitationAssistMessage.className = 'invitation-helper';
        invitationAssistMessage.hidden = true;
        connectInvitationButton.insertAdjacentElement('afterend', invitationAssistMessage);
    }
}

async function copyTextToClipboard(value) {
    if (navigator.clipboard && window.isSecureContext) {
        await navigator.clipboard.writeText(value);
        return;
    }

    const textarea = document.createElement('textarea');
    textarea.value = value;
    textarea.setAttribute('readonly', 'true');
    textarea.style.position = 'fixed';
    textarea.style.opacity = '0';
    document.body.appendChild(textarea);
    textarea.select();
    document.execCommand('copy');
    textarea.remove();
}

function requestWalletExtensionPopup(invitationUrl) {
    return new Promise((resolve) => {
        if (typeof chrome === 'undefined' || !chrome.runtime?.sendMessage) {
            resolve({opened: false, error: 'Extension messaging unavailable.'});
            return;
        }

        try {
            chrome.runtime.sendMessage(
                USER_WALLET_EXTENSION_ID,
                {
                    type: 'open-wallet-popup',
                    invitationUrl,
                    autoConnect: true,
                },
                (response) => {
                    const runtimeError = chrome.runtime.lastError;
                    if (runtimeError) {
                        resolve({opened: false, error: runtimeError.message});
                        return;
                    }

                    if (!response?.ok) {
                        resolve({opened: false, error: response?.error || 'Extension refused the request.'});
                        return;
                    }

                    resolve({opened: true});
                }
            );
        } catch (error) {
            resolve({opened: false, error: error.message});
        }
    });
}

// Only asked when the resource actually turns out to be NRRead-gated (encryptedresource
// header received). Resolves true for TTP-mediated release, false for CSS-mediated release.
function askReleaseChoice() {
    return new Promise((resolve) => {
        ensureInvitationControls();
        invitationContainer.hidden = false;
        invitationContainer.innerHTML = '';
        connectInvitationButton.hidden = true;

        const card = document.createElement('div');
        card.className = 'invitation-card';

        const title = document.createElement('strong');
        title.textContent = 'Non-repudiable resource';
        card.appendChild(title);

        const text = document.createElement('p');
        text.textContent = 'This resource requires a signed receipt before release. Choose who verifies it and releases the decryption key.';
        card.appendChild(text);

        const buttonRow = document.createElement('div');
        buttonRow.className = 'release-choice-row';

        const cssButton = document.createElement('button');
        cssButton.type = 'button';
        cssButton.className = 'invitation-connect-button';
        cssButton.textContent = 'Release via Solid server';
        cssButton.addEventListener('click', () => {
            invitationContainer.hidden = true;
            resolve(false);
        });

        const ttpButton = document.createElement('button');
        ttpButton.type = 'button';
        ttpButton.className = 'invitation-connect-button';
        ttpButton.textContent = 'Release via TTP';
        ttpButton.addEventListener('click', () => {
            invitationContainer.hidden = true;
            resolve(true);
        });

        buttonRow.appendChild(cssButton);
        buttonRow.appendChild(ttpButton);
        card.appendChild(buttonRow);
        invitationContainer.appendChild(card);

        setResourceOverlayState({
            label: 'Choose release path',
            title: 'Non-repudiable release required',
            message: 'Pick whether the Solid server or the TTP should verify the receipt and release the key.',
            state: 'awaiting-approval',
        });
        setWorkflowStatus('Waiting for the user to choose the release path (Solid server or TTP).');
        setLoaderState('loading');
    });
}

function setInvitationAssistMessage(text) {
    ensureInvitationControls();
    if (!text) {
        invitationAssistMessage.hidden = true;
        invitationAssistMessage.textContent = '';
        return;
    }

    invitationAssistMessage.textContent = text;
    invitationAssistMessage.hidden = false;
}

function clearInvitation() {
    ensureInvitationControls();
    invitationContainer.innerHTML = '';
    invitationContainer.hidden = true;
    connectInvitationButton.hidden = true;
    connectInvitationButton.disabled = false;
    connectInvitationButton.textContent = 'Log in with SSI';
    connectInvitationButton.dataset.invitationUrl = '';
    setInvitationAssistMessage('');
}

function renderInvitation(invitation) {
    ensureInvitationControls();
    clearInvitation();

    invitationContainer.hidden = false;

    const invitationCard = document.createElement('div');
    invitationCard.className = 'invitation-card';

    const invitationTitle = document.createElement('strong');
    invitationTitle.textContent = 'Wallet invitation ready';
    invitationCard.appendChild(invitationTitle);

    const invitationText = document.createElement('p');
    invitationText.textContent = invitation.qrcode
        ? 'Scan the QR code with the SSI wallet, or log in with the wallet extension.'
        : 'Log in with the wallet extension to continue the secure connection.';
    invitationCard.appendChild(invitationText);

    invitationContainer.appendChild(invitationCard);
    connectInvitationButton.dataset.invitationUrl = invitation.url;
    connectInvitationButton.hidden = false;
    connectInvitationButton.textContent = 'Log in with SSI';
    setInvitationAssistMessage('Scan the QR code or launch the wallet extension to continue.');

    if (invitation.qrcode) {
        const qrCodeImage = document.createElement('img');
        qrCodeImage.src = invitation.qrcode;
        qrCodeImage.alt = 'Invitation QR code';
        invitationContainer.appendChild(qrCodeImage);
    }

    showInvitationPendingState();
}

resetResourcePreview();
setWorkflowProgress('request');
setWorkflowStatus('Choose Read or Write, then start the exchange.');

setFlowPhase('idle');

document.querySelector('#restartBtn').addEventListener('click', () => {
    clearInvitation();
    resetResourcePreview();
    setWorkflowProgress('request');
    setWorkflowStatus('Choose Read or Write, then start the exchange.');
    setLoaderState('hidden');
    setFlowPhase('idle');
});

// Read / Write tabs: one pane per operation, sharing the resource URL and the viewer.
document.querySelectorAll('.mode-tab').forEach((tab) => {
    tab.addEventListener('click', () => {
        document.querySelectorAll('.mode-tab').forEach((other) => {
            const active = other === tab;
            other.classList.toggle('is-active', active);
            other.setAttribute('aria-selected', String(active));
        });
        document.querySelectorAll('.mode-pane').forEach((pane) => {
            pane.hidden = pane.dataset.pane !== tab.dataset.mode;
        });
    });
});
setLoaderState('hidden');
void refreshAuditGraphs({requestedResource: searchBar.value});

// Applies this replica's org name/eyebrow/accent colors, so different demo-app instances
// (e.g. a private vs a public hospital) are visibly distinct even though they run the same code.
async function applyBranding() {
    try {
        const identity = await fetchThisAppIdentity();
        if (identity.orgName) {
            document.title = `${identity.orgName} - Access Console`;
            const headingEl = document.querySelector('#heading');
            if (headingEl) {
                headingEl.textContent = 'Clinical Records Access';
            }
        }
        const eyebrowEl = document.querySelector('.app-header .eyebrow');
        if (eyebrowEl && identity.orgEyebrow) {
            eyebrowEl.textContent = identity.orgEyebrow;
        }
        const orgBadgeEl = document.querySelector('#orgBadge');
        if (orgBadgeEl && identity.orgName) {
            orgBadgeEl.textContent = identity.orgName;
        }
        if (identity.themePrimary) {
            document.documentElement.style.setProperty('--primary', identity.themePrimary);
        }
        if (identity.themePrimaryStrong) {
            document.documentElement.style.setProperty('--primary-strong', identity.themePrimaryStrong);
        }
    } catch (error) {
        console.warn('Unable to apply branding.', error);
    }
}

void applyBranding();

getBtn.onclick = async function () {
    if (getBtn.disabled) {
        return;
    }

    const identity = await fetchThisAppIdentity();
    user = identity.agent;
    issuer = identity.issuer;
    appName = identity.client;

    setActionsEnabled(false);
    setFlowPhase('running');
    clearInvitation();
    showPreparationState();

    //Send requests following protocol
    //VcBasedrequests();
    try {
        await VcBasedrequestsDID();
    } catch (error) {
        handleAccessError(error);
    }
    //VcBasedrequestsFake();
    //Send requests following protocol - without user input and measure average time taken
    //speedTests(500);
};

writeBtn.onclick = async function () {
    if (writeBtn.disabled || getBtn.disabled) {
        return;
    }

    const identity = await fetchThisAppIdentity();
    user = identity.agent;
    issuer = identity.issuer;
    appName = identity.client;

    setActionsEnabled(false);
    setFlowPhase('running');
    clearInvitation();
    showPreparationState();
    try {
        await VcBasedWriteDID();
    } catch (error) {
        handleAccessError(error, 'Unable to write the protected resource.');
    }
};

document.addEventListener('click', async (event) => {
    const connectButton = event.target.closest('#connectInvitationButton');
    if (!connectButton) {
        return;
    }

    const invitationUrl = connectButton.dataset.invitationUrl;
    if (!invitationUrl) {
        return;
    }

    const originalLabel = connectButton.textContent;
    connectButton.disabled = true;
    connectButton.textContent = 'Opening...';
    let copied = false;
    let popupResult = {opened: false, error: 'Popup request not sent.'};
    let extensionWindow = null;

    try {
        try {
            await copyTextToClipboard(invitationUrl);
            copied = true;
        } catch (error) {
            console.warn('Unable to copy invitation URL automatically.', error);
        }

        try {
            popupResult = await requestWalletExtensionPopup(invitationUrl);
        } catch (error) {
            popupResult = {opened: false, error: error.message};
        }

        if (!popupResult.opened) {
            const walletExtensionUrl = buildWalletExtensionUrl(invitationUrl);
            extensionWindow = window.open(walletExtensionUrl, '_blank', 'noopener,noreferrer');
        }
    } finally {
        connectButton.disabled = false;
        connectButton.textContent = originalLabel;
    }

    if (popupResult.opened) {
        showWalletApprovalState();
        setInvitationAssistMessage(copied
            ? 'The wallet popup opened and the connection link was copied to the clipboard.'
            : 'The wallet popup opened and the connection request was forwarded automatically.');
        return;
    }

    if (!extensionWindow) {
        showInvitationPendingState();
        setInvitationAssistMessage(`Unable to open the wallet automatically. ${popupResult.error || 'Please scan the QR code to continue.'}`);
        return;
    }

    showWalletApprovalState();

    if (copied) {
        setInvitationAssistMessage('The fallback wallet tab was opened and the connection link was copied to the clipboard.');
        return;
    }

    setInvitationAssistMessage('The fallback wallet tab was opened. If the automatic handoff does not start, continue with the QR code.');
});

refreshAuditGraphButton.addEventListener('click', () => {
    void refreshAuditGraphs({requestedResource: searchBar.value});
});

searchBar.addEventListener('change', () => {
    void refreshAuditGraphs({requestedResource: searchBar.value});
});

async function VcBasedrequests() {
    const url = searchBar.value;
    //If we have a VP and just arrived from a redirect, use it to send a request for the resource from CSS server
    if (params.get("vp")) {
        const VP = params.get("vp");
        console.log('Sending request for the resource with a VP...');
        showResourceUnlockingState();
        const resource = await requestWithVP(url, VP);
        console.log(resource);
        finalizeUnlockedState(resource);
        //Otherwise, send first request and follow protocol to acquire VP
    } else {
        console.log("Sending first request for the resource...");
        //Message containing the app, issuer and user, requesting the resource at the url entered in the input box
        const initialResponse = await fetchJsonBody(url, {
            method: "POST",
            headers: {
                'vc': 'true'//So the server's VcHttpHandler component handles it
            },
            body: JSON.stringify({
                'VPCompliant': false,
                'agent': user,
                'client': appName,
                'issuer': issuer,
            })
        });
        const VPrequest = initialResponse.data;

        if (!VPrequest) {
            throw new Error('The resource server did not return a verification request.');
        }

        console.log(VPrequest);

        let obj_new_request;
        if (VPrequest.VerifiablePresentation !== undefined) { // Classical, no agent used
            obj_new_request = {
                challenge: VPrequest.VerifiablePresentation.challenge,
                domain: VPrequest.VerifiablePresentation.domain,
                owner: VPrequest.VerifiablePresentation.query.credentialQuery.owner.id,
                issuer: VPrequest.VerifiablePresentation.query.credentialQuery.issuer.id,
                creator: VPrequest.VerifiablePresentation.query.credentialQuery.creator.id,
                client: VPrequest.VerifiablePresentation.query.credentialQuery.client.id,
                agent: VPrequest.VerifiablePresentation.query.credentialQuery.agent.id
            }
        } else {
            obj_new_request = {
                challenge: VPrequest.options.challenge,
                domain: VPrequest.options.domain,
                target: VPrequest.presentation_definition.requestACP.target,
                owner: VPrequest.presentation_definition.requestACP.owner,
                issuer: VPrequest.presentation_definition.requestACP.issuer,
                creator: VPrequest.presentation_definition.requestACP.creator,
                client: VPrequest.presentation_definition.requestACP.client,
                agent: VPrequest.presentation_definition.requestACP.agent,
                input_descriptors: JSON.stringify(VPrequest.presentation_definition.input_descriptors)
            }
            if (VPrequest.type[0] === "VerifiablePresentationRequest") {
                // It is signed, so, we have almost all the fields, except for the new proof field
                obj_new_request.vpr = JSON.stringify(VPrequest)
            }
        }

        if (obj_new_request.target && url !== obj_new_request.target) {
            throw new Error("The resource server returned a mismatched target.");
        }

        console.log(obj_new_request);

        await delay(1000);
        const invitation = await fetchJson(`${appBaseUrl}/generateInvitation`);
        obj_new_request.connectionId = invitation.connectionId;
        renderInvitation(invitation);

        const proof = await postFormJson(`${appBaseUrl}/requestUserCredential`, obj_new_request);
        clearInvitation();
        showResourceUnlockingState();
        const resource = await requestWithVP(url, JSON.stringify(proof));
        console.log(resource);
        finalizeUnlockedState(resource);
    }
}


async function VcBasedrequestsDID() {
    const url = searchBar.value;

    // Log in with the wallet FIRST, before ever contacting the CSS: the app doesn't hardcode
    // which patient is connecting, it discovers the DID from the wallet itself. The DID Exchange
    // handshake cryptographically authenticates it (see DidExchangeProtocol.processRequest in
    // the credo-ts fork, which verifies the requester's did:web against a signed attachment) -
    // /connectionIdentity just reads that verified value back out once the connection completes.
    showInvitationSetupState();
    await delay(1000);
    const invitation = await fetchJson(`${appBaseUrl}/generateInvitation`);
    renderInvitation(invitation);

    setWorkflowStatus('Invitation ready. Waiting for the user to log in with the SSI wallet...');
    const identity = await fetchJson(`${appBaseUrl}/connectionIdentity?connectionId=${encodeURIComponent(invitation.connectionId)}`);
    clearInvitation();
    user = identity.did;

    console.log(`Sending first request for the resource as ${user}...`);
    setWorkflowStatus(`Logged in as ${user}. Requesting the resource...`);

    // Opt-in request: declares which agent/issuer/client to check against the resource's ACR
    // (checkAcr), via headers - not a DIDComm connection, that part stays gone. A resource whose
    // public read is only granted via acl:NRRead comes back as 401 with the proof request
    // embedded in WWW-Authenticate.
    const initialResponse = await fetch(url, {
        method: "GET",
        headers: {
            'didvc': 'true',
            'agent': user,
            'client': appName,
            'issuer': issuer,
            'Cache-Control': 'no-cache'
        }
    });

    if (initialResponse.ok) {
        // Plain acl:Read - the resource is returned directly.
        const resource = await initialResponse.text();
        finalizeUnlockedState(resource);
        return;
    }

    if (initialResponse.status !== 401) {
        const errorMessage = await initialResponse.text().catch(() => '');
        throw new Error(errorMessage || `Request failed with status ${initialResponse.status}.`);
    }

    const didcommAuthenticate = parseDidcommAuthenticateHeader(initialResponse.headers.get('Www-Authenticate'));
    const serializedProofRequest = didcommAuthenticate.proofRequest;
    if (!serializedProofRequest) {
        throw new Error('The resource server did not return a proof request.');
    }

    const proofRequest = deserializeProofRequest(serializedProofRequest);
    if (proofRequest.presentation_definition?.requestACP?.target && url !== proofRequest.presentation_definition.requestACP.target) {
        throw new Error("The resource server returned a mismatched target.");
    }

    // Get the Verifiable Presentation from the User's own wallet, reusing the connection
    // established above - no new invitation needed, the wallet is already logged in.
    const proofRequestPayload = buildProofRequestPayload(proofRequest, serializedProofRequest, invitation.connectionId);
    showWalletApprovalState();
    setWorkflowStatus('Resource requires a credential. Waiting for the user to approve sharing it...');
    const proof = await postFormJson(`${appBaseUrl}/requestUserCredential`, proofRequestPayload);
    showResourceUnlockingState();

    // Resubmit with the VP as a plain header.
    const vpResponse = await fetch(url, {
        method: "GET",
        headers: {'vp': JSON.stringify(proof), 'Cache-Control': 'no-cache'}
    });

    const encryptedResourceHeader = vpResponse.headers.get('encryptedresource');
    if (!encryptedResourceHeader) {
        if (!vpResponse.ok) {
            const errorMessage = await vpResponse.text().catch(() => '');
            throw new Error(errorMessage || `Request failed with status ${vpResponse.status}.`);
        }
        const resource = await vpResponse.text();
        finalizeUnlockedState(resource);
        return;
    }

    // Only acl:NRRead was granted - ask the user who should verify the receipt and
    // release the decryption key, then sign the NRR accordingly.
    setWorkflowStatus('Non-repudiable read only. Waiting for the user to choose who releases the decryption key...');
    setProgressPercent(85);
    // E is the body of the response; the header carries Y, h, h_K and the NRO.
    const encryptedResourceBody = await vpResponse.text();
    const useTtp = await askReleaseChoice();
    setWorkflowStatus(`Releasing the decryption key via the ${useTtp ? 'trusted third party' : 'Solid server'}...`);
    setProgressPercent(92);
    const releaseResult = await fetchJson(`${appBaseUrl}/completeNonRepudiableRelease`, {
        method: "POST",
        headers: {'Content-Type': 'application/json'},
        // The VPR carries DID_V (owner) and n_c (challenge), which the app needs to recompute C.
        body: JSON.stringify({url, agent: user, encryptedResource: encryptedResourceHeader, E: encryptedResourceBody, vpr: serializedProofRequest, useTtp})
    });
    finalizeUnlockedState(releaseResult.content);
}

// Non-repudiable write (paper Section 2.3.3). Same authentication as the read - wallet login, `didvc`
// request, VP from the user - but on a PUT. The app backend then runs the exchange with the server:
// E, Y_w, h, h_K and its NRO (w1), the NRR of the server (w2), and the release of K_W (w3), unless the
// key is withheld, in which case the server recovers it from the TTP.
async function VcBasedWriteDID() {
    const url = searchBar.value;
    const content = writeContent.value;

    showInvitationSetupState();
    await delay(1000);
    const invitation = await fetchJson(`${appBaseUrl}/generateInvitation`);
    renderInvitation(invitation);

    setWorkflowStatus('Invitation ready. Waiting for the user to log in with the SSI wallet...');
    const identity = await fetchJson(`${appBaseUrl}/connectionIdentity?connectionId=${encodeURIComponent(invitation.connectionId)}`);
    clearInvitation();
    user = identity.did;

    setWorkflowStatus(`Logged in as ${user}. Asking to write the resource...`);
    const initialResponse = await fetch(url, {
        method: "PUT",
        headers: {
            'didvc': 'true',
            'agent': user,
            'client': appName,
            'issuer': issuer,
            'Cache-Control': 'no-cache'
        }
    });
    if (initialResponse.status !== 401) {
        const errorMessage = await initialResponse.text().catch(() => '');
        throw new Error(errorMessage || `Write request failed with status ${initialResponse.status}.`);
    }

    const didcommAuthenticate = parseDidcommAuthenticateHeader(initialResponse.headers.get('Www-Authenticate'));
    const serializedProofRequest = didcommAuthenticate.proofRequest;
    if (!serializedProofRequest) {
        throw new Error('The resource server did not return a proof request.');
    }
    const proofRequest = deserializeProofRequest(serializedProofRequest);
    if (proofRequest.presentation_definition?.requestACP?.target && url !== proofRequest.presentation_definition.requestACP.target) {
        throw new Error("The resource server returned a mismatched target.");
    }

    const proofRequestPayload = buildProofRequestPayload(proofRequest, serializedProofRequest, invitation.connectionId);
    showWalletApprovalState();
    setWorkflowStatus('Writing requires a credential. Waiting for the user to approve sharing it...');
    const proof = await postFormJson(`${appBaseUrl}/requestUserCredential`, proofRequestPayload);
    showResourceUnlockingState();

    const withhold = withholdKey.checked;
    setWorkflowStatus(withhold
        ? 'Sending the encrypted resource and the NRO; the key is withheld, the server will turn to the TTP...'
        : 'Sending the encrypted resource and the NRO, then releasing the key...');
    setProgressPercent(90);
    const result = await fetchJson(`${appBaseUrl}/completeNonRepudiableWrite`, {
        method: "POST",
        headers: {'Content-Type': 'application/json'},
        body: JSON.stringify({
            url,
            agent: user,
            vpr: serializedProofRequest,
            vp: JSON.stringify(proof),
            content,
            contentType: 'text/plain',
            method: 'PUT',
            withholdKey: withhold,
        })
    });
    finalizeWriteState(result);
}

//Sends request to User app and ask for a VP
//Gets redirected to User HTML page and should return to App with VP
async function getVP(nonce, domain) {
    console.log("Sending request to the User app...");
    let url = 'http://localhost:8081/vprequest';
    let response = await fetch(url, {
        redirect: "follow",
        method: "POST",
        headers: {
            "Accept": "application/json",
            "Content-Type": "application/json"
        },
        body: JSON.stringify({
            user: user,
            application: appName,
            vcissuer: issuer,
            nonce: nonce,
            domain: domain,
            redirect_uri: window.location.href
        })
    });
    if (response.url !== undefined) {
        window.location = response.url;
    } else {
        console.log('Redirect URI not included in response.');
        return;
    }
}

async function requestWithVP(url, vpJwt) {
    const msg = {
        method: "GET",
        headers: {
            'vp': vpJwt,
            'Cache-Control': 'no-cache'
        }
    };
    const response2 = await fetch(url, msg);
    console.log(`Sent second request: ${JSON.stringify(msg)}`);

    if (!response2.ok) {
        const errorMessage = await response2.text().catch(() => '');
        throw new Error(errorMessage || `Request failed with status ${response2.status}.`);
    }

    const res = await response2.text();
    return res;
}

//full protocol from start to finish
async function speedTest() {
    let startTime = performance.now();
    //console.log(`Start Time: ${startTime}`);

    let url = searchBar.value;
    //Send first request and follow protocol to acquire VP
    //console.log("Sending first request for the resource...");
    //Message containing the app, issuer and user, requesting the resource at the url entered in the input box
    let response = await fetch(url, {
        method: "POST",
        headers: {
            'vc': 'true'//So the server's VcHttpHandler component handles it
        },
        body: JSON.stringify({
            'user': user,
            'app': appName,
            'vcissuer': issuer,
        })
    });
    let result = await response.json();
    responseArea.textContent = JSON.stringify(result);
    let VPrequest = result;
    let nonce = undefined;
    let domain = undefined;
    try {
        nonce = VPrequest.VerifiablePresentation.challenge;
        domain = VPrequest.VerifiablePresentation.domain;
    } catch (e) {
        console.log("No nonce or domain received in response");
        return;
    }
    //Send request to User to acquire VP
    console.log("Sending request to the User app...");
    let uri = 'http://localhost:8081/vprequest_speed_test';
    let res = await fetch(uri, {
        method: "POST",
        headers: {
            "Accept": "application/json",
            "Content-Type": "application/json"
        },
        body: JSON.stringify({
            user: user,
            application: appName,
            vcissuer: issuer,
            nonce: nonce,
            domain: domain,
        })
    });

    //Request resource with VP
    let VP = await res.text();
    //console.log(VP);
    //console.log('Sending request for the resource with a VP...');
    let resource = await requestWithVP(url, VP);
    //console.log(resource);

    responseArea.textContent = resource;
    let endTime = performance.now();
    //console.log(`End Time: ${endTime}`);
    let timeTaken = endTime - startTime;
    //console.log(`Time Taken: ${timeTaken} milliseconds`);
    return timeTaken;
}

async function speedTests(sampleSize) {
    console.log(`Sending ${sampleSize} requests using VC-based protocol...`)
    let i = 1;
    let totalTime = 0;
    while (i <= sampleSize) {
        console.log(`Request ${i}:`);
        totalTime += await speedTest();
        i++;
    }
    let averageTime = totalTime / sampleSize;
    console.log(`Average Time: ${averageTime}`);
}

function syntaxHighlight(json) {
    json = json.replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;');
    return json.replace(/("(\\u[a-zA-Z0-9]{4}|\\[^u]|[^\\"])*"(\s*:)?|\b(true|false|null)\b|-?\d+(?:\.\d*)?(?:[eE][+\-]?\d+)?)/g, function (match) {
        var cls = 'number';
        if (/^"/.test(match)) {
            if (/:$/.test(match)) {
                cls = 'key';
            } else {
                cls = 'string';
            }
        } else if (/true|false/.test(match)) {
            cls = 'boolean';
        } else if (/null/.test(match)) {
            cls = 'null';
        }
        return '<span class="' + cls + '">' + match + '</span>';
    });
}
