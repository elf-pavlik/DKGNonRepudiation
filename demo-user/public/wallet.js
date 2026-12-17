// Same origin: this page is served by the wallet itself.
const API_BASE = ''

const readyStatus = document.querySelector('#readyStatus')
const walletUpdatedAt = document.querySelector('#walletUpdatedAt')
const walletOverview = document.querySelector('#walletOverview')
const invitationForm = document.querySelector('#invitationForm')
const invitationUrl = document.querySelector('#invitationUrl')
const requestCredentialButton = document.querySelector('#requestCredentialButton')
const message = document.querySelector('#message')
const credentialCount = document.querySelector('#credentialCount')
const pendingCount = document.querySelector('#pendingCount')
const activityCount = document.querySelector('#activityCount')
const credentials = document.querySelector('#credentials')
const pending = document.querySelector('#pending')
const activityFeed = document.querySelector('#activityFeed')
const LAUNCHED_INVITATION_URL_KEY = 'launchedInvitationUrl'
const LAUNCHED_INVITATION_AUTO_CONNECT_KEY = 'launchedInvitationAutoConnect'
const launchParams = new URLSearchParams(window.location.search)
const launchedInvitationUrl = launchParams.get('invitationUrl')
const shouldAutoConnectInvitation = launchParams.get('autoConnect') === '1'
let hasHandledLaunchedInvitation = false
// Signature of what is on screen: re-rendering only when it changes keeps the selected credential
// and the open sections while the wallet is polled.
let lastRenderSignature = ''

async function api(path, options = {}) {
  const response = await fetch(`${API_BASE}${path}`, {
    headers: {'Content-Type': 'application/json'},
    ...options,
  })
  const data = await response.json()
  if (!response.ok) throw new Error(data.error || 'Request failed')
  return data
}

function escapeHtml(value) {
  return String(value)
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;')
    .replace(/'/g, '&#039;')
}

function pretty(value) {
  return JSON.stringify(value, null, 2)
}

function formatDateTime(value) {
  if (!value) return 'Not available'
  const date = new Date(value)
  if (Number.isNaN(date.getTime())) return 'Not available'
  return date.toLocaleString()
}

function shortValue(value, fallback = 'Not available') {
  if (!value) return fallback
  if (value.length <= 52) return value
  return `${value.slice(0, 24)}...${value.slice(-18)}`
}

// Readable name of a did:web: its host, without the path suffixes used by this demo.
function didName(value, fallback = 'Unknown') {
  if (!value) return fallback
  const parts = String(value).split('#')[0].split(':')
  if (parts[0] !== 'did') return value
  if (parts[1] !== 'web') return shortValue(value)
  const host = parts[2] || value
  if (host === 'raw.githubusercontent.com') return parts.slice(4, 5).join('') || host
  return host
}

function resourceName(value) {
  try {
    const url = new URL(value)
    return {name: url.pathname.split('/').filter(Boolean).pop() || url.pathname, where: url.host}
  } catch {
    return {name: value || 'Unknown resource', where: ''}
  }
}

function timeAgo(value) {
  const date = new Date(value)
  if (!value || Number.isNaN(date.getTime())) return ''
  const seconds = Math.round((Date.now() - date.getTime()) / 1000)
  if (seconds < 45) return 'just now'
  if (seconds < 3600) return `${Math.round(seconds / 60)} min ago`
  if (seconds < 86400) return `${Math.round(seconds / 3600)} h ago`
  return date.toLocaleDateString()
}

function chip(label, value, {title = value, tone = ''} = {}) {
  return `
    <span class="chip ${tone ? `chip-${tone}` : ''}" title="${escapeHtml(title || '')}">
      <span class="chip-label">${escapeHtml(label)}</span>${escapeHtml(value)}
    </span>`
}

function credentialTitle(credentialOption) {
  const types = Array.isArray(credentialOption.summary?.types) ? credentialOption.summary.types : []
  const type = types[0] || credentialOption.types?.[0] || credentialOption.type || 'Credential'
  // ExampleDegreeCredential -> Example Degree Credential
  return String(type).replace(/([a-z])([A-Z])/g, '$1 $2')
}

// camelCase / PascalCase -> "Camel case"
function humanize(value) {
  const words = String(value).replace(/([a-z])([A-Z])/g, '$1 $2').replace(/[_-]+/g, ' ').trim()
  return words.charAt(0).toUpperCase() + words.slice(1)
}

// The claims of a credential, flattened to [label, value] pairs: {degree: {name: 'Engineering'}}
// becomes ['Degree name', 'Engineering'].
function claimPairs(credential) {
  const subject = credential?.credentialSubject || credential?.subject || {}
  const claims = subject.claims || subject
  const pairs = []
  const walk = (value, path) => {
    if (value && typeof value === 'object' && !Array.isArray(value)) {
      for (const [key, nested] of Object.entries(value)) {
        if (key !== 'id') walk(nested, [...path, key])
      }
      return
    }
    const shown = Array.isArray(value) ? value.join(', ') : String(value)
    pairs.push([humanize(path.join(' ')), /^[A-Z][a-z]+[A-Z]/.test(shown) ? humanize(shown) : shown])
  }
  walk(claims, [])
  return pairs
}

// The main claim values, in one short line (used in the request card).
function credentialClaims(credential) {
  return claimPairs(credential).filter(([label]) => !/type$/i.test(label)).map(([label, value]) => `${label}: ${value}`)
}

function formatDate(value) {
  const date = new Date(value)
  return !value || Number.isNaN(date.getTime()) ? undefined : date.toLocaleDateString()
}

// What a stored credential says and how it is secured, as chips instead of the raw JSON.
function credentialChips(credential, record = {}) {
  const proof = Array.isArray(credential?.proof) ? credential.proof[0] : credential?.proof
  const claims = claimPairs(credential).map(([label, value]) => chip(label, value, {tone: 'claim'}))
  const meta = [
    chip('Issuer', didName(record.issuer || credential?.issuer?.id || credential?.issuer), {title: record.issuer || credential?.issuer}),
    formatDate(credential?.issuanceDate) ? chip('Issued', formatDate(credential.issuanceDate)) : '',
    credential?.expirationDate ? chip('Expires', formatDate(credential.expirationDate)) : '',
    proof?.type ? chip('Signed with', humanize(proof.type.replace(/Signature\d+$/, '')), {title: proof.type}) : '',
    proof ? chip('Status', 'Signed', {tone: 'ok'}) : '',
  ]
  return `
    <div class="chip-row chip-row-tight">${claims.join('')}</div>
    <div class="chip-row chip-row-tight">${meta.join('')}</div>`
}

function renderWalletOverview(state) {
  const currentConnection = state.currentConnection || {}
  const stats = state.stats || {}
  const pendingTotal = (stats.pendingOffers ?? 0) + (stats.pendingProofs ?? 0)

  walletOverview.innerHTML = [
    chip('You', didName(state.did), {title: state.did}),
    chip('App', currentConnection.label || didName(currentConnection.invitationDid, 'None'),
      {title: currentConnection.invitationDid || currentConnection.id || 'No connection'}),
    chip('Credentials', String(stats.credentials ?? 0)),
    chip('Pending', String(pendingTotal), {tone: pendingTotal > 0 ? 'attention' : ''}),
  ].join('')
}

function renderCredentialOffers(offers) {
  return offers.map((offer) => {
    const credential = offer.credential || {}
    const types = Array.isArray(credential.type) ? credential.type.filter((type) => type !== 'VerifiableCredential') : []
    const id = offer.recordId || offer.id
    return `
      <article class="request-card">
        <div class="request-head">
          <span class="request-icon" aria-hidden="true">＋</span>
          <div>
            <strong><span class="who">${escapeHtml(didName(credential.issuer?.id || credential.issuer))}</span> offers you a credential</strong>
            <span class="muted">${escapeHtml(timeAgo(offer.createdAt))}</span>
          </div>
        </div>
        <div class="credential-option is-static credential-card">
          <strong>${escapeHtml(types[0] ? humanize(types[0]) : 'Credential')}</strong>
          ${credentialChips(credential)}
        </div>
        <div class="actions">
          <button class="btn btn-secondary" data-action="decline-credential" data-id="${id}">Decline</button>
          <button class="btn btn-primary" data-action="accept-credential" data-id="${id}">Accept</button>
        </div>
      </article>
    `
  })
}

function renderProofRequests(proofs) {
  return proofs.map((proof) => {
    const acp = proof.acpRequest || {}
    const availableCredentials = Array.isArray(proof.availableCredentials) ? proof.availableCredentials : []
    const isLoadingCredentials = proof.isLoadingCredentials === true
    const resource = resourceName(acp.target)
    const app = proof.connection?.label || didName(acp.client)
    const acceptDisabled = isLoadingCredentials || availableCredentials.length === 0 ? 'disabled' : ''

    const options = availableCredentials.map((credential, index) => {
      const descriptors = Array.isArray(credential.descriptors) ? credential.descriptors : []
      const purpose = descriptors.map((descriptor) => descriptor.name || descriptor.id).join(', ')
      return `
        <label class="credential-option">
          <input type="radio" name="proof-credential-${proof.id}" value="${escapeHtml(credential.id)}" ${index === 0 ? 'checked' : ''}>
          <span class="credential-option-body">
            <strong>${escapeHtml(credentialTitle(credential))}</strong>
            <span class="muted">Issued by ${escapeHtml(didName(credential.summary?.issuer || credential.credential?.issuer))}</span>
            <span class="claims">${escapeHtml(credentialClaims(credential.credential).join(' · '))}</span>
            ${purpose ? `<span class="purpose">${escapeHtml(purpose)}</span>` : ''}
          </span>
        </label>`
    }).join('')

    return `
      <article class="request-card">
        <div class="request-head">
          <span class="request-icon" aria-hidden="true">?</span>
          <div>
            <strong><span class="who">${escapeHtml(app)}</span> asks for your credential</strong>
            <span class="muted">${escapeHtml(timeAgo(proof.createdAt))}</span>
          </div>
        </div>

        <div class="resource-line">
          <span class="muted">To access</span>
          <strong title="${escapeHtml(acp.target || '')}">${escapeHtml(resource.name)}</strong>
          ${resource.where ? `<span class="muted">on ${escapeHtml(resource.where)}</span>` : ''}
        </div>

        <div class="chip-row chip-row-tight">
          ${chip('Server', didName(acp.owner), {title: acp.owner})}
          ${chip('App', didName(acp.client), {title: acp.client})}
        </div>

        <div class="choose">
          <span class="input-label">You will share</span>
          ${isLoadingCredentials ? '<p class="supporting-text">Checking your credentials...</p>'
            : proof.credentialsLoadError ? `<p class="supporting-text">${escapeHtml(proof.credentialsLoadError)}</p>`
            : availableCredentials.length ? options
            : '<p class="supporting-text warning">You hold no credential matching this request.</p>'}
        </div>

        <details class="details-block">
          <summary>Technical details</summary>
          <dl class="tech-list">
            <dt>Resource</dt><dd>${escapeHtml(acp.target || '')}</dd>
            <dt>App</dt><dd>${escapeHtml(acp.client || '')}</dd>
            <dt>Server</dt><dd>${escapeHtml(acp.owner || '')}</dd>
            <dt>Holder</dt><dd>${escapeHtml(acp.agent || '')}</dd>
            <dt>Issuer</dt><dd>${escapeHtml(acp.issuer || '')}</dd>
          </dl>
        </details>

        <div class="actions">
          <button class="btn btn-secondary" data-action="decline-proof" data-id="${proof.id}">Decline</button>
          <button class="btn btn-primary" data-action="accept-proof" data-id="${proof.id}" ${acceptDisabled}>Share credential</button>
        </div>
      </article>
    `
  })
}

function renderStoredCredentials(storedCredentials) {
  credentialCount.textContent = String(storedCredentials.length)

  if (storedCredentials.length === 0) {
    credentials.className = 'empty-state'
    credentials.textContent = 'No stored credential yet.'
    return
  }

  credentials.className = 'stack'
  credentials.innerHTML = storedCredentials.map((record) => `
    <article class="credential-option is-static credential-card">
      <strong>${escapeHtml(credentialTitle(record))}</strong>
      ${credentialChips(record.credential, record)}
    </article>
  `).join('')
}

function renderActivity(activities) {
  activityCount.textContent = String(activities.length)

  if (activities.length === 0) {
    activityFeed.className = 'empty-state'
    activityFeed.textContent = 'Waiting for wallet events.'
    return
  }

  activityFeed.className = 'timeline'
  activityFeed.innerHTML = activities.slice(0, 15).map((activity) => `
    <div class="timeline-item">
      <span class="timeline-dot ${/declin|fail|error/i.test(activity.type || '') ? 'is-bad' : /accept|complet|stored/i.test(activity.type || '') ? 'is-good' : ''}"></span>
      <span class="timeline-text">${escapeHtml(activity.message)}</span>
      <time title="${escapeHtml(formatDateTime(activity.createdAt))}">${escapeHtml(timeAgo(activity.createdAt))}</time>
    </div>
  `).join('')
}

async function submitInvitation(invitation) {
  await api('/api/invitations', {
    method: 'POST',
    body: JSON.stringify({invitationUrl: invitation}),
  })
}

async function connectInvitation(invitation, successMessage = 'Invitation submitted.') {
  message.textContent = 'Connecting...'
  await submitInvitation(invitation)
  invitationUrl.value = ''
  message.textContent = successMessage
  await refresh()
}

function clearLaunchParams() {
  const cleanUrl = `${window.location.pathname}${window.location.hash || ''}`
  window.history.replaceState(null, document.title, cleanUrl)
}

async function readStoredLaunchInvitation() {
  if (typeof chrome === 'undefined' || !chrome.storage?.local) return null

  const values = await chrome.storage.local.get([
    LAUNCHED_INVITATION_URL_KEY,
    LAUNCHED_INVITATION_AUTO_CONNECT_KEY,
  ])

  if (!values[LAUNCHED_INVITATION_URL_KEY]) return null

  return {
    invitationUrl: values[LAUNCHED_INVITATION_URL_KEY],
    autoConnect: values[LAUNCHED_INVITATION_AUTO_CONNECT_KEY] !== false,
    source: 'storage',
  }
}

async function clearStoredLaunchInvitation() {
  if (typeof chrome === 'undefined' || !chrome.storage?.local) return

  await chrome.storage.local.remove([
    LAUNCHED_INVITATION_URL_KEY,
    LAUNCHED_INVITATION_AUTO_CONNECT_KEY,
  ])
}

async function getLaunchedInvitation() {
  if (launchedInvitationUrl) {
    return {
      invitationUrl: launchedInvitationUrl,
      autoConnect: shouldAutoConnectInvitation,
      source: 'query',
    }
  }

  return readStoredLaunchInvitation()
}

async function clearLaunchedInvitation(source) {
  if (source === 'query') clearLaunchParams()
  await clearStoredLaunchInvitation()
}

async function handleLaunchedInvitation() {
  if (hasHandledLaunchedInvitation) return

  const launchedInvitation = await getLaunchedInvitation()
  if (!launchedInvitation) return

  hasHandledLaunchedInvitation = true
  invitationUrl.value = launchedInvitation.invitationUrl

  if (!launchedInvitation.autoConnect) {
    message.textContent = 'Invitation received from the app.'
    await clearLaunchedInvitation(launchedInvitation.source)
    return
  }

  try {
    await connectInvitation(launchedInvitation.invitationUrl, 'Invitation received from the app.')
  } catch (error) {
    message.textContent = `Automatic connection failed: ${error.message}`
  } finally {
    await clearLaunchedInvitation(launchedInvitation.source)
  }
}

async function refresh() {
  const state = await api('/api/state')
  readyStatus.textContent = state.ready ? 'Ready' : 'Starting'
  requestCredentialButton.disabled = !state.ready
  walletUpdatedAt.textContent = state.updatedAt ? formatDateTime(state.updatedAt) : 'Waiting'
  const signature = JSON.stringify([state.ready, state.did, state.currentConnection, state.stats, state.credentialOffers,
    state.proofRequests, state.credentials?.length, state.activities?.[0]?.id])
  if (signature === lastRenderSignature) return state
  lastRenderSignature = signature
  renderWalletOverview(state)

  const offers = Object.entries(state.credentialOffers || {}).map(([recordId, offer]) => ({
    ...offer,
    id: offer?.id || recordId,
    recordId: offer?.recordId || recordId,
    credentialId: offer?.credentialId || offer?.credential?.id,
  }))
  const proofs = Object.entries(state.proofRequests || {}).map(([proofRecordId, proof]) => ({
    ...proof,
    id: proof?.id || proofRecordId,
  }))
  const storedCredentials = Array.isArray(state.credentials) ? state.credentials : []
  renderStoredCredentials(storedCredentials)
  renderActivity(Array.isArray(state.activities) ? state.activities : [])

  const sections = [
    ...renderCredentialOffers(offers),
    ...renderProofRequests(proofs),
  ]
  pendingCount.textContent = String(sections.length)
  pendingCount.classList.toggle('count-attention', sections.length > 0)

  if (sections.length === 0) {
    pending.className = 'empty-state'
    pending.textContent = state.ready ? 'No pending wallet actions.' : 'Wallet is starting.'
    return
  }

  pending.className = 'stack'
  pending.innerHTML = sections.join('')

  return state
}

invitationForm.addEventListener('submit', async (event) => {
  event.preventDefault()
  try {
    await connectInvitation(invitationUrl.value)
  } catch (error) {
    message.textContent = error.message
  }
})

requestCredentialButton.addEventListener('click', async () => {
  requestCredentialButton.disabled = true
  message.textContent = 'Requesting credential...'

  try {
    await api('/api/issuer/request-credential', {
      method: 'POST',
      body: JSON.stringify({}),
    })
    message.textContent = 'Credential request sent. Wait for the issuer offer.'
    await refresh()
  } catch (error) {
    message.textContent = error.message
  } finally {
    requestCredentialButton.disabled = false
  }
})

const BUSY_LABELS = {
  'accept-credential': 'Accepting...',
  'decline-credential': 'Declining...',
  'accept-proof': 'Sharing credential...',
  'decline-proof': 'Declining...',
}

function showButtonProgress(button) {
  const bar = document.createElement('div')
  bar.className = 'inline-progress'
  button.closest('.actions')?.insertAdjacentElement('afterend', bar)
  return bar
}

document.addEventListener('click', async (event) => {
  const button = event.target.closest('button[data-action]')
  if (!button) return

  const {action, id} = button.dataset
  const originalLabel = button.textContent
  button.disabled = true
  button.textContent = BUSY_LABELS[action] || 'Working...'
  const progressBar = showButtonProgress(button)
  message.textContent = ''

  try {
    if (action === 'accept-credential') {
      await api(`/api/credentials/${id}/accept`, {method: 'POST'})
    }

    if (action === 'decline-credential') {
      await api(`/api/credentials/${id}/decline`, {method: 'POST'})
    }

    if (action === 'accept-proof') {
      const selected = document.querySelector(`input[name="proof-credential-${id}"]:checked`)
      await api(`/api/proofs/${id}/accept`, {
        method: 'POST',
        body: JSON.stringify({credentialRecordId: selected?.value}),
      })
    }

    if (action === 'decline-proof') {
      await api(`/api/proofs/${id}/decline`, {method: 'POST'})
    }

    lastRenderSignature = ''
    await refresh()
  } catch (error) {
    message.textContent = error.message
  } finally {
    progressBar.remove()
    button.disabled = false
    button.textContent = originalLabel
  }
})

refresh()
  .then(() => handleLaunchedInvitation())
  .catch((error) => {
    message.textContent = error.message
  })
setInterval(() => {
  refresh().catch((error) => {
    message.textContent = error.message
  })
}, 2000)
