// Execute only the challenge page served by the disposable local PingWAF.
import assert from 'node:assert/strict'
import http from 'node:http'
import http2 from 'node:http2'
import { once } from 'node:events'
import vm from 'node:vm'

const host = 'admission.example.test'
const path = '/mail?folder=inbox'
const verify = '/_pingwaf/challenge/verify'
const ua = 'Mozilla/5.0 (Macintosh) AppleWebKit/537.36 Chrome/120.0.0.0 Safari/537.36'
const address = '2001:db8::9'

function exchange(peer, visitor, url, body, extra = {}) {
  const headers = {
    host, 'user-agent': ua, 'cf-connecting-ip': visitor,
    'x-forwarded-for': '192.0.2.' + peer,
    ...(body ? { 'content-type': 'application/json', cookie: 'fixture=private-marker' }
      : { accept: 'text/html', 'sec-fetch-mode': 'navigate' }),
    ...extra,
  }
  return new Promise((resolve, reject) => {
    const req = http.request({
      hostname: '127.0.0.1', port: 18080, localAddress: '127.0.0.' + peer, agent: false,
      method: body ? 'POST' : 'GET', path: url, headers,
    }, res => {
      let data = ''
      res.on('data', chunk => { data += chunk })
      res.on('end', () => resolve({ status: res.statusCode, headers: res.headers, data }))
    })
    req.setTimeout(8000, () => req.destroy(new Error('request timed out')))
    req.on('error', reject)
    req.end(body)
  })
}

// Keep the actual fingerprint, proof, submission and redirect scripts. Only
// the browser's DOM, timers and HTTP transport are supplied by this fixture.
async function visit(visitor, submit, source = 10, transport = {}) {
  const page = transport.page ?? await exchange(source, visitor, path)
  assert.equal(page.status, 503)
  assert.equal(page.headers['x-pingwaf-mitigated'], 'challenge')
  const elements = {}
  const queue = []
  let reloads = 0
  const documentUrl = 'https://' + host + (transport.path ?? path)
  const location = {
    get href() { return documentUrl },
    set href(value) { this.target = value },
    replace(value) { assert.equal(value, documentUrl); reloads++ },
  }
  const state = transport.state ?? new Map()
  const sessionStorage = {
    getItem: key => state.get(key) ?? null,
    setItem: (key, value) => state.set(key, value),
  }
  let confirmation
  const context = vm.createContext({
    window: { location, sessionStorage }, navigator: { userAgent: ua, hardwareConcurrency: 4, language: 'en' },
    screen: { width: 1280, height: 800 },
    document: {
      readyState: 'complete',
      createElement: () => ({ getContext: () => null }),
      getElementById: id => elements[id] ??= { style: {}, classList: { add() {} } },
    },
    setTimeout: fn => queue.push(fn), setInterval() {}, clearInterval() {},
    fetch(url, options) {
      assert.equal(confirmation, undefined, 'only one address confirmation is allowed')
      assert.equal(options.redirect, 'error')
      assert.equal(options.mode, 'same-origin')
      assert.equal(options.cache, 'no-store')
      assert.equal(options.method, 'GET')
      assert.equal(url, '/_pingwaf/challenge/confirm')
      confirmation = transport.confirm(url, options.headers)
      return confirmation.then(res => ({ status: res.status, json: async () => JSON.parse(res.data) }))
    },
    XMLHttpRequest: class {
      open(method, url) { assert.equal(method, 'POST'); assert.equal(url, verify) }
      setRequestHeader() {}
      send(payload) {
        queue.push(async () => {
          const res = await submit(payload)
          this.status = res.status
          this.responseText = res.data
          this.readyState = 4
          this.onreadystatechange()
        })
      }
    },
  })
  for (const [, script] of page.data.matchAll(/<script>([\s\S]*?)<\/script>/g)) {
    vm.runInContext(script, context, { timeout: 5000 })
  }
  for (let i = 0; queue.length; i++) {
    assert.ok(i < 50, 'unexpected verification loop')
    await queue.shift()()
    if (confirmation) {
      await confirmation
      await new Promise(resolve => setImmediate(resolve))
    }
  }
  return { target: location.target, status: elements.status.textContent, reloads }
}

function rejected(res) {
  assert.equal(res.status, 403)
  assert.equal(res.headers['set-cookie'], undefined)
}

let cookie
const ok = await visit(address, async body => {
  const res = await exchange(11, '2001:0db8:0:0:0:0:0:9', verify, body)
  assert.equal(res.status, 200, res.data.slice(-400))
  cookie = res.headers['set-cookie'][0].split(';')[0]
  rejected(await exchange(11, address, verify, body))
  return res
})
assert.equal(ok.target, path)
assert.match(cookie, /^__pingwaf_clearance=/)
assert.equal((await exchange(10, address, path, null, { cookie })).data, 'from-test-origin')
console.log('OK Bot JS with CC off, rotated trusted CDN peers, same IPv6, replay refused, origin reached')

// Keep one HTTP/2 connection across both POSTs, as a CDN may do. TLS is
// self-signed only on the disposable fixture's private loopback listener.
const h2 = http2.connect('https://127.0.0.1:18443', {
  servername: host, localAddress: '127.0.0.11', rejectUnauthorized: false,
})
try {
  await once(h2, 'connect')
  assert.equal(h2.alpnProtocol, 'h2')
  let posts = 0
  const page = await visit(address, async body => {
    const stream = h2.request({
      ':authority': host, ':method': 'POST', ':path': verify, 'user-agent': ua,
      'content-type': 'application/json', 'cf-connecting-ip': '192.0.2.39',
    })
    const head = once(stream, 'response')
    stream.end(body)
    const [headers] = await head
    let data = ''
    for await (const chunk of stream) data += chunk
    assert.equal(headers[':status'], ++posts === 1 ? 403 : 200)
    return { status: headers[':status'], headers, data }
  })
  assert.equal(posts, 2)
  assert.equal(page.target, path)
  console.log('OK HTTP/1.1 document and two HTTP/2 verification streams')

  const ip = '192.0.2.52'
  const confirm = '/_pingwaf/challenge/confirm'
  const forwarded = { 'cf-connecting-ip': ip }
  async function exchangeH2(url, extra, body) {
    const stream = h2.request({
      ':authority': host, ':method': body ? 'POST' : 'GET', ':path': url, 'user-agent': ua,
      ...(body ? { 'content-type': 'application/json' } : { accept: 'text/html' }),
      ...extra,
    })
    const head = once(stream, 'response')
    stream.end(body)
    const [headers] = await head
    let data = ''
    for await (const chunk of stream) data += chunk
    return { status: headers[':status'], headers, data }
  }
  for (const source of ['missing', 'peer', 'unconfirmed']) {
    let posted = 0
    let confirmed = 0
    let ticket
    const navigation = await exchangeH2(path, forwarded)
    const attempt = await visit(ip, async body => {
      posted++
      const fallback = source === 'peer' ? { 'cf-connecting-ip': '127.0.0.11' } : {}
      // A client-supplied XFF cannot prove the identity the site trusts.
      fallback['x-forwarded-for'] = ip
      const res = await exchangeH2(verify, fallback, body)
      rejected(res)
      assert.match(res.headers['cache-control'], /no-store/)
      const offer = JSON.parse(res.data)
      assert.equal(offer.error, 'confirm_client_address')
      assert.equal(offer.request_id, JSON.parse(body).request_id)
      assert.match(offer.ticket, /^[0-9a-f]{32}$/)
      ticket = offer.ticket + '.' + offer.request_id
      return res
    }, 10, {
      page: navigation,
      async confirm(url, headers) {
        confirmed++
        assert.equal(headers['X-PingWAF-Confirm'], ticket)
        if (source === 'unconfirmed') {
          const denied = await exchangeH2(url, {
            'x-pingwaf-confirm': ticket, 'x-forwarded-for': ip,
          })
          rejected(denied)
          return denied
        }
        rejected(await exchangeH2(url, { ...forwarded, 'x-pingwaf-confirm': 'invalid' }))
        rejected(await exchangeH2(url, { ...headers, ...forwarded, 'user-agent': 'Different' }))
        rejected(await exchangeH2(url, { ...headers, 'cf-connecting-ip': '192.0.2.99' }))
        rejected(await exchangeH2(url, { ...headers, 'cf-connecting-ip': [ip, ip] }))
        rejected(await exchange(12, ip, url, undefined, headers))
        const replies = await Promise.all([1, 2].map(() =>
          exchangeH2(url, { ...headers, ...forwarded })))
        assert.deepEqual(replies.map(r => r.status).sort(), [200, 403])
        assert.equal(replies.filter(r => r.headers['set-cookie']).length, 1)
        rejected(await exchangeH2(url, { ...headers, ...forwarded }))
        const success = replies.find(r => r.status === 200)
        cookie = success.headers['set-cookie'][0].split(';')[0]
        assert.match(success.headers['cache-control'], /no-store/)
        return success
      },
    })
    assert.equal(posted, 1)
    assert.equal(confirmed, 1)
    if (source === 'unconfirmed') {
      assert.equal(attempt.target, undefined)
      assert.match(attempt.status, /Could not confirm/)
    } else {
      assert.equal(attempt.target, path)
      assert.equal((await exchangeH2(path, { ...forwarded, cookie })).data, 'from-test-origin')
    }
  }
  console.log('OK HTTP/2 trusted IPv4 → CDN peer → original IPv4, single-use confirmation and fail-closed checks')

  // A CDN only includes the visitor header on top-level navigations.
  // Both internal fetches see the peer, just as in the production trace.
  const documentHeaders = { ...forwarded, 'sec-fetch-mode': 'navigate', 'sec-fetch-dest': 'document' }
  const peerHeaders = { 'x-forwarded-for': ip, 'x-real-ip': ip, 'sec-fetch-mode': 'cors' }
  async function documentTicket(target, state = new Map()) {
    let temporary
    let posted = 0
    const result = await visit(ip, async body => {
      posted++
      const res = await exchangeH2(verify, peerHeaders, body)
      rejected(res)
      assert.equal(JSON.parse(res.data).error, 'confirm_client_address')
      return res
    }, 10, {
      page: await exchangeH2(target, documentHeaders),
      path: target,
      state,
      async confirm(url, headers) {
        assert.equal(headers['X-PingWAF-Document'], '1')
        const res = await exchangeH2(url, { ...headers, ...peerHeaders })
        assert.equal(res.status, 202)
        assert.match(res.headers['cache-control'], /no-store/)
        assert.equal(JSON.parse(res.data).action, 'confirm_document')
        const cookies = res.headers['set-cookie']
        assert.equal(cookies.length, 1)
        assert.match(cookies[0], /^__Host-pingwaf-confirm=[a-f0-9]{32}\.[a-f0-9]+; Path=\/; Secure; HttpOnly; SameSite=Strict; Max-Age=[1-9]\d?$/)
        temporary = cookies[0].split(';')[0]
        assert.ok(!res.data.includes(temporary.split('=')[1]))
        rejected(await exchangeH2(url, { ...headers, ...peerHeaders }))
        return res
      },
    })
    assert.equal(posted, 1)
    assert.equal(result.target, undefined)
    return { temporary, ...result }
  }
  for (const target of ['/', '/inbox?folder=unread&tab=3']) {
    const { temporary, reloads } = await documentTicket(target)
    assert.equal(reloads, 1)
    const resume = { ...documentHeaders, cookie: ['site=demo', temporary, 'lang=en'] }
    const wrongPath = await exchangeH2('/elsewhere', resume)
    assert.equal(wrongPath.status, 503)
    assert.equal(wrongPath.headers['set-cookie'], undefined)
    assert.equal((await exchangeH2(target + (target.includes('?') ? '&' : '?') + 'other=1', resume)).status, 503)
    assert.equal((await exchangeH2(target, { ...resume, 'user-agent': ua + ' Different' })).status, 503)
    const invalid = await exchangeH2(target, { ...resume, cookie: [temporary, temporary] })
    assert.equal(invalid.status, 503)
    const sub = await exchangeH2('/probe-cookie', { ...resume, 'sec-fetch-mode': 'cors', 'sec-fetch-dest': 'empty' })
    assert.equal(sub.data, 'site=demo; lang=en')
    const result = await exchangeH2(target, resume)
    assert.equal(result.status, 303)
    assert.equal(result.headers.location, target)
    assert.match(result.headers['cache-control'], /no-store/)
    const cookies = result.headers['set-cookie']
    assert.equal(cookies.length, 2)
    assert.match(cookies[0], /^__pingwaf_clearance=/)
    assert.match(cookies[1], /^__Host-pingwaf-confirm=; .*Max-Age=0$/)
    assert.equal((await exchangeH2(target, { ...documentHeaders, cookie: cookies[0].split(';')[0] })).data, 'from-test-origin')
    const replay = await exchangeH2(target, resume)
    assert.equal(replay.status, 503)
    assert.equal(replay.headers['set-cookie'], undefined)
  }
  for (const extra of [{}, { 'cf-connecting-ip': '192.0.2.87' }, { 'cf-connecting-ip': [ip, ip] }]) {
    const { temporary } = await documentTicket(path)
    const denied = await exchangeH2(path, { ...extra, cookie: temporary, 'x-forwarded-for': ip })
    assert.equal(denied.status, 403)
    assert.equal(denied.headers['set-cookie'].length, 1)
    assert.match(denied.headers['set-cookie'][0], /Max-Age=0/)
  }
  const state = new Map()
  assert.equal((await documentTicket(path, state)).reloads, 1)
  assert.equal((await documentTicket(path, state)).reloads, 0)
  console.log('OK both verification requests lack the visitor header, only the original navigation clears, no reload loop')
} finally {
  h2.destroy()
}

const second = '192.0.2.40'
const sent = []
let retry
const changed = await visit(address, async body => {
  const payload = JSON.parse(body)
  sent.push(body)
  assert.ok(sent.length <= 2)
  const res = await exchange(11, second, verify, body)
  if (sent.length === 1) {
    rejected(res)
    assert.match(res.headers['cache-control'], /no-store/)
    assert.equal(res.headers['content-type'], 'application/json')
    retry = JSON.parse(res.data)
    assert.equal(retry.error, 'client_address_changed')
    assert.equal(retry.request_id, payload.request_id)
    assert.notEqual(retry.nonce, payload.challenge_nonce)
    assert.ok(retry.difficulty >= 8)
    // The original answer cannot clear the new address or mint another retry.
    const replay = await exchange(11, second, verify, body)
    rejected(replay)
    assert.match(replay.data, /issued to a different client address/)
  } else {
    assert.equal(payload.challenge_nonce, retry.nonce)
    assert.equal(payload.fingerprint_json, JSON.parse(sent[0]).fingerprint_json)
    assert.equal(res.status, 200)
    cookie = res.headers['set-cookie'][0].split(';')[0]
  }
  return res
})
assert.equal(changed.target, path)
assert.equal(sent.length, 2)
rejected(await exchange(10, address, verify, sent[0]))
rejected(await exchange(11, second, verify, sent[1]))
assert.equal((await exchange(10, address, path, null, { cookie })).data, 'from-test-origin')
console.log('OK IPv6 to IPv4, one fresh proof, one clearance, replay refused for both addresses')

let count = 0
const movedAgain = await visit(address, async body => {
  const res = await exchange(11, ++count === 1 ? second : '192.0.2.41', verify, body)
  rejected(res)
  return res
})
assert.equal(movedAgain.target, undefined)
assert.equal(count, 2)
assert.match(movedAgain.status, /connection stable/)

for (const [from, to, value] of [
  [10, 12, address], [12, 10, address], [10, 11, 'invalid'], [10, 11, [address, second]],
]) {
  let attempts = 0
  const denied = await visit(address, async body => {
    attempts++
    const res = await exchange(to, value, verify, body)
    rejected(res)
    assert.match(res.data, /issued to a different client address/)
    return res
  }, from)
  assert.equal(denied.target, undefined)
  assert.equal(attempts, 1)
}
console.log('OK repeated address change stops, untrusted peer and invalid or duplicate headers refused')

const alternate = '2001:db8::20'
let original
let exchanges = 0
await visit(address, async body => {
  const payload = JSON.parse(body)
  if (++exchanges === 1) {
    original = body
    for (const patch of [{ challenge_nonce: '' }, { timestamp: 1 }, { fingerprint_json: '{}' }]) {
      const bad = await exchange(11, alternate, verify, JSON.stringify({ ...payload, ...patch }))
      rejected(bad)
      assert.equal(bad.headers['x-pingwaf-mitigated'], 'block')
    }
    const results = await Promise.all([10, 11].map(peer => exchange(peer, alternate, verify, body)))
    results.forEach(rejected)
    const offers = results.filter(r => r.headers['x-pingwaf-mitigated'] === 'challenge')
    assert.equal(offers.length, 1)
    return offers[0]
  }
  assert.equal(exchanges, 2)
  const changed = { ...payload, fingerprint_json: payload.fingerprint_json + ' ' }
  rejected(await exchange(10, alternate, verify, JSON.stringify(changed)))
  rejected(await exchange(10, address, verify, body))
  rejected(await exchange(10, alternate, verify, body, { 'user-agent': 'OtherBrowser' }))
  // A delayed submission from the first address may win, but only one
  // response can carry a clearance, even when both answers are correct.
  const results = await Promise.all([
    exchange(11, address, verify, original),
    exchange(10, alternate, verify, body),
  ])
  assert.deepEqual(results.map(r => r.status).sort(), [200, 403])
  assert.equal(results.filter(r => r.headers['set-cookie']).length, 1)
  return results[1]
})
assert.equal(exchanges, 2)
console.log('OK stale/invalid context refused, same-family change, concurrent issue and consumption')

// An arbitrary page or redirected login response cannot trigger a reload.
for (const res of [
  { status: 200, data: '<html>Login</html>' },
  { status: 403, data: '{"error":"client_address_changed","request_id":"other"}' },
  { status: 429, data: '{"error":"rate_limited"}' },
]) {
  const page = await visit(address, async () => res)
  assert.equal(page.target, undefined)
}
console.log('OK unrelated responses do not redirect or re-submit')
