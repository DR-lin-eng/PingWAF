// Run via PINGWAF_SMOKE_SUITE=llm-h2. The server uses a disposable,
// self-signed site certificate inside the test's private network namespace.
import assert from 'node:assert/strict'
import { once } from 'node:events'
import http2 from 'node:http2'

const host = 'admission.example.test'
const client = http2.connect('https://127.0.0.1:18443', {
  servername: host,
  rejectUnauthorized: false,
})
client.setTimeout(16000, () => client.destroy(new Error('HTTP/2 fixture timed out')))

function request(path, headers) {
  return client.request({
    ':authority': host, ':method': 'POST', ':path': path,
    'user-agent': 'test-client', 'content-type': 'application/json',
    'accept-encoding': 'br, gzip', ...headers,
  })
}

async function control(step) {
  const stream = request('/v1/models', { ':method': 'GET', 'x-test-step': step })
  let data = ''
  for await (const part of stream) data += part
  return JSON.parse(data)
}

try {
  await once(client, 'connect')
  assert.equal(client.alpnProtocol, 'h2')
  for (const [path, status, first, tail] of [
    ['/v1/responses', 200, 'data: {"delta":"first"}\n\n', 'data: [DONE]\n\n'],
    ['/api/chat', 200, '{"done":false}\n', '{"done":true}\n'],
    ['/v1/messages', 500, '{"error":', '"stream failure"}'],
  ]) {
    await control('reset')
    const stream = request(path, { 'x-fixture-stream': '1', 'x-fixture-split': '1' })
    const head = once(stream, 'response')
    stream.write('{"input":"split-')
    assert.equal((await control('seen')).received, true, 'origin did not receive the request prefix')
    stream.end('a'.repeat(164000) + '"}')
    const [headers] = await head
    assert.equal(headers[':status'], status)
    assert.equal(headers['content-encoding'], undefined)
    assert.equal(headers['x-accel-buffering'], 'no')
    assert.equal(headers['transfer-encoding'], undefined)
    let data = ''
    let released = false
    for await (const chunk of stream) {
      data += chunk
      if (!released && data.length >= first.length) {
        assert.equal(data, first)
        assert.equal((await control('release')).stalled, false, 'edge withheld the first frame')
        released = true
      }
    }
    assert.equal(data, first + tail)
    console.log('OK HTTP/2', path, status, 'both directions before END_STREAM')
  }
} finally {
  client.destroy()
}
