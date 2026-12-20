// Run via PINGWAF_SMOKE_SUITE=llm-h2. TLS uses a disposable self-signed
// fixture certificate inside the application's private network namespace.
import assert from 'node:assert/strict'
import { once } from 'node:events'
import http from 'node:http'
import http2 from 'node:http2'
import { createZstdDecompress } from 'node:zlib'
import { verifyCodings } from './zstd.mjs'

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

async function exchange(h2, path, accept, extra) {
  const fields = {
    'x-fixture-stream': '1', 'x-fixture-split': '1', 'accept-encoding': accept,
    ...extra,
  }
  const stream = h2 ? request(path, fields) : http.request({
    hostname: '127.0.0.1', port: 18080, path, method: 'POST',
    headers: { host, 'user-agent': 'test-client', 'content-type': 'application/json', ...fields },
  })
  const head = once(stream, 'response')
  stream.write('{"input":"split-')
  assert.equal((await control('seen')).received, true, 'origin did not receive the request prefix')
  stream.end('a'.repeat(164000) + '"}')
  const [response] = await head
  return h2 ? [stream, response, response[':status']] : [response, response.headers, response.statusCode]
}

async function checkFrames(h2, [path, status, first, tail], accept, coding, extra = {}) {
  await control('reset')
  const [wire, headers, code] = await exchange(h2, path, accept, extra)
  assert.equal(code, status)
  assert.equal(headers['content-encoding'], coding, path + ' ' + accept)
  assert.equal(headers['x-accel-buffering'], 'no')
  assert.match(headers['cache-control'], /no-store/)
  if (h2) assert.equal(headers['transfer-encoding'], undefined)
  if (coding) {
    assert.equal(headers['content-length'], undefined)
    assert.match(headers.vary, /accept-encoding/i)
  }
  // Release the last frame only when the first has been decoded. Seeing
  // only a Zstd frame header or a partial compressed block is insufficient.
  const readable = coding ? wire.pipe(createZstdDecompress()) : wire
  let data = ''
  let released = false
  for await (const chunk of readable) {
    data += chunk
    if (!released && data.length >= first.length) {
      assert.equal(data, first)
      assert.equal((await control('release')).stalled, false, 'edge withheld the first frame')
      released = true
    }
  }
  assert.equal(data, first + tail)
  assert.equal(released, true)
  console.log('OK', h2 ? 'HTTP/2' : 'HTTP/1.1', path, status, coding ?? 'identity', 'decoded before end')
}

try {
  await once(client, 'connect')
  assert.equal(client.alpnProtocol, 'h2')
  const frames = [
    ['/v1/responses', 200, 'data: {"delta":"first"}\n\n', 'data: [DONE]\n\n'],
    ['/api/chat', 200, '{"done":false}\n', '{"done":true}\n'],
    ['/v1/messages', 500, '{"error":', '"stream failure"}'],
  ]
  for (const h2 of [true, false]) {
    for (const frame of frames) {
      await checkFrames(h2, frame, 'br, gzip', undefined)
      await checkFrames(h2, frame, 'gzip, deflate, br, zstd', 'zstd')
    }
    await checkFrames(h2, frames[0], 'zstd;q=0, gzip', undefined)
    await checkFrames(h2, frames[0], 'zstd', undefined, { 'cache-control': 'no-transform' })
  }
  await verifyCodings(request, host)
} finally {
  client.destroy()
}
