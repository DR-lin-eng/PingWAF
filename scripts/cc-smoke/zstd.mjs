// Independent Node codecs validate the bytes actually sent by the Rust proxy.
import assert from 'node:assert/strict'
import http from 'node:http'
import { once } from 'node:events'
import { gunzipSync, brotliDecompressSync, zstdDecompressSync, zstdCompressSync } from 'node:zlib'

const decode = { gzip: gunzipSync, br: brotliDecompressSync, zstd: zstdDecompressSync }

async function result(stream) {
  const chunks = []
  for await (const chunk of stream) chunks.push(chunk)
  return Buffer.concat(chunks)
}

async function get(host, port, path, headers) {
  const call = http.get({ hostname: '127.0.0.1', port, path, headers: { host, 'user-agent': 'test-client', ...headers } })
  const [response] = await once(call, 'response')
  return [response, await result(response)]
}

export async function verifyCodings(request, host) {
  const resource = '/coding/ordinary'
  for (const [accept, expected] of [
    ['gzip, br, zstd', 'zstd'],
    ['ZSTD, gzip, br', 'zstd'],
    ['gzip, zstd;q=0, br', 'br'],
    ['zstd;q=0.5, gzip', 'gzip'],
    ['zstd;q=0', undefined],
    ['identity', undefined],
  ]) {
    for (const h2 of [true, false]) {
      const fields = { 'accept-encoding': accept }
      let headers, wire
      if (h2) {
        const stream = request(resource, { ':method': 'GET', ...fields })
        ;[headers] = await once(stream, 'response')
        wire = await result(stream)
        assert.equal(headers['transfer-encoding'], undefined)
      } else {
        const [resp, body] = await get(host, 18080, resource, fields)
        headers = resp.headers
        wire = body
      }
      assert.equal(headers['content-encoding'], expected, 'edge ' + accept)
      assert.match(headers.vary, /accept-encoding/i)
      const plain = expected ? decode[expected](wire) : wire
      assert.equal(JSON.parse(plain).fixture, 'model-gateway')
    }
    const [resp, data] = await get('127.0.0.1:9080', 9080, '/api/v1/version', { 'accept-encoding': accept })
    assert.equal(resp.statusCode, 200)
    assert.equal(resp.headers['content-encoding'], expected, 'console ' + accept)
    const decoded = expected ? decode[expected](data) : data
    assert.equal(JSON.parse(decoded).name, 'pingwaf-server')
  }
  console.log('OK HTTP/1.1 and HTTP/2 edge + console Zstd priority, weights, Brotli, gzip, identity')

  const plain = Buffer.from('{"fixture":"model-gateway","example":"sample"}')
  const frame = zstdCompressSync(plain)
  const origin = { 'x-fixture-zstd': frame.toString('base64') }
  const [direct, same] = await get(host, 18080, '/coding/direct', { ...origin, 'accept-encoding': 'zstd' })
  assert.equal(direct.headers['content-encoding'], 'zstd')
  assert.deepEqual(same, frame)
  const [resp, decoded] = await get(host, 18080, '/coding/direct', origin)
  assert.match(resp.headers['x-origin-offer'], /^zstd, gzip;q=0\.8$/)
  assert.equal(resp.headers['content-encoding'], undefined)
  assert.deepEqual(decoded, plain)
  assert.match(resp.headers['vary'], /accept-encoding/i)
  assert.match(resp.headers.etag, /^W\//)
  const [shielded, checked] = await get(host, 18080, '/coding/shielded', origin)
  assert.equal(shielded.headers.etag, undefined)
  assert.deepEqual(checked, plain)
  const [fixed] = await get(host, 18080, '/coding/fixed', { 'accept-encoding': 'zstd' })
  assert.equal(fixed.headers['content-encoding'], undefined)
  const [model, modelBytes] = await get(host, 18080, '/v1/models', { ...origin, 'accept-encoding': 'zstd' })
  assert.equal(model.headers['content-encoding'], 'zstd')
  assert.deepEqual(modelBytes, frame)
  console.log('OK origin Zstd offer, byte-for-byte passthrough, decoded fallback, validators, no-transform')

  for (const [accept, coding] of [['zstd, br', 'zstd'], ['identity', undefined], ['br, gzip', 'br'], ['gzip', 'gzip'], ['zstd', 'zstd']]) {
    const [response, body] = await get(host, 18080, '/coding/cached', { 'accept-encoding': accept })
    assert.equal(response.headers['content-encoding'], coding)
    assert.equal(JSON.parse(coding ? decode[coding](body) : body).fixture, 'model-gateway')
    if (accept === 'zstd') assert.equal(response.headers['x-cache-status'], 'hit')
  }
  console.log('OK cache delivery across identity, Brotli, gzip and Zstd clients')

  const requestBody = zstdCompressSync(Buffer.from('{"messages":["zstd-sentinel"]}'))
  for (const [path, status] of [['/ordinary', 403], ['/v1/chat/completions', 200]]) {
    const stream = request(path, { 'content-encoding': 'zstd', 'x-fixture-wire': '1', 'accept-encoding': 'identity' })
    const head = once(stream, 'response')
    stream.end(requestBody)
    const [headers] = await head
    const body = await result(stream)
    assert.equal(headers[':status'], status)
    if (status === 200) {
      const received = JSON.parse(body)
      assert.equal(received.encoding, 'zstd')
      assert.deepEqual(Buffer.from(received.wire, 'base64'), requestBody)
    }
  }
  console.log('OK Zstd request inspected on ordinary path and passed through on model path')
}
