# compression

Response compression with gzip, brotli and zstd. Two modes:

- **downstream mode** (default) — configures pingora's built-in compression
  module, which compresses on the way out to the client.
- **upstream mode** (`mode = "upstream"`) — Pingap compresses the upstream
  response body itself as it streams through, which lets it apply content-type
  and minimum-length rules.

- **Step:** `early_request` (fixed); upstream mode also hooks
  `upstream_response` and `upstream_response_body`
- **Registered as:** `compression`

## Configuration

| Key | Type | Default | Description |
| --- | --- | --- | --- |
| `category` | string | — | Must be `compression`. |
| `gzip_level` | int | `0` | 0–9. `0` disables gzip. |
| `br_level` | int | `0` | 0–11. `0` disables brotli. |
| `zstd_level` | int | `0` | 0–19. Higher values are capped at 19 to keep the HTTP window within 8 MiB. `0` disables zstd. |
| `mode` | string | *(downstream)* | Set to `upstream` for the streaming compressor. |
| `min_length` | int | `0` | Upstream mode only: skip responses whose `Content-Length` is below this. |
| `decompression` | bool | absent | Presence of the key toggles decompression of compressed upstream responses. |

The highest nonzero client weight wins among enabled codecs. Ties prefer
**Zstd → Brotli → gzip**. A codec explicitly assigned `q=0` stays disabled
even when a wildcard is present. Omitted levels disable that codec.

The [LLM gateway](../../docs/user-guide.md#llm-gateway-mode) has its own
per-chunk Zstd encoder. It skips this general-purpose plugin.

## Examples

Standard downstream compression:

```toml
[plugins.compression]
category = "compression"
gzip_level = 6
br_level = 6
zstd_level = 3
```

Upstream mode with a size floor, so tiny JSON payloads are not compressed:

```toml
[plugins.compression]
category = "compression"
mode = "upstream"
gzip_level = 6
br_level = 6
zstd_level = 3
min_length = 1024
```

## Upstream mode details

The response is compressed only when **all** of these hold:

1. It has no `Content-Encoding` yet.
2. It has a `Content-Type` that is compressible: `application/json`,
   `application/xml`, `text/html`, or any `text/*`.
3. The client accepts one of the enabled algorithms.
4. `min_length` is `0`, or `Content-Length` is present and at least `min_length`.
   A response with no `Content-Length` is always compressed.

Encoding removes the old length and digest fields and weakens strong
ETags. HTTP/1.1 uses chunked transfer and HTTP/2 uses its own framing.
Both modes preserve `no-transform`, ranges, upgrades, ordinary SSE and
NDJSON. They advertise `Vary: Accept-Encoding` for eligible responses.

Upstream mode also appends the chosen encoding to the cache key, so a cached
entry is per-encoding.

## Usage notes

- Downstream mode follows the proxy MIME and minimum size policy. Upstream
  mode applies the configured size floor and type list before cache storage.
- The [accept_encoding](accept_encoding.md) plugin uses the same weight
  parsing. Tokens match exactly and case-insensitively.

- Compressing already-compressed formats (JPEG, PNG, MP4, `.gz`) wastes CPU.
  Upstream mode's content-type list handles this; in downstream mode rely on
  upstream `Content-Type` correctness.
- Brotli above level 9 and zstd above level 12 cost a lot of CPU for very little
  extra ratio on dynamic responses. 4–6 is a good default for both.
