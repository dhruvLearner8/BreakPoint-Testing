# Breakpoint capture extension

Records the `fetch` and `XMLHttpRequest` calls a page makes while you use it,
then posts them to the local Breakpoint receiver. Use it to capture
authenticated traffic during an authorized test.

## Files

| File | Job |
|---|---|
| `manifest.json` | Chrome MV3 manifest. Loads the content script in the page's main world and gives the service worker access to the local receiver. |
| `content.js` | Wraps `window.fetch` and `XMLHttpRequest`. Reads method, URL, headers, status and bodies. Bodies are cut to 16 KB. |
| `background.js` | Receives one message per exchange and posts it to `http://127.0.0.1:8790/capture`. |

## Run it

1. Start the receiver from the repo root:

   ```bash
   python3 -m swarm.browser_capture
   ```

   It listens on `127.0.0.1:8790` and writes
   `reports/browser_capture.jsonl` by default. Use `--out` or `--port` to
   change that.

2. Load the extension in Chrome:

   - Open `chrome://extensions`.
   - Turn on Developer mode.
   - Click "Load unpacked" and pick this `extension/` folder.

3. Open the target page and use it normally. Each call is posted as it
   completes.

4. Read the captures:

   ```bash
   python3 - <<'PY'
   from swarm.browser_capture import read_records
   for record in read_records("reports/browser_capture.jsonl"):
       print(record["method"], record["url"], record["status"])
   PY
   ```

## What is sent

One JSON object per call:

| Field | Meaning |
|---|---|
| `page_url` | Page that made the call. |
| `method`, `url`, `status` | Request method, request URL, response status. |
| `request_headers`, `response_headers` | Header objects, lower-case names. |
| `request_body`, `response_body` | Text bodies, cut to 16 KB. |
| `request_truncated`, `response_truncated` | Whether a body was cut. |
| `client_captured_at` | Time in the browser. |
| `error` | Set when a body could not be read. |

The receiver adds `captured_at`, `request_sha256`, `response_sha256` and
`record_sha256`. The hashes cover the stored text, so they can be checked
after the fact with `swarm.browser_capture.hash_record`.

## Limits and notes

- Chrome 111 or newer is needed for `world: "MAIN"` content scripts.
- If `chrome.runtime` is not available in the page's main world, the content
  script posts to the receiver directly. Chrome may ask once for local
  network access; allow it for the target site.
- Request and response bodies are read from what the page already sends.
  The extension makes no extra requests to the target.
- Streams and binary bodies are stored as short placeholders (`[blob]`,
  `[binary]`, `[stream]`), not bytes.
- Data goes only to loopback. Nothing is uploaded anywhere else.
- The receiver is a plain HTTP listener with no authentication. Keep it on
  `127.0.0.1` and stop it when the test ends.
- Captures can contain session tokens and personal data. Treat the JSONL
  file as sensitive, and delete it when the test is over.
