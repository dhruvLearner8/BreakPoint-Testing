// Breakpoint capture: records the page's own fetch and XHR calls.
//
// This runs in the page's MAIN world (see manifest.json) so it can see the
// page's JavaScript. It wraps window.fetch and XMLHttpRequest, then hands each
// exchange to background.js through chrome.runtime.sendMessage. background.js
// posts it to the local receiver at http://127.0.0.1:8790/capture.
//
// If chrome.runtime is not available, it posts to the receiver directly.
// The receiver sends CORS headers, so that fallback still works.
//
// Rules:
// * Never break the page. Every hook is wrapped in try/catch.
// * Bodies are cut to BODY_LIMIT characters. The receiver cuts again.
// * Calls to the receiver itself are skipped, so there is no feedback loop.
// * Only what the page already sends is read. No new requests are made to
//   the target, and nothing leaves the machine.

(() => {
  "use strict";

  if (window.__breakpointCaptureInstalled) return;
  window.__breakpointCaptureInstalled = true;

  const ENDPOINT = "http://127.0.0.1:8790/capture";
  const SKIP_PREFIX = "http://127.0.0.1:8790/";
  const BODY_LIMIT = 16 * 1024;

  const truncate = (text) => {
    if (typeof text !== "string") return { text: "", truncated: false };
    if (text.length <= BODY_LIMIT) return { text, truncated: false };
    return { text: text.slice(0, BODY_LIMIT), truncated: true };
  };

  const headersToObject = (headers) => {
    const out = {};
    try {
      if (!headers) return out;
      if (typeof headers.forEach === "function") {
        // Headers, FormData and Map all support forEach(value, key).
        headers.forEach((value, name) => {
          out[String(name).toLowerCase()] = String(value);
        });
      } else if (Array.isArray(headers)) {
        for (const pair of headers) {
          if (pair && pair.length === 2) {
            out[String(pair[0]).toLowerCase()] = String(pair[1]);
          }
        }
      } else if (typeof headers === "object") {
        for (const [name, value] of Object.entries(headers)) {
          out[String(name).toLowerCase()] = String(value);
        }
      }
    } catch (_) {
      // Ignore unreadable header objects.
    }
    return out;
  };

  const bodyToText = async (body) => {
    if (body == null) return { text: "", truncated: false };
    if (typeof body === "string") return truncate(body);
    if (body instanceof URLSearchParams) return truncate(body.toString());
    if (typeof FormData !== "undefined" && body instanceof FormData) {
      const pairs = [];
      body.forEach((value, key) => {
        pairs.push(`${key}=${typeof value === "string" ? value : "[file]"}`);
      });
      return truncate(pairs.join("&"));
    }
    if (typeof Blob !== "undefined" && body instanceof Blob) {
      return { text: "[blob]", truncated: false };
    }
    if (body instanceof ArrayBuffer || ArrayBuffer.isView(body)) {
      return { text: "[binary]", truncated: false };
    }
    if (typeof body.then === "function") {
      try {
        return bodyToText(await body);
      } catch (_) {
        return { text: "[unreadable]", truncated: false };
      }
    }
    try {
      return truncate(JSON.stringify(body));
    } catch (_) {
      return { text: "[unserializable]", truncated: false };
    }
  };

  const send = (payload) => {
    try {
      if (
        typeof chrome !== "undefined" &&
        chrome.runtime &&
        typeof chrome.runtime.sendMessage === "function"
      ) {
        chrome.runtime.sendMessage({ type: "breakpoint-capture", payload });
        return;
      }
    } catch (_) {
      // Fall through to a direct post.
    }
    try {
      fetch(ENDPOINT, {
        method: "POST",
        headers: { "content-type": "application/json" },
        body: JSON.stringify(payload),
        keepalive: true,
      }).catch(() => {});
    } catch (_) {
      // The receiver is probably not running. Nothing else to do.
    }
  };

  const report = async (exchange) => {
    try {
      if (!exchange.url || exchange.url.startsWith(SKIP_PREFIX)) return;
      const request = await bodyToText(exchange.requestBody);
      const response = await bodyToText(exchange.responseBody);
      send({
        page_url: exchange.pageUrl || location.href,
        method: exchange.method || "GET",
        url: exchange.url,
        status: exchange.status,
        request_headers: exchange.requestHeaders || {},
        request_body: request.text,
        request_truncated: request.truncated,
        response_headers: exchange.responseHeaders || {},
        response_body: response.text,
        response_truncated: response.truncated,
        error: exchange.error || null,
        client_captured_at: new Date().toISOString(),
      });
    } catch (_) {
      // Capture must never throw into the page.
    }
  };

  // --- fetch -------------------------------------------------------------

  const originalFetch = window.fetch;
  if (typeof originalFetch === "function") {
    window.fetch = function (input, init) {
      const pageUrl = location.href;
      let method = "GET";
      let url = "";
      let requestHeaders = {};
      let requestBody = null;

      try {
        if (typeof Request !== "undefined" && input instanceof Request) {
          url = input.url;
          method = input.method || "GET";
          requestHeaders = headersToObject(input.headers);
          // A clone reads the body without consuming the real request.
          requestBody = init && init.body != null ? init.body : input.clone().text();
        } else {
          url = String(input);
          method = (init && init.method) || "GET";
          requestHeaders = headersToObject(init && init.headers);
          requestBody = init ? init.body : null;
        }
      } catch (_) {
        // Still let the call through even if reading it failed.
      }

      const promise = originalFetch.apply(this, arguments);
      promise
        .then((response) => {
          try {
            const clone = response.clone();
            clone
              .text()
              .then((text) =>
                report({
                  pageUrl,
                  method,
                  url,
                  requestHeaders,
                  requestBody,
                  status: response.status,
                  responseHeaders: headersToObject(response.headers),
                  responseBody: text,
                })
              )
              .catch(() =>
                report({
                  pageUrl,
                  method,
                  url,
                  requestHeaders,
                  requestBody,
                  status: response.status,
                  responseHeaders: headersToObject(response.headers),
                  responseBody: "[unreadable]",
                })
              );
          } catch (_) {
            // A response with no readable body (for example a stream).
          }
        })
        .catch(() => {});

      return promise;
    };
  }

  // --- XMLHttpRequest -----------------------------------------------------

  const XHR = window.XMLHttpRequest;
  if (XHR && XHR.prototype) {
    const originalOpen = XHR.prototype.open;
    const originalSend = XHR.prototype.send;
    const originalSetHeader = XHR.prototype.setRequestHeader;

    XHR.prototype.open = function (method, url) {
      try {
        this.__breakpoint = {
          method: String(method || "GET").toUpperCase(),
          url: String(url),
          headers: {},
        };
      } catch (_) {}
      return originalOpen.apply(this, arguments);
    };

    if (typeof originalSetHeader === "function") {
      XHR.prototype.setRequestHeader = function (name, value) {
        try {
          const meta = this.__breakpoint;
          if (meta) meta.headers[String(name).toLowerCase()] = String(value);
        } catch (_) {}
        return originalSetHeader.apply(this, arguments);
      };
    }

    XHR.prototype.send = function (body) {
      try {
        const meta = this.__breakpoint || { method: "GET", url: "", headers: {} };
        this.addEventListener("loadend", () => {
          let responseBody = "";
          try {
            if (this.responseType === "" || this.responseType === "text") {
              responseBody = this.responseText;
            } else if (this.responseType === "json") {
              responseBody = JSON.stringify(this.response);
            } else {
              responseBody = `[${this.responseType}]`;
            }
          } catch (_) {}

          const responseHeaders = {};
          try {
            const raw = this.getAllResponseHeaders() || "";
            for (const line of raw.trim().split(/[\r\n]+/)) {
              const split = line.indexOf(":");
              if (split > 0) {
                responseHeaders[line.slice(0, split).trim().toLowerCase()] =
                  line.slice(split + 1).trim();
              }
            }
          } catch (_) {}

          report({
            pageUrl: location.href,
            method: meta.method,
            url: meta.url,
            requestHeaders: meta.headers,
            requestBody: body,
            status: this.status,
            responseHeaders,
            responseBody,
          });
        });
      } catch (_) {}
      return originalSend.apply(this, arguments);
    };
  }
})();
