// Breakpoint capture: forwards page captures to the local receiver.
//
// content.js runs in the page and sends a message per fetch or XHR exchange.
// This service worker posts each one to http://127.0.0.1:8790/capture.
// Doing the post here (not in the page) avoids CORS problems, because the
// extension has host permission for the receiver.
//
// If the receiver is not running, the post fails quietly and the page is not
// affected. Start it with: python3 -m swarm.browser_capture

const ENDPOINT = "http://127.0.0.1:8790/capture";

chrome.runtime.onMessage.addListener((message, _sender, sendResponse) => {
  if (!message || message.type !== "breakpoint-capture" || !message.payload) {
    return false;
  }

  fetch(ENDPOINT, {
    method: "POST",
    headers: { "content-type": "application/json" },
    body: JSON.stringify(message.payload),
  })
    .then((response) => sendResponse({ ok: response.ok }))
    .catch((error) => sendResponse({ ok: false, error: String(error) }));

  // Keep the message channel open for the async response.
  return true;
});
