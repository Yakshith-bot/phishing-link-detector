/**
 * content.js
 * ----------
 * Runs on mail.google.com and web.whatsapp.com (see manifest.json "matches").
 *
 * Intercepts clicks on outbound links and routes them through the local
 * Phishing Link Detector's /go checkpoint before the browser actually
 * navigates to them.
 *
 * Requires the Flask app (app.py) to be running on localhost:5000.
 */

const CHECKER_BASE = "http://localhost:5000/go";

function shouldIntercept(href) {
  if (!href) return false;
  if (!/^https?:\/\//i.test(href)) return false; // skip mailto:, tel:, javascript:, #anchors
  if (href.includes("localhost:5000") || href.includes("127.0.0.1:5000")) return false;
  return true;
}

document.addEventListener(
  "click",
  function (event) {
    const link = event.target.closest("a");
    if (!link) return;

    const href = link.href;
    if (!shouldIntercept(href)) return;

    event.preventDefault();
    event.stopPropagation();

    const checkUrl = CHECKER_BASE + "?url=" + encodeURIComponent(href);
    window.location.href = checkUrl;
  },
  true // capture phase, so we intercept before the site's own handlers
);
