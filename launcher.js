(function () {
  "use strict";
  var KEY_STORE = "pr_launcher_k";
  var $ = function (id) { return document.getElementById(id); };
  var enc = new TextEncoder(), dec = new TextDecoder();

  function b64d(s) { var b = atob(s), a = new Uint8Array(b.length); for (var i = 0; i < b.length; i++) a[i] = b.charCodeAt(i); return a; }
  function getJSON(name) {
    return fetch(name, { cache: "no-store" }).then(function (r) {
      if (!r.ok) throw new Error(name + " " + r.status);
      return r.json();
    });
  }
  function aesKey(raw, usage) { return crypto.subtle.importKey("raw", raw, "AES-GCM", false, usage); }

  function unwrapK(passphrase, w) {
    return crypto.subtle.importKey("raw", enc.encode(passphrase), "PBKDF2", false, ["deriveKey"]).then(function (base) {
      return crypto.subtle.deriveKey(
        { name: "PBKDF2", hash: "SHA-256", salt: b64d(w.salt), iterations: w.iter },
        base, { name: "AES-GCM", length: 256 }, false, ["decrypt"]);
    }).then(function (wk) {
      return crypto.subtle.decrypt({ name: "AES-GCM", iv: b64d(w.iv) }, wk, b64d(w.ct));
    }).then(function (k) { return new Uint8Array(k); });
  }

  function decryptUrl(kRaw) {
    return getJSON("url_blob.json").then(function (b) {
      return aesKey(kRaw, ["decrypt"]).then(function (key) {
        return crypto.subtle.decrypt({ name: "AES-GCM", iv: b64d(b.iv) }, key, b64d(b.ct));
      });
    }).then(function (pt) { return dec.decode(pt); });
  }

  // NOTE: the game page must be opened as the TOP-LEVEL page, not in an <iframe>: the game host's injected script
  // bounces any page whose parent (location.ancestorOrigins[0]) or referrer is a foreign site to an "embedding not
  // allowed" page. This page sends no referrer (see the meta tag) and replace() keeps it out of history.
  function launch(url) {
    $("gate").hidden = true;
    $("loading").hidden = false;
    location.replace(url);
  }

  function showGate(message) {
    $("loading").hidden = true;
    $("gate").hidden = false;
    $("msg").textContent = message || "";
    $("pw").focus();
  }

  function tryStored() {
    var s = null;
    try { s = localStorage.getItem(KEY_STORE); } catch (e) {}
    if (!s) return Promise.resolve(false);
    return decryptUrl(b64d(s)).then(function (u) { launch(u); return true; }).catch(function (e) {
      // saved key no longer matches (rotated) or the blob could not be read
      if (e && e.name === "OperationError") { try { localStorage.removeItem(KEY_STORE); } catch (x) {} return false; }
      showGate("Could not load the game right now. Check your connection and reload.");
      return true;
    });
  }

  $("forget").addEventListener("click", function (ev) {
    ev.preventDefault();
    try { localStorage.removeItem(KEY_STORE); } catch (e) {}
    location.reload();
  });

  $("form").addEventListener("submit", function (ev) {
    ev.preventDefault();
    var pw = $("pw").value;
    if (!pw) return;
    $("go").disabled = true;
    $("msg").textContent = "Checking…";
    getJSON("wrapped_key.json").then(function (w) {
      return unwrapK(pw, w).then(function (kRaw) {
        return decryptUrl(kRaw).then(function (u) {
          try { localStorage.setItem(KEY_STORE, btoa(String.fromCharCode.apply(null, kRaw))); } catch (e) {}
          $("pw").value = "";
          launch(u);
        });
      }, function () { throw Object.assign(new Error("bad"), { wrong: true }); });
    }).catch(function (e) {
      $("go").disabled = false;
      $("msg").textContent = e && e.wrong ? "That passphrase didn't work. Try again." : "Could not load the game right now. Try again in a moment.";
      $("pw").select();
    });
  });

  if (/(^|[?&])forget(=|&|$)/.test(location.search)) { try { localStorage.removeItem(KEY_STORE); } catch (e) {} }
  if (!window.crypto || !crypto.subtle) { showGate("This browser can't run the launcher (needs a secure connection)."); return; }
  tryStored().then(function (ok) { if (!ok) showGate(""); });
})();
