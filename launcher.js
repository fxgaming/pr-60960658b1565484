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

  // The game is hosted on THIS site (same origin, inside the Home Screen app's scope), so an installed iOS web app keeps
  // standalone mode with no Safari bars after the hop. The decrypted target must be a same-origin path; anything else is
  // refused, so the launcher can never send the app off-origin. replace() keeps the launcher out of the back history.
  function launch(url) {
    var u;
    try { u = new URL(url, location.href); } catch (e) { return false; }
    if (u.origin !== location.origin || u.pathname.indexOf(new URL("./", location.href).pathname) !== 0) return false;
    $("gate").hidden = true;
    $("loading").hidden = false;
    location.replace(u.href);
    return true;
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
    return decryptUrl(b64d(s)).then(function (u) {
      if (!launch(u)) showGate("Could not load the game right now. Check your connection and reload.");
      return true;
    }).catch(function (e) {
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
          if (!launch(u)) { $("go").disabled = false; $("msg").textContent = "Could not load the game right now. Try again in a moment."; }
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
