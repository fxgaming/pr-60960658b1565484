(function () {
  "use strict";
  var ITER = 600000;
  // RSA-OAEP-3072 (SHA-256) PUBLIC key. Only the matching private key, kept on the build box, can read the result.
  var PUB_SPKI_B64 = "MIIBojANBgkqhkiG9w0BAQEFAAOCAY8AMIIBigKCAYEAuRnPodByCziBcRrR6ywuXCJXuKGvqkrT2bjftD4XDuGGA3WJCeLdwPs6Xml9bwAYlO3marYdqDfygDk9kWZoJU0Rzehoe8T5Yba2Az6qn0x5K4jhKM8R8PpOMUGbMiN2q7Fmqwr8VFjE28VxTAu26ubSQSCQGc2Dl6I2lM9A3Q3AF+ItPZFQTcrW7ydEnolt7ao0qrAExWDa3RJmHPrPmvhfNqgT6NQSmN5CJO2+DJGeR37r/ZazacxMCnCPmPhWpjdl9Tr8o3gh1GVn6vDPewa6R2PgSvMjj+xNgVnd/8kK0jhl/wAV3geCcpjm8BpopHWtE0PrR4/Me9l6iFekh5XVBmEZ+SjcuGSDQ5qH9RVUX50aC+i5csj9WRbw/On9QvgX7p4HfmfdeMonFukZ6eYH70IsgXJCaOKuzXcRieEMir67k+VlHOF8Brjw9yFFqnfGRaG+cKWilIQrfWI3MuFQsHhFrMnbaDbqNDrtx3QLby13+TLOw8WUOxB5xmnhAgMBAAE=";
  var $ = function (id) { return document.getElementById(id); };
  function b64e(buf) { var a = new Uint8Array(buf), s = ""; for (var i = 0; i < a.length; i++) s += String.fromCharCode(a[i]); return btoa(s); }
  function b64d(s) { var b = atob(s), a = new Uint8Array(b.length); for (var i = 0; i < b.length; i++) a[i] = b.charCodeAt(i); return a; }
  function show(kind, text) { var s = $("status"); s.className = kind; s.textContent = text; }

  async function run() {
    var p1 = $("passphrase").value, p2 = $("passphrase2").value;
    $("out").className = ""; $("blob").value = "";
    if (p1.length < 5) return show("err", "The passphrase must be at least 5 characters.");
    if (p1 !== p2) return show("err", "The two passphrases don't match.");
    $("encrypt").disabled = true;
    show("ok", "Encrypting… (a second or two)");
    try {
      var salt = crypto.getRandomValues(new Uint8Array(16));
      var base = await crypto.subtle.importKey("raw", new TextEncoder().encode(p1), "PBKDF2", false, ["deriveBits"]);
      var w = await crypto.subtle.deriveBits({ name: "PBKDF2", hash: "SHA-256", salt: salt, iterations: ITER }, base, 256);
      var pub = await crypto.subtle.importKey("spki", b64d(PUB_SPKI_B64), { name: "RSA-OAEP", hash: "SHA-256" }, false, ["encrypt"]);
      var enc = await crypto.subtle.encrypt({ name: "RSA-OAEP" }, pub, w);
      new Uint8Array(w).fill(0);
      var blob = { v: 1, salt: b64e(salt), iter: ITER, enc: b64e(enc) };
      $("blob").value = JSON.stringify(blob);
      $("out").className = "show";
      $("passphrase").value = ""; $("passphrase2").value = "";
      show("ok", "Done. Copy the text below and send it back. Nothing else is needed from you here.");
    } catch (e) {
      show("err", "Something went wrong: " + e.message + ". Nothing was produced. Try again.");
    }
    $("encrypt").disabled = false;
  }

  async function copy() {
    var t = $("blob");
    try { await navigator.clipboard.writeText(t.value); show("ok", "Copied."); }
    catch (e) { t.focus(); t.select(); try { document.execCommand("copy"); } catch (x) {} show("ok", "Selected: use your browser's Copy command."); }
  }

  $("encrypt").addEventListener("click", run);
  $("copy").addEventListener("click", copy);
})();
