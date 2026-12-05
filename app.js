// Steinberger Kunden – Handy-App zur Borkenkaefer-Auswertung (V1.1.8)
// Alle Kundendaten bleiben auf dem Handy: verschluesselt (AES-GCM, Schluessel aus der PIN) in IndexedDB.
// Uebergabe an den PC nur ueber Dateien, die der Nutzer selbst teilt (OneDrive).
"use strict";

const APP_VERSION = "1.1.0";                 // App-Version (eigene Zählung, getrennt vom PC-Programm)
const PASST_ZU = "PC-Programm ab V1.1.8";
const PBKDF2_RUNDEN = 310000;
const SPERRE_NACH_MS = 3 * 60 * 1000;          // nach 3 Min. im Hintergrund wieder sperren
const BAUMARTEN = ["Fichte", "Kiefer", "Tanne", "Lärche", "Douglasie", "Mischwald (Nadel/Laub)", "Laubholz", "sonstige"];
const BEFALL = ["unbekannt", "nein", "ja – einzelne Bäume", "ja – Befallsnester / größere Flächen"];
const STATUS_NEU = ["Anfrage", "Auftrag"];

let SCHLUESSEL = null;                          // CryptoKey, nur solange entsperrt
let LISTE = null;                               // Kundenliste vom PC
let ERF = [];                                   // eigene Erfassungen [{id, erstellt, geteilt, kunde, auftrag, fotos}]
let verlauf = [];                               // fuer "Zurueck"
let entwurf = null;                             // gerade bearbeitete Erfassung
let versteckt_seit = 0;
let fehlversuche = 0, gesperrt_bis = 0;

// --------------------------------------------------------------------------- Hilfen
const $ = (id) => document.getElementById(id);
const esc = (s) => String(s == null ? "" : s).replace(/[&<>"']/g, (c) =>
  ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c]));
const b64 = (buf) => { let s = ""; const a = new Uint8Array(buf); for (let i = 0; i < a.length; i++) s += String.fromCharCode(a[i]); return btoa(s); };
const unb64 = (s) => Uint8Array.from(atob(s), (c) => c.charCodeAt(0));
function isoDe(iso) { const m = /^(\d{4})-(\d{2})-(\d{2})/.exec(iso || ""); return m ? `${m[3]}.${m[2]}.${m[1]}` : (iso || ""); }
function jetztLokal() {
  const d = new Date(), p = (n) => String(n).padStart(2, "0");
  return `${d.getFullYear()}-${p(d.getMonth() + 1)}-${p(d.getDate())}T${p(d.getHours())}:${p(d.getMinutes())}:${p(d.getSeconds())}`;
}
function toast(t, ms) {
  const el = $("toast"); el.textContent = t; el.style.display = "block";
  clearTimeout(toast._t); toast._t = setTimeout(() => (el.style.display = "none"), ms || 2600);
}
function neueId() {
  if (crypto.randomUUID) return crypto.randomUUID();
  const a = crypto.getRandomValues(new Uint8Array(16)); return Array.from(a, (x) => x.toString(16).padStart(2, "0")).join("");
}
function statusKlasse(st) { return esc(String(st || "").split(" ")[0]); }

// --------------------------------------------------------------------------- Speicher (IndexedDB)
let _db = null;
function db() {
  if (_db) return Promise.resolve(_db);
  return new Promise((ok, fehler) => {
    const r = indexedDB.open("bk-kunden", 1);
    r.onupgradeneeded = () => r.result.createObjectStore("daten", { keyPath: "k" });
    r.onsuccess = () => { _db = r.result; ok(_db); };
    r.onerror = () => fehler(r.error);
  });
}
function dbAktion(modus, fn) {
  return db().then((d) => new Promise((ok, fehler) => {
    const tx = d.transaction("daten", modus), st = tx.objectStore("daten");
    let erg; const r = fn(st); if (r) r.onsuccess = () => (erg = r.result);
    tx.oncomplete = () => ok(erg); tx.onerror = () => fehler(tx.error); tx.onabort = () => fehler(tx.error);
  }));
}
const dbHole = (k) => dbAktion("readonly", (s) => s.get(k));
const dbAlle = () => dbAktion("readonly", (s) => s.getAll());
const dbSetze = (rec) => dbAktion("readwrite", (s) => s.put(rec));
const dbLoesche = (k) => dbAktion("readwrite", (s) => s.delete(k));
const dbLeeren = () => dbAktion("readwrite", (s) => s.clear());

// --------------------------------------------------------------------------- Verschluesselung
async function schluesselAus(pin, salz, runden) {
  const roh = await crypto.subtle.importKey("raw", new TextEncoder().encode(pin), "PBKDF2", false, ["deriveKey"]);
  return crypto.subtle.deriveKey({ name: "PBKDF2", salt: salz, iterations: runden, hash: "SHA-256" }, roh,
    { name: "AES-GCM", length: 256 }, false, ["encrypt", "decrypt"]);
}
async function verschluessle(obj, key) {
  const iv = crypto.getRandomValues(new Uint8Array(12));
  const ct = await crypto.subtle.encrypt({ name: "AES-GCM", iv }, key || SCHLUESSEL, new TextEncoder().encode(JSON.stringify(obj)));
  return { iv: b64(iv), ct: b64(ct) };
}
async function entschluessle(rec, key) {
  const pt = await crypto.subtle.decrypt({ name: "AES-GCM", iv: unb64(rec.iv) }, key || SCHLUESSEL, unb64(rec.ct));
  return JSON.parse(new TextDecoder().decode(pt));
}
async function speichere(k, obj) { const e = await verschluessle(obj); await dbSetze({ k, iv: e.iv, ct: e.ct }); }

async function ladeAlles() {
  LISTE = null; ERF = [];
  for (const rec of await dbAlle()) {
    if (rec.k === "pruef") continue;
    const obj = await entschluessle(rec);
    if (rec.k === "liste") LISTE = obj;
    else if (rec.k.startsWith("e:")) ERF.push(obj);
  }
  ERF.sort((a, b) => (b.erstellt || "").localeCompare(a.erstellt || ""));
}

// --------------------------------------------------------------------------- Sperrbildschirm / PIN
function sperreZeigen(modus) {
  SCHLUESSEL = null; LISTE = null; ERF = []; entwurf = null;
  $("inhalt").innerHTML = "";
  const s = $("sperre"); s.classList.remove("versteckt");
  const p1 = $("pin1"), p2 = $("pin2"), k = $("sperreKnopf");
  p1.value = ""; p2.value = ""; $("sperreFehler").textContent = "";
  p1.classList.remove("versteckt"); k.classList.remove("versteckt");
  if (modus === "einrichten") {
    $("sperreText").textContent = "Willkommen! Bitte legen Sie eine PIN fest (4–12 Ziffern, besser 6). " +
      "Ihre Kundendaten werden damit auf diesem Handy verschlüsselt. Ohne PIN kommt niemand an die Daten – auch Sie nicht.";
    p1.placeholder = "neue PIN"; p2.placeholder = "PIN wiederholen"; p2.classList.remove("versteckt");
    k.textContent = "PIN festlegen"; k.onclick = pinEinrichten;
  } else {
    $("sperreText").textContent = "Bitte PIN eingeben.";
    p1.placeholder = "PIN"; p2.classList.add("versteckt");
    k.textContent = "Entsperren"; k.onclick = entsperren;
  }
  p1.onkeydown = p2.onkeydown = (e) => { if (e.key === "Enter") k.onclick(); };
  setTimeout(() => p1.focus(), 50);
}

async function pinEinrichten() {
  const a = $("pin1").value.trim(), b = $("pin2").value.trim();
  if (!/^\d{4,12}$/.test(a)) { $("sperreFehler").textContent = "Die PIN muss aus 4 bis 12 Ziffern bestehen."; return; }
  if (a !== b) { $("sperreFehler").textContent = "Die beiden Eingaben stimmen nicht überein."; return; }
  $("sperreFehler").textContent = "Einen Moment …";
  const salz = crypto.getRandomValues(new Uint8Array(16));
  SCHLUESSEL = await schluesselAus(a, salz, PBKDF2_RUNDEN);
  const pruef = await verschluessle({ ok: "bk" });
  await dbSetze({ k: "pruef", salz: b64(salz), runden: PBKDF2_RUNDEN, iv: pruef.iv, ct: pruef.ct });
  await ladeAlles();
  $("sperre").classList.add("versteckt");
  toast("PIN festgelegt. Bitte gut merken!", 4000);
  zeige("mehr");
}

async function entsperren() {
  if (Date.now() < gesperrt_bis) {
    $("sperreFehler").textContent = `Zu viele Fehlversuche. Bitte ${Math.ceil((gesperrt_bis - Date.now()) / 1000)} s warten.`; return;
  }
  const pin = $("pin1").value.trim();
  if (!pin) return;
  $("sperreFehler").textContent = "Prüfe …";
  const pr = await dbHole("pruef");
  try {
    const key = await schluesselAus(pin, unb64(pr.salz), pr.runden || PBKDF2_RUNDEN);
    await entschluessle(pr, key);
    SCHLUESSEL = key; fehlversuche = 0;
    await ladeAlles();
    $("sperre").classList.add("versteckt");
    verlauf = []; zeige(ungeteilt().length ? "erfassungen" : "kunden");
  } catch (e) {
    fehlversuche++;
    if (fehlversuche >= 5) gesperrt_bis = Date.now() + 30000 * Math.pow(2, fehlversuche - 5);
    $("pin1").value = "";
    $("sperreFehler").textContent = fehlversuche >= 5 ? "Falsche PIN. Bitte kurz warten." : "Falsche PIN.";
  }
}

document.addEventListener("visibilitychange", () => {
  if (document.hidden) versteckt_seit = Date.now();
  else if (SCHLUESSEL && versteckt_seit && Date.now() - versteckt_seit > SPERRE_NACH_MS) sperreZeigen("entsperren");
});

// --------------------------------------------------------------------------- Navigation
const TITEL = { kunden: "Kunden", kunde: "Kunde", neu: "Neu erfassen", erfassungen: "Erfassungen", mehr: "Mehr" };
function zeige(ansicht, daten, ohneVerlauf) {
  if (!SCHLUESSEL) return;
  if (!ohneVerlauf && zeige.aktuell && zeige.aktuell.ansicht !== ansicht) verlauf.push(zeige.aktuell);
  if (["kunden", "erfassungen", "mehr"].includes(ansicht) && !ohneVerlauf) verlauf = [];
  zeige.aktuell = { ansicht, daten };
  $("titel").textContent = TITEL[ansicht] || "";
  $("zurueck").classList.toggle("versteckt", verlauf.length === 0);
  document.querySelectorAll("nav button").forEach((b) =>
    b.classList.toggle("aktiv", b.dataset.ansicht === ansicht || (ansicht === "kunde" && b.dataset.ansicht === "kunden")));
  badge();
  window.scrollTo(0, 0);
  ({ kunden: ansichtKunden, kunde: ansichtKunde, neu: ansichtNeu, erfassungen: ansichtErfassungen, mehr: ansichtMehr })[ansicht](daten);
}
document.querySelectorAll("nav button").forEach((b) => b.addEventListener("click", () => {
  if (b.dataset.ansicht === "neu") entwurf = null;
  zeige(b.dataset.ansicht);
}));
$("zurueck").onclick = () => { const v = verlauf.pop(); if (v) zeige(v.ansicht, v.daten, true); };
$("sperrenKnopf").onclick = () => sperreZeigen("entsperren");
const ungeteilt = () => ERF.filter((e) => !e.geteilt);
function badge() { const n = ungeteilt().length, b = $("badge"); b.textContent = n; b.classList.toggle("versteckt", n === 0); }

// --------------------------------------------------------------------------- Kunden
function alleKunden() {
  const out = (LISTE && LISTE.kunden ? LISTE.kunden : []).map((k) => ({ ...k, quelle: "pc" }));
  for (const e of ERF) {                       // am Handy neu angelegte Kunden (noch nicht am PC)
    if (e.kunde.bestehend_id) continue;
    out.push({ id: "h:" + e.id, name: e.kunde.name, ansprechpartner: e.kunde.ansprechpartner, anschrift: e.kunde.anschrift,
      telefon: e.kunde.telefon, email: e.kunde.email, kundennummer: e.kunde.kundennummer, projekte: [], quelle: "handy", erfassung: e.id });
  }
  return out.sort((a, b) => (a.name || "").localeCompare(b.name || "", "de"));
}
function suchtext(k) {
  const t = [k.name, k.ansprechpartner, k.anschrift, k.telefon, k.email, k.kundennummer];
  for (const p of k.projekte || []) { t.push(p.nr, p.name, p.waldort); for (const f of p.fluren || []) t.push(f.flurnummer, f.gemarkung); }
  return t.join(" ").toLowerCase();
}
function ansichtKunden() {
  const m = $("inhalt");
  let h = "";
  if (!LISTE) h += `<div class="warn">Noch keine Kundenliste vom PC geladen. Unter <b>Mehr → Kundenliste laden</b> holen Sie
    die Datei <i>Kundenliste_fuers_Handy.json</i> aus OneDrive.</div>`;
  else h += `<div class="klein" style="margin:0 0 8px">Kundenliste vom PC, Stand ${esc(isoDe(LISTE.erstellt))} ${esc((LISTE.erstellt || "").slice(11, 16))} Uhr</div>`;
  h += `<input id="suche" type="search" placeholder="Suchen: Name, Ort, Telefon, Flur …" autocomplete="off">
        <div class="liste" id="kundenListe" style="margin-top:10px"></div>`;
  m.innerHTML = h;
  const fuellen = () => {
    const q = $("suche").value.trim().toLowerCase();
    const ks = alleKunden().filter((k) => !q || suchtext(k).includes(q));
    $("kundenListe").innerHTML = ks.length ? ks.map((k) => {
      const offen = (k.projekte || []).filter((p) => p.status !== "erledigt").length;
      const ort = (k.anschrift || "").split(/\n|,/).filter(Boolean).slice(-1)[0] || "";
      return `<button class="eintrag" data-id="${esc(k.id)}"><b>${esc(k.name)}</b>${k.quelle === "handy" ? '<span class="status Anfrage">am Handy erfasst</span>' : ""}
        <div class="klein">${esc([k.ansprechpartner, ort].filter(Boolean).join(" · "))}${offen ? " · " + offen + " offene(s) Projekt(e)" : ""}</div></button>`;
    }).join("") : `<div class="klein">Keine Treffer.</div>`;
    $("kundenListe").querySelectorAll("button").forEach((b) => (b.onclick = () => zeige("kunde", b.dataset.id)));
  };
  $("suche").oninput = fuellen;
  fuellen();
}
function kartenLink(adresse) { return "https://www.google.com/maps/search/?api=1&query=" + encodeURIComponent(adresse); }
function navLink(lat, lon) { return `https://www.google.com/maps/dir/?api=1&destination=${lat},${lon}`; }
function ansichtKunde(id) {
  const k = alleKunden().find((x) => String(x.id) === String(id));
  const m = $("inhalt");
  if (!k) { m.innerHTML = `<div class="warn">Kunde nicht gefunden.</div>`; return; }
  const adr = (k.anschrift || "").replace(/\n/g, ", ");
  let h = `<div class="karte"><h2>${esc(k.name)}</h2>`;
  if (k.ansprechpartner) h += `<div>Ansprechpartner: ${esc(k.ansprechpartner)}</div>`;
  if (k.telefon) h += `<div style="margin-top:6px">📞 <a class="link" href="tel:${esc(k.telefon.replace(/[^\d+]/g, ""))}">${esc(k.telefon)}</a></div>`;
  if (k.email) h += `<div style="margin-top:6px">✉ <a class="link" href="mailto:${esc(k.email)}">${esc(k.email)}</a></div>`;
  if (adr) h += `<div style="margin-top:6px">📍 <a class="link" href="${esc(kartenLink(adr))}" target="_blank" rel="noopener">${esc(adr)}</a></div>`;
  if (k.kundennummer) h += `<div class="klein" style="margin-top:6px">Kundennummer (Lexware): ${esc(k.kundennummer)}</div>`;
  if (k.notiz) h += `<div class="klein" style="margin-top:6px;white-space:pre-wrap">${esc(k.notiz)}</div>`;
  h += `</div>`;
  if (k.quelle === "handy") {
    h += `<div class="warn">Diesen Kunden haben Sie am Handy erfasst. Er erscheint in der Kundenliste, sobald der PC die
      Erfassung eingelesen und eine neue Kundenliste ausgegeben hat.</div>
      <button class="knopf zweit" id="erfOeffnen">Erfassung ansehen</button>`;
  } else {
    h += `<button class="knopf" id="neueAnfrage">＋ Neue Anfrage für diesen Kunden</button>`;
    for (const p of k.projekte || []) {
      h += `<div class="karte" style="margin-top:10px"><b>${esc(p.nr)}</b> ${esc(p.name)}<span class="status ${statusKlasse(p.status)}">${esc(p.status)}</span>`;
      if (p.waldort) h += `<div class="klein">Waldort: ${esc(p.waldort)}</div>`;
      if (p.lat != null && p.lon != null) h += `<div class="klein">🧭 <a class="link" href="${esc(navLink(p.lat, p.lon))}" target="_blank" rel="noopener">Navigation zum erfassten Standort</a></div>`;
      for (const f of p.fluren || []) {
        let z = `Flur ${esc(f.flurnummer)}${f.gemarkung ? " · " + esc(f.gemarkung) : ""}`;
        if (f.letzte_befliegung) {
          z += ` – zuletzt beflogen ${esc(isoDe(f.letzte_befliegung))}`;
          if (f.n_hoch != null || f.n_kontrolle != null) z += ` (hoher Verdacht: ${f.n_hoch || 0}, Kontrolle: ${f.n_kontrolle || 0})`;
          if (f.bericht) z += " · Bericht ✓";
        } else z += " – noch nicht beflogen";
        h += `<div class="klein" style="margin-top:4px">${z}</div>`;
      }
      if (p.notiz) h += `<div class="klein" style="margin-top:6px;white-space:pre-wrap">${esc(p.notiz)}</div>`;
      h += `</div>`;
    }
    const eigene = ERF.filter((e) => String(e.kunde.bestehend_id) === String(k.id));
    if (eigene.length) h += `<div class="klein" style="margin-top:6px">Am Handy für diesen Kunden erfasst: ${eigene.length} (siehe „Erfassungen“)</div>`;
  }
  m.innerHTML = h;
  if ($("neueAnfrage")) $("neueAnfrage").onclick = () => {
    entwurf = leererEntwurf();
    Object.assign(entwurf.kunde, { bestehend_id: k.id, name: k.name, ansprechpartner: k.ansprechpartner || "",
      anschrift: k.anschrift || "", telefon: k.telefon || "", email: k.email || "", kundennummer: k.kundennummer || "" });
    zeige("neu");
  };
  if ($("erfOeffnen")) $("erfOeffnen").onclick = () => { entwurf = JSON.parse(JSON.stringify(ERF.find((e) => e.id === k.erfassung))); zeige("neu"); };
}

// --------------------------------------------------------------------------- Neu erfassen
function leererEntwurf() {
  return { id: null, erstellt: null, geteilt: null,
    kunde: { bestehend_id: null, name: "", ansprechpartner: "", anschrift: "", telefon: "", email: "", kundennummer: "" },
    auftrag: { projektname: "", waldort: "", gemarkung: "", fluren: "", flaeche_ha: "", baumart: "Fichte", befall: "unbekannt",
      status: "Anfrage", wunschtermin: "", notiz: "", lat: null, lon: null, genauigkeit_m: null },
    fotos: [] };
}
function feld(id, label, wert, typ, extra) {
  const pf = (extra || "").includes("required") ? ' class="pflicht"' : "";
  if (typ === "textarea") return `<label for="${id}"${pf}>${label}</label><textarea id="${id}" ${extra || ""}>${esc(wert)}</textarea>`;
  return `<label for="${id}"${pf}>${label}</label><input id="${id}" type="${typ || "text"}" value="${esc(wert)}" ${extra || ""}>`;
}
function auswahl(id, label, werte, wert) {
  return `<label for="${id}">${label}</label><select id="${id}">${werte.map((w) =>
    `<option${w === wert ? " selected" : ""}>${esc(w)}</option>`).join("")}</select>`;
}
function ansichtNeu() {
  if (!entwurf) entwurf = leererEntwurf();
  const e = entwurf, k = e.kunde, a = e.auftrag, nurLesen = !!e.geteilt;
  let h = "";
  if (nurLesen) h += `<div class="ok">Diese Erfassung wurde am ${esc(isoDe(e.geteilt))} an den PC geteilt und kann nicht mehr geändert werden.</div>`;
  h += `<div class="karte"><h2>Kunde</h2>`;
  if (k.bestehend_id) {
    h += `<div><b>${esc(k.name)}</b> <span class="klein">(aus der Kundenliste)</span></div>
      ${nurLesen ? "" : '<button class="knopf zweit" id="kundeLoesen">Anderen / neuen Kunden eingeben</button>'}`;
  } else {
    h += feld("k_name", "Name / Firma", k.name, "text", 'required autocomplete="off"') +
      `<div id="dublette"></div>` +
      feld("k_ansprechpartner", "Ansprechpartner", k.ansprechpartner) +
      feld("k_anschrift", "Anschrift (Straße, PLZ Ort)", k.anschrift, "textarea") +
      feld("k_telefon", "Telefon", k.telefon, "tel") +
      feld("k_email", "E-Mail", k.email, "email") +
      feld("k_kundennummer", "Kundennummer (Lexware, falls bekannt)", k.kundennummer);
  }
  h += `</div><div class="karte"><h2>Anfrage / Auftrag</h2>` +
    feld("a_projektname", "Projektname (leer = Waldort)", a.projektname, "text", 'placeholder="z. B. Waldstück Nord 2027"') +
    feld("a_waldort", "Waldort / Bezeichnung", a.waldort, "text", 'placeholder="z. B. Hinterer Schlag bei Altomünster"') +
    `<div class="reihe"><div>${feld("a_gemarkung", "Gemarkung", a.gemarkung)}</div>
       <div>${feld("a_fluren", "Flurnummer(n)", a.fluren, "text", 'placeholder="z. B. 52/2, 53"')}</div></div>` +
    `<div class="reihe"><div>${feld("a_flaeche", "Fläche ca. (ha)", a.flaeche_ha, "number", 'inputmode="decimal" step="0.1" min="0"')}</div>
       <div>${auswahl("a_baumart", "Hauptbaumart", BAUMARTEN, a.baumart)}</div></div>` +
    auswahl("a_befall", "Befall schon sichtbar?", BEFALL, a.befall) +
    `<div class="reihe"><div>${auswahl("a_status", "Status", STATUS_NEU, a.status)}</div>
       <div>${feld("a_termin", "Wunschtermin", a.wunschtermin, "date")}</div></div>` +
    feld("a_notiz", "Notiz", a.notiz, "textarea") +
    `<label>Standort</label><div id="gpsAnzeige" class="klein"></div>
     <div class="reihe">${nurLesen ? "" : '<button class="knopf zweit" id="gpsKnopf">📍 Standort übernehmen</button>'}</div>
    </div>
    <div class="karte"><h2>Fotos</h2><div class="fotos" id="fotos"></div>
      ${nurLesen ? "" : `<div class="reihe"><button class="knopf zweit" id="fotoKamera">📷 Foto aufnehmen</button>
      <button class="knopf zweit" id="fotoGalerie">🖼 Aus Galerie</button></div>`}
    </div>`;
  if (!nurLesen) h += `<button class="knopf" id="speichern">Speichern (auf dem Handy)</button>`;
  if (e.id) h += `<button class="knopf rot" id="loeschen">Erfassung löschen</button>`;
  $("inhalt").innerHTML = h;
  if (nurLesen) $("inhalt").querySelectorAll("input,select,textarea").forEach((x) => (x.disabled = true));

  gpsZeigen(); fotosZeigen();
  if ($("kundeLoesen")) $("kundeLoesen").onclick = () => { formLesen(); e.kunde = leererEntwurf().kunde; ansichtNeu(); };
  if ($("k_name")) $("k_name").addEventListener("input", dublettenHinweis);
  if ($("k_telefon")) $("k_telefon").addEventListener("input", dublettenHinweis);
  if ($("gpsKnopf")) $("gpsKnopf").onclick = gpsHolen;
  if ($("fotoKamera")) $("fotoKamera").onclick = () => fotoWaehlen(true);
  if ($("fotoGalerie")) $("fotoGalerie").onclick = () => fotoWaehlen(false);
  if ($("speichern")) $("speichern").onclick = erfassungSpeichern;
  if ($("loeschen")) $("loeschen").onclick = () => erfassungLoeschen(e.id);
  dublettenHinweis();
}
function formLesen() {
  const e = entwurf, v = (id) => ($(id) ? $(id).value.trim() : null);
  if (!e.kunde.bestehend_id) for (const f of ["name", "ansprechpartner", "anschrift", "telefon", "email", "kundennummer"]) {
    const x = v("k_" + f); if (x !== null) e.kunde[f] = x;
  }
  const map = { projektname: "a_projektname", waldort: "a_waldort", gemarkung: "a_gemarkung", fluren: "a_fluren",
    flaeche_ha: "a_flaeche", baumart: "a_baumart", befall: "a_befall", status: "a_status", wunschtermin: "a_termin", notiz: "a_notiz" };
  for (const [f, id] of Object.entries(map)) { const x = v(id); if (x !== null) e.auftrag[f] = x; }
}
function dublettenHinweis() {
  const ziel = $("dublette"); if (!ziel || !LISTE) return;
  const name = ($("k_name").value || "").trim().toLowerCase();
  const tel = ($("k_telefon") ? $("k_telefon").value : "").replace(/\D/g, "").slice(-7);
  if (name.length < 3 && tel.length < 6) { ziel.innerHTML = ""; return; }
  const treffer = (LISTE.kunden || []).filter((k) => (name.length >= 3 && (k.name || "").toLowerCase().includes(name)) ||
    (tel.length >= 6 && (k.telefon || "").replace(/\D/g, "").slice(-7) === tel)).slice(0, 3);
  ziel.innerHTML = treffer.map((k) => `<div class="warn" style="margin-top:8px">Gibt es schon: <b>${esc(k.name)}</b>
    ${k.anschrift ? "<br><span class='klein'>" + esc(k.anschrift.replace(/\n/g, ", ")) + "</span>" : ""}
    <button class="knopf zweit" data-id="${esc(k.id)}">Diesen Kunden verwenden</button></div>`).join("");
  ziel.querySelectorAll("button").forEach((b) => (b.onclick = () => {
    formLesen();
    const k = LISTE.kunden.find((x) => String(x.id) === b.dataset.id);
    Object.assign(entwurf.kunde, { bestehend_id: k.id, name: k.name, ansprechpartner: k.ansprechpartner || "",
      anschrift: k.anschrift || "", telefon: k.telefon || "", email: k.email || "", kundennummer: k.kundennummer || "" });
    ansichtNeu();
  }));
}
function gpsZeigen() {
  const a = entwurf.auftrag, el = $("gpsAnzeige"); if (!el) return;
  el.innerHTML = a.lat != null ? `${a.lat.toFixed(6)}, ${a.lon.toFixed(6)} (Genauigkeit ca. ${Math.round(a.genauigkeit_m || 0)} m)
    · <a class="link" href="#" id="gpsWeg">entfernen</a>` : "noch kein Standort";
  if ($("gpsWeg")) $("gpsWeg").onclick = (ev) => { ev.preventDefault(); a.lat = a.lon = a.genauigkeit_m = null; gpsZeigen(); };
}
function gpsHolen() {
  if (!navigator.geolocation) { toast("Dieses Gerät kann keinen Standort liefern."); return; }
  $("gpsAnzeige").textContent = "Standort wird bestimmt … (draußen geht es schneller)";
  navigator.geolocation.getCurrentPosition((p) => {
    const a = entwurf.auftrag;
    a.lat = p.coords.latitude; a.lon = p.coords.longitude; a.genauigkeit_m = p.coords.accuracy;
    gpsZeigen();
  }, (err) => {
    $("gpsAnzeige").textContent = err.code === 1 ? "Standort nicht erlaubt. Bitte in Chrome den Standortzugriff für diese App erlauben."
      : "Standort konnte nicht bestimmt werden. Bitte erneut versuchen.";
  }, { enableHighAccuracy: true, timeout: 30000, maximumAge: 10000 });
}
function fotosZeigen() {
  const el = $("fotos"); if (!el) return;
  el.innerHTML = entwurf.fotos.map((f, i) => `<div><img src="${f.data}" alt="Foto ${i + 1}">${entwurf.geteilt ? "" :
    `<button data-i="${i}" aria-label="Foto entfernen">✕</button>`}</div>`).join("") || '<span class="klein">keine Fotos</span>';
  el.querySelectorAll("button").forEach((b) => (b.onclick = () => { entwurf.fotos.splice(+b.dataset.i, 1); fotosZeigen(); }));
}
function fotoWaehlen(kamera) {
  const inp = $("dateiFoto");
  if (kamera) inp.setAttribute("capture", "environment"); else inp.removeAttribute("capture");
  inp.multiple = !kamera; inp.value = "";
  inp.onchange = async () => {
    for (const f of inp.files) {
      if (entwurf.fotos.length >= 8) { toast("Höchstens 8 Fotos je Erfassung."); break; }
      try { entwurf.fotos.push({ name: f.name, data: await verkleinern(f, 1600, 0.8) }); } catch (e) { toast("Foto konnte nicht gelesen werden."); }
    }
    fotosZeigen();
  };
  inp.click();
}
function verkleinern(datei, max, qual) {
  return new Promise((ok, fehler) => {
    const url = URL.createObjectURL(datei), img = new Image();
    img.onload = () => {
      const f = Math.min(1, max / Math.max(img.width, img.height));
      const c = document.createElement("canvas"); c.width = Math.round(img.width * f); c.height = Math.round(img.height * f);
      c.getContext("2d").drawImage(img, 0, 0, c.width, c.height);
      URL.revokeObjectURL(url); ok(c.toDataURL("image/jpeg", qual));
    };
    img.onerror = () => { URL.revokeObjectURL(url); fehler(new Error("Bild")); };
    img.src = url;
  });
}
async function erfassungSpeichern() {
  formLesen();
  const e = entwurf;
  if (!e.kunde.name) { toast("Bitte den Namen des Kunden eingeben."); if ($("k_name")) $("k_name").focus(); return; }
  if (e.auftrag.flaeche_ha && isNaN(parseFloat(String(e.auftrag.flaeche_ha).replace(",", ".")))) { toast("Fläche bitte als Zahl."); return; }
  if (!e.id) { e.id = neueId(); e.erstellt = jetztLokal(); }
  await speichere("e:" + e.id, e);
  ERF = ERF.filter((x) => x.id !== e.id); ERF.unshift(JSON.parse(JSON.stringify(e)));
  entwurf = null;
  toast("Gespeichert. Denken Sie ans Teilen an den PC.", 3200);
  verlauf = []; zeige("erfassungen");
}
async function erfassungLoeschen(id) {
  const e = ERF.find((x) => x.id === id);
  const warn = e && !e.geteilt ? "Diese Erfassung wurde noch NICHT an den PC geteilt und ist danach verloren.\n\n" : "";
  if (!confirm(warn + "Erfassung wirklich vom Handy löschen?")) return;
  await dbLoesche("e:" + id);
  ERF = ERF.filter((x) => x.id !== id); entwurf = null;
  toast("Gelöscht."); verlauf = []; zeige("erfassungen");
}

// --------------------------------------------------------------------------- Erfassungen / Teilen
function ansichtErfassungen() {
  const offen = ungeteilt(), geteilt = ERF.filter((e) => e.geteilt);
  let h = "";
  if (offen.length) {
    h += `<div class="warn"><b>${offen.length} Erfassung(en) noch nicht an den PC geteilt.</b><br>Erst nach dem Teilen sind sie
      sicher – wird Chrome zurückgesetzt, wären sie sonst verloren.</div>
      <button class="knopf" id="teilen">📤 An PC senden (Teilen → OneDrive)</button>
      <div class="klein" style="margin:6px 2px 12px">Im Teilen-Menü „OneDrive“ wählen und den Austauschordner
      (z. B. <i>Borkenkaefer_Handy</i>) als Ziel nehmen. Am PC dann: Menü <b>Handy → Handy-Erfassungen einlesen</b>.</div>`;
  } else if (ERF.length) h += `<div class="ok">Alles an den PC geteilt.</div>`;
  else h += `<div class="klein">Noch keine Erfassungen. Mit „Neu erfassen“ legen Sie eine an.</div>`;
  const zeile = (e) => `<button class="eintrag" data-id="${esc(e.id)}"><b>${esc(e.kunde.name)}</b>
      <span class="status ${e.geteilt ? "beflogen" : "Anfrage"}">${e.geteilt ? "geteilt " + esc(isoDe(e.geteilt)) : "noch nicht geteilt"}</span>
      <div class="klein">${esc(isoDe(e.erstellt))} ${esc((e.erstellt || "").slice(11, 16))} · ${esc(e.auftrag.projektname || e.auftrag.waldort || "Anfrage")}
      ${e.auftrag.fluren ? " · Flur " + esc(e.auftrag.fluren) : ""}${e.fotos.length ? " · " + e.fotos.length + " Foto(s)" : ""}</div></button>`;
  if (offen.length) h += `<h3 class="klein">NOCH NICHT GETEILT</h3><div class="liste">${offen.map(zeile).join("")}</div>`;
  if (geteilt.length) h += `<h3 class="klein" style="margin-top:16px">SCHON GETEILT</h3><div class="liste">${geteilt.map(zeile).join("")}</div>
      <button class="knopf zweit" id="aufraeumen">Geteilte Erfassungen vom Handy entfernen</button>`;
  $("inhalt").innerHTML = h;
  $("inhalt").querySelectorAll(".eintrag").forEach((b) => (b.onclick = () => {
    entwurf = JSON.parse(JSON.stringify(ERF.find((x) => x.id === b.dataset.id))); zeige("neu");
  }));
  if ($("teilen")) $("teilen").onclick = teilen;
  if ($("aufraeumen")) $("aufraeumen").onclick = async () => {
    if (!confirm(`${geteilt.length} schon geteilte Erfassung(en) vom Handy entfernen?\n(Am PC sind sie bereits angekommen, ` +
      "sobald Sie sie dort eingelesen haben.)")) return;
    for (const e of geteilt) await dbLoesche("e:" + e.id);
    ERF = ERF.filter((e) => !e.geteilt); toast("Entfernt."); zeige("erfassungen", null, true);
  };
}
function exportDatei(eintraege) {
  const inhalt = { format: "bk-handy-erfassung", version: 1, app: APP_VERSION, erstellt: jetztLokal(),
    eintraege: eintraege.map((e) => ({ id: e.id, erstellt: e.erstellt, kunde: e.kunde, auftrag: e.auftrag, fotos: e.fotos })) };
  const name = "BK-Erfassung_" + jetztLokal().slice(0, 16).replace("T", "_").replace(":", "-") + ".txt";
  // Endung .txt: Chrome auf Android erlaubt das Teilen von .json-Dateien nicht. Inhalt ist JSON.
  return new File([JSON.stringify(inhalt)], name, { type: "text/plain" });
}
async function alsGeteiltMarkieren(liste) {
  const heute = jetztLokal().slice(0, 10);
  for (const e of liste) { e.geteilt = heute; await speichere("e:" + e.id, e); }
}
async function teilen() {
  const liste = ungeteilt();
  if (!liste.length) return;
  const datei = exportDatei(liste);
  window.__letzteExportDatei = datei;            // nur fuer Tests am PC
  if (navigator.canShare && navigator.canShare({ files: [datei] })) {
    try {
      await navigator.share({ files: [datei], title: "Borkenkäfer-Erfassung", text: "Erfassung für den PC" });
      await alsGeteiltMarkieren(liste);
      toast("Geteilt. Am PC jetzt einlesen.", 3500);
    } catch (err) {
      if (err && err.name === "AbortError") toast("Teilen abgebrochen – nichts verändert.");
      else toast("Teilen hat nicht geklappt: " + (err && err.message ? err.message : err), 5000);
    }
  } else {                                       // Ausweg: als Datei herunterladen
    const a = document.createElement("a"); a.href = URL.createObjectURL(datei); a.download = datei.name;
    document.body.appendChild(a); a.click(); a.remove();
    setTimeout(async () => {
      if (confirm("Teilen wird hier nicht unterstützt – die Datei wurde stattdessen heruntergeladen (" + datei.name +
        ").\n\nBitte in den OneDrive-Austauschordner hochladen.\n\nAls „geteilt“ markieren?")) {
        await alsGeteiltMarkieren(liste);
      }
      zeige("erfassungen", null, true);
    }, 800);
    return;
  }
  zeige("erfassungen", null, true);
}

// --------------------------------------------------------------------------- Mehr / Einstellungen
function ansichtMehr() {
  const n = LISTE ? (LISTE.kunden || []).length : 0;
  $("inhalt").innerHTML = `
    <div class="karte"><h2>Kundenliste vom PC</h2>
      <div class="klein">${LISTE ? `${n} Kunden · Stand ${esc(isoDe(LISTE.erstellt))} ${esc((LISTE.erstellt || "").slice(11, 16))} Uhr`
        : "noch nicht geladen"}</div>
      <button class="knopf" id="listeLaden">Kundenliste laden / aktualisieren</button>
      <div class="klein" style="margin-top:6px">Im Auswahlfenster links „OneDrive“ wählen und im Austauschordner die Datei
        <i>Kundenliste_fuers_Handy.json</i> antippen. Danach geht das Nachschlagen auch ohne Netz.</div>
      ${LISTE ? '<button class="knopf zweit" id="listeWeg">Kundenliste vom Handy entfernen</button>' : ""}
    </div>
    <div class="karte"><h2>Sicherheit</h2>
      <div class="klein">Die Daten auf diesem Handy sind mit Ihrer PIN verschlüsselt. Die App sperrt sich nach
        3 Minuten im Hintergrund. <b>PIN vergessen = Daten auf dem Handy weg</b> (Kundenliste lässt sich neu laden,
        nicht geteilte Erfassungen nicht).</div>
      <button class="knopf zweit" id="pinAendern">PIN ändern</button>
      <button class="knopf zweit" id="jetztSperren">Jetzt sperren</button>
    </div>
    <div class="karte"><h2>Über diese App</h2>
      <div class="klein">Steinberger Dienstleistungen · Kunden &amp; Anfragen für die Borkenkäfer-Auswertung<br>
        Version ${esc(APP_VERSION)} · passt zu ${esc(PASST_ZU)}<br>Diese Seite enthält keine Kundendaten – alles bleibt auf Ihrem Handy, bis Sie es selbst teilen.</div>
      <button class="knopf rot" id="allesWeg">Alle Daten auf diesem Handy löschen</button>
    </div>`;
  $("listeLaden").onclick = () => {
    const inp = $("dateiListe"); inp.value = "";
    inp.onchange = async () => { if (inp.files[0]) await listeEinlesen(inp.files[0]); };
    inp.click();
  };
  if ($("listeWeg")) $("listeWeg").onclick = async () => {
    if (!confirm("Kundenliste vom Handy entfernen? (Am PC bleibt alles erhalten.)")) return;
    await dbLoesche("liste"); LISTE = null; zeige("mehr", null, true);
  };
  $("pinAendern").onclick = pinAendern;
  $("jetztSperren").onclick = () => sperreZeigen("entsperren");
  $("allesWeg").onclick = async () => {
    const n = ungeteilt().length;
    if (!confirm((n ? `ACHTUNG: ${n} Erfassung(en) sind noch nicht geteilt und gehen verloren!\n\n` : "") +
      "Wirklich ALLE Daten dieser App auf dem Handy löschen (Kundenliste, Erfassungen, PIN)?")) return;
    if (!confirm("Ganz sicher? Das lässt sich nicht rückgängig machen.")) return;
    await dbLeeren(); sperreZeigen("einrichten");
  };
}
async function listeEinlesen(datei) {
  try {
    const obj = JSON.parse(await datei.text());
    if (!obj || obj.format !== "bk-kundenliste" || !Array.isArray(obj.kunden)) throw new Error("falsches Format");
    await speichere("liste", obj); LISTE = obj;
    toast(`Kundenliste geladen: ${obj.kunden.length} Kunden.`, 3000);
    zeige("kunden");
  } catch (e) {
    alert("Diese Datei ist keine Kundenliste vom PC.\nBitte „Kundenliste_fuers_Handy.json“ wählen.");
  }
}
async function pinAendern() {
  const alt = prompt("Bisherige PIN:"); if (alt === null) return;
  const pr = await dbHole("pruef");
  try { await entschluessle(pr, await schluesselAus(alt.trim(), unb64(pr.salz), pr.runden)); }
  catch (e) { alert("Die bisherige PIN stimmt nicht."); return; }
  const neu = prompt("Neue PIN (4–12 Ziffern):"); if (neu === null) return;
  if (!/^\d{4,12}$/.test(neu.trim())) { alert("Die PIN muss aus 4 bis 12 Ziffern bestehen."); return; }
  if (prompt("Neue PIN wiederholen:") !== neu) { alert("Die Eingaben stimmen nicht überein. PIN unverändert."); return; }
  const salz = crypto.getRandomValues(new Uint8Array(16));
  const key = await schluesselAus(neu.trim(), salz, PBKDF2_RUNDEN);
  const recs = [];                              // alles neu verschluesseln, dann in einem Rutsch schreiben
  if (LISTE) recs.push(["liste", LISTE]);
  for (const e of ERF) recs.push(["e:" + e.id, e]);
  const fertig = [];
  for (const [k, obj] of recs) { const c = await verschluessle(obj, key); fertig.push({ k, iv: c.iv, ct: c.ct }); }
  const p = await verschluessle({ ok: "bk" }, key);
  fertig.push({ k: "pruef", salz: b64(salz), runden: PBKDF2_RUNDEN, iv: p.iv, ct: p.ct });
  await dbAktion("readwrite", (s) => { fertig.forEach((r) => s.put(r)); return null; });
  SCHLUESSEL = key;
  toast("PIN geändert.");
}

// --------------------------------------------------------------------------- Start
async function start() {
  if (!window.isSecureContext || !crypto.subtle) {
    $("sperreText").textContent = "Diese App braucht eine sichere Adresse (https). Bitte über die richtige Internetadresse öffnen.";
    return;
  }
  if ("serviceWorker" in navigator) navigator.serviceWorker.register("sw.js").catch(() => {});
  if (navigator.storage && navigator.storage.persist) navigator.storage.persist().catch(() => {});
  try {
    const pr = await dbHole("pruef");
    sperreZeigen(pr ? "entsperren" : "einrichten");
  } catch (e) {
    $("sperreText").textContent = "Der Speicher des Browsers ist nicht verfügbar (privates Fenster?). Bitte normal in Chrome öffnen.";
  }
}
start();
