// Steinberger Kunden – Handy-App zur Borkenkaefer-Auswertung (App 1.1.1: Kontrolle im Wald)
// Alle Kundendaten bleiben auf dem Handy: verschluesselt (AES-GCM, Schluessel aus der PIN) in IndexedDB.
// Uebergabe an den PC nur ueber Dateien, die der Nutzer selbst teilt (OneDrive).
"use strict";

const APP_VERSION = "1.1.1";                 // App-Version (eigene Zählung, getrennt vom PC-Programm)
const PASST_ZU = "PC-Programm ab V1.1.10";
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
  LISTE = null; ERF = []; KON = [];
  for (const rec of await dbAlle()) {
    if (rec.k === "pruef") continue;
    const obj = await entschluessle(rec);
    if (rec.k === "liste") LISTE = obj;
    else if (rec.k.startsWith("e:")) ERF.push(obj);
    else if (rec.k.startsWith("k:")) KON.push(obj);
  }
  ERF.sort((a, b) => (b.erstellt || "").localeCompare(a.erstellt || ""));
  KON.sort((a, b) => (b.erstellt || "").localeCompare(a.erstellt || ""));
}

// --------------------------------------------------------------------------- Sperrbildschirm / PIN
function sperreZeigen(modus) {
  SCHLUESSEL = null; LISTE = null; ERF = []; KON = []; entwurf = null; kEntwurf = null;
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
    verlauf = []; zeige(ungeteilt().length + kUngeteilt().length ? "erfassungen" : "kunden");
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
const TITEL = { kunden: "Kunden", kunde: "Kunde", neu: "Neu erfassen", erfassungen: "Erfassungen", mehr: "Mehr",
  wald: "Kontrolle im Wald", stelle: "Ergebnis vor Ort" };
function zeige(ansicht, daten, ohneVerlauf) {
  if (!SCHLUESSEL) return;
  if (!ohneVerlauf && zeige.aktuell && zeige.aktuell.ansicht !== ansicht) verlauf.push(zeige.aktuell);
  if (["kunden", "erfassungen", "mehr"].includes(ansicht) && !ohneVerlauf) verlauf = [];
  zeige.aktuell = { ansicht, daten };
  $("titel").textContent = TITEL[ansicht] || "";
  $("zurueck").classList.toggle("versteckt", verlauf.length === 0);
  document.querySelectorAll("nav button").forEach((b) =>
    b.classList.toggle("aktiv", b.dataset.ansicht === ansicht ||
      (["kunde", "wald", "stelle"].includes(ansicht) && b.dataset.ansicht === "kunden")));
  badge();
  window.scrollTo(0, 0);
  ({ kunden: ansichtKunden, kunde: ansichtKunde, neu: ansichtNeu, erfassungen: ansichtErfassungen, mehr: ansichtMehr,
     wald: ansichtWald, stelle: ansichtStelle })[ansicht](daten);
}
document.querySelectorAll("nav button").forEach((b) => b.addEventListener("click", () => {
  if (b.dataset.ansicht === "neu") entwurf = null;
  zeige(b.dataset.ansicht);
}));
$("zurueck").onclick = () => { const v = verlauf.pop(); if (v) zeige(v.ansicht, v.daten, true); };
$("sperrenKnopf").onclick = () => sperreZeigen("entsperren");
const ungeteilt = () => ERF.filter((e) => !e.geteilt);
const kUngeteilt = () => KON.filter((x) => !x.geteilt);
function badge() { const n = ungeteilt().length + kUngeteilt().length, b = $("badge"); b.textContent = n; b.classList.toggle("versteckt", n === 0); }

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
        if (f.bef_id && f.stellen && f.stellen.length) {
          const offenN = f.stellen.filter((s) => !s.befund_art && !kontrolleZu(f.bef_id, s.track)).length;
          h += `<button class="knopf zweit wald" data-pid="${esc(p.id)}" data-fid="${esc(f.flur_id)}">🌲 Kontrolle im Wald – ${f.stellen.length} Stelle(n)${offenN ? ", " + offenN + " offen" : ""}</button>`;
        }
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
  m.querySelectorAll("button.wald").forEach((b) => (b.onclick = () => zeige("wald", { kid: k.id, pid: b.dataset.pid, fid: b.dataset.fid })));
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
  const kOffen = kUngeteilt(), kGeteilt = KON.filter((x) => x.geteilt);
  let h = "";
  if (offen.length || kOffen.length) {
    h += `<div class="warn"><b>${offen.length + kOffen.length} Eintrag/Einträge noch nicht an den PC geteilt</b>
      (${offen.length} Anfrage(n), ${kOffen.length} Kontrolle(n) im Wald).<br>Erst nach dem Teilen sind sie
      sicher – wird Chrome zurückgesetzt, wären sie sonst verloren.</div>
      <button class="knopf" id="teilen">📤 An PC senden (Teilen → OneDrive)</button>
      <div class="klein" style="margin:6px 2px 12px">Im Teilen-Menü „OneDrive“ wählen und den Austauschordner
      (z. B. <i>Borkenkaefer_Handy</i>) als Ziel nehmen. Am PC dann: Menü <b>Handy → Handy-Erfassungen und Kontrollen einlesen</b>.</div>`;
  } else if (ERF.length || KON.length) h += `<div class="ok">Alles an den PC geteilt.</div>`;
  else h += `<div class="klein">Noch keine Erfassungen. Mit „Neu erfassen“ legen Sie eine an; Kontrollen im Wald beim Kunden unter „Kontrolle im Wald“.</div>`;
  const zeile = (e) => `<button class="eintrag" data-id="${esc(e.id)}"><b>${esc(e.kunde.name)}</b>
      <span class="status ${e.geteilt ? "beflogen" : "Anfrage"}">${e.geteilt ? "geteilt " + esc(isoDe(e.geteilt)) : "noch nicht geteilt"}</span>
      <div class="klein">${esc(isoDe(e.erstellt))} ${esc((e.erstellt || "").slice(11, 16))} · ${esc(e.auftrag.projektname || e.auftrag.waldort || "Anfrage")}
      ${e.auftrag.fluren ? " · Flur " + esc(e.auftrag.fluren) : ""}${e.fotos.length ? " · " + e.fotos.length + " Foto(s)" : ""}</div></button>`;
  const kZeile = (x) => `<button class="eintrag" data-kid="${esc(x.id)}" style="border-left:5px solid ${x.befund === "ja" ? "var(--rot)" : "#999"}">
      <b>🌲 ${esc(x.art === "neu" ? "Neue Stelle" : x.stelle_id)}</b> · ${esc(x.kunde)}
      <span class="status ${x.geteilt ? "beflogen" : "Anfrage"}">${x.geteilt ? "geteilt " + esc(isoDe(x.geteilt)) : "noch nicht geteilt"}</span>
      <div class="klein">${esc(befundText(x))} · Flur ${esc(x.flur)} · ${esc(isoDe(x.datum))}${x.fotos.length ? " · " + x.fotos.length + " Foto(s)" : ""}</div></button>`;
  if (offen.length || kOffen.length) h += `<h3 class="klein">NOCH NICHT GETEILT</h3><div class="liste">${offen.map(zeile).join("")}${kOffen.map(kZeile).join("")}</div>`;
  if (geteilt.length || kGeteilt.length) h += `<h3 class="klein" style="margin-top:16px">SCHON GETEILT</h3><div class="liste">${geteilt.map(zeile).join("")}${kGeteilt.map(kZeile).join("")}</div>
      <button class="knopf zweit" id="aufraeumen">Geteilte Einträge vom Handy entfernen</button>`;
  $("inhalt").innerHTML = h;
  $("inhalt").querySelectorAll(".eintrag[data-id]").forEach((b) => (b.onclick = () => {
    entwurf = JSON.parse(JSON.stringify(ERF.find((x) => x.id === b.dataset.id))); zeige("neu");
  }));
  $("inhalt").querySelectorAll(".eintrag[data-kid]").forEach((b) => (b.onclick = () => {
    kEntwurf = JSON.parse(JSON.stringify(KON.find((x) => x.id === b.dataset.kid))); zeige("stelle");
  }));
  if ($("teilen")) $("teilen").onclick = teilen;
  if ($("aufraeumen")) $("aufraeumen").onclick = async () => {
    if (!confirm(`${geteilt.length + kGeteilt.length} schon geteilte Einträge vom Handy entfernen?\n(Am PC sind sie bereits angekommen, ` +
      "sobald Sie sie dort eingelesen haben.)")) return;
    for (const e of geteilt) await dbLoesche("e:" + e.id);
    for (const x of kGeteilt) await dbLoesche("k:" + x.id);
    ERF = ERF.filter((e) => !e.geteilt); KON = KON.filter((x) => !x.geteilt); toast("Entfernt."); zeige("erfassungen", null, true);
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
async function kAlsGeteilt(liste) {
  const heute = jetztLokal().slice(0, 10);
  for (const x of liste) { x.geteilt = heute; await speichere("k:" + x.id, x); }
}
async function teilen() {
  const liste = ungeteilt(), kl = kUngeteilt();
  if (!liste.length && !kl.length) return;
  const dateien = [];
  if (liste.length) dateien.push(exportDatei(liste));
  if (kl.length) dateien.push(kontrollDatei(kl));
  window.__letzteExportDatei = dateien[0];       // nur fuer Tests am PC
  window.__letzteExportDateien = dateien;
  if (navigator.canShare && navigator.canShare({ files: dateien })) {
    try {
      await navigator.share({ files: dateien, title: "Borkenkäfer-Erfassung", text: "Erfassung für den PC" });
      await alsGeteiltMarkieren(liste); await kAlsGeteilt(kl);
      toast("Geteilt. Am PC jetzt einlesen.", 3500);
    } catch (err) {
      if (err && err.name === "AbortError") toast("Teilen abgebrochen – nichts verändert.");
      else toast("Teilen hat nicht geklappt: " + (err && err.message ? err.message : err), 5000);
    }
  } else {                                       // Ausweg: als Datei herunterladen
    for (const datei of dateien) {
      const a = document.createElement("a"); a.href = URL.createObjectURL(datei); a.download = datei.name;
      document.body.appendChild(a); a.click(); a.remove();
    }
    setTimeout(async () => {
      if (confirm("Teilen wird hier nicht unterstützt – die Datei(en) wurden stattdessen heruntergeladen (" +
        dateien.map((d) => d.name).join(", ") + ").\n\nBitte in den OneDrive-Austauschordner hochladen.\n\nAls „geteilt“ markieren?")) {
        await alsGeteiltMarkieren(liste); await kAlsGeteilt(kl);
      }
      zeige("erfassungen", null, true);
    }, 800);
    return;
  }
  zeige("erfassungen", null, true);
}

// --------------------------------------------------------------------------- Kontrolle im Wald (App 1.1.1)
// Verdachtsstellen der juengsten ausgewerteten Befliegung kommen mit der Kundenliste vom PC.
// Am Handy: Befall ja/nein (Art/Stadium freiwillig), Notiz, bis 3 Fotos, Standort; neue Stellen per GPS.
const KAEFER = [["", "Art nicht angegeben"], ["buchdrucker", "Buchdrucker"], ["kupferstecher", "Kupferstecher"],
  ["beide", "Buchdrucker und Kupferstecher"], ["alt", "Altbefall (Käfer schon ausgeflogen)"]];
const STADIEN = [["", "Stadium nicht angegeben"], ["gruen", "grün – Krone noch grün (Bohrmehl, Harz)"],
  ["rot", "rot – Krone verfärbt"], ["grau", "grau – Krone tot, Rinde fällt ab"]];
const URSACHEN = [["", "Ursache nicht angegeben"], ["vital", "Bäume vital"], ["trocken", "Trockenstress / andere Schwächung"],
  ["andere", "andere Ursache (Pilz, Sturm, Blitz, Wild …)"]];
const MAX_FOTOS_KONTROLLE = 3;
let KON = [];                                   // eigene Kontrollen [{id, erstellt, geteilt, art, ...}]
let kEntwurf = null;                            // gerade bearbeitete Kontrolle
let meinOrt = null;                             // letzter Standort fuer "Entfernung"

function flurAus(d) {
  const k = (LISTE && LISTE.kunden || []).find((x) => String(x.id) === String(d.kid));
  const p = k && (k.projekte || []).find((x) => String(x.id) === String(d.pid));
  const f = p && (p.fluren || []).find((x) => String(x.flur_id) === String(d.fid));
  return { k, p, f };
}
function kontrolleZu(bef_id, track) {           // juengste eigene Kontrolle zu einer Stelle
  return KON.filter((x) => x.art === "stelle" && String(x.bef_id) === String(bef_id) && x.track === track)
    .sort((a, b) => (b.erstellt || "").localeCompare(a.erstellt || ""))[0];
}
function befundText(x) {
  if (x.befund === "ja") {
    const k = KAEFER.find((a) => a[0] === x.kaefer); const s = STADIEN.find((a) => a[0] === x.stadium);
    return "Befall bestätigt" + (x.kaefer ? " – " + k[1] : "") + (x.stadium ? ", " + s[1].split(" –")[0] : "");
  }
  const u = URSACHEN.find((a) => a[0] === x.ursache);
  return "Kein Befall" + (x.ursache ? " – " + u[1] : "");
}
function entfernung(lat, lon) {
  if (!meinOrt) return null;
  const r = 6371000, t = Math.PI / 180, dl = (lat - meinOrt.lat) * t, dn = (lon - meinOrt.lon) * t;
  const a = Math.sin(dl / 2) ** 2 + Math.cos(lat * t) * Math.cos(meinOrt.lat * t) * Math.sin(dn / 2) ** 2;
  return 2 * r * Math.asin(Math.sqrt(a));
}
function mText(m) { return m == null ? "" : (m < 1000 ? Math.round(m) + " m" : (m / 1000).toFixed(1).replace(".", ",") + " km"); }

function ansichtWald(d) {
  const { k, p, f } = flurAus(d);
  const m = $("inhalt");
  if (!f) { m.innerHTML = `<div class="warn">Flur nicht gefunden. Bitte die Kundenliste neu laden.</div>`; return; }
  const stellen = (f.stellen || []).slice();
  if (meinOrt) stellen.sort((a, b) => entfernung(a.lat, a.lon) - entfernung(b.lat, b.lon));
  let h = `<div class="karte"><h2>Flur ${esc(f.flurnummer)}${f.gemarkung ? " · " + esc(f.gemarkung) : ""}</h2>
    <div class="klein">${esc(k.name)} · ${esc(p.nr)} ${esc(p.name)}<br>Befliegung vom ${esc(isoDe(f.bef_datum))} · ${stellen.length} Stelle(n)</div>
    <div class="reihe"><button class="knopf" id="neuHier">📍 Neue Stelle hier</button>
      <button class="knopf zweit" id="sortOrt">${meinOrt ? "↻ Entfernung neu" : "📏 Nach Entfernung"}</button></div>
    <div class="klein" style="margin-top:6px">„Neue Stelle hier“ = Befall, den die Auswertung nicht gemeldet hat (Standort per GPS).</div></div>`;
  if (!stellen.length) h += `<div class="ok">Für diese Befliegung gibt es keine Verdachtsstellen.</div>`;
  h += `<div class="liste">`;
  for (const s of stellen) {
    const eig = kontrolleZu(f.bef_id, s.track);
    const farbe = s.cls === "hoch" ? "var(--rot)" : (s.cls === "vorort" ? "#7B2D8E" : "var(--or)");
    let st = "";
    if (eig) st = `<span class="status ${eig.befund === "ja" ? "rot" : "grau"}">${eig.befund === "ja" ? "Befall" : "kein Befall"}${eig.geteilt ? "" : " · nicht geteilt"}</span>`;
    else if (s.befund_art) st = `<span class="status ${s.befund_art === "ja" ? "rot" : "grau"}">${s.befund_art === "ja" ? "Befall" : "kein Befall"} (PC)</span>`;
    const e = entfernung(s.lat, s.lon);
    h += `<div class="eintrag stelle" style="border-left:5px solid ${farbe}">
      <b>${esc(s.id)}</b> ${esc(s.klasse)}${s.rang ? ` <span class="status prio">zuerst · ${s.rang}</span>` : ""}${st}
      <div class="klein">${s.abnahme != null ? "Abnahme " + s.abnahme + " %" : ""}${s.flaeche_m2 ? " · ca. " + s.flaeche_m2 + " m²" : ""}${e != null ? " · <b>" + mText(e) + "</b> entfernt" : ""}</div>
      ${eig ? `<div class="klein">Am Handy: ${esc(befundText(eig))} (${esc(isoDe(eig.datum))})</div>` : (s.befund ? `<div class="klein">Am PC: ${esc(s.befund)}${s.kontroll_datum ? " (" + esc(isoDe(s.kontroll_datum)) + ")" : ""}</div>` : "")}
      <div class="reihe"><a class="knopf zweit klein-knopf" href="${esc(navLink(s.lat, s.lon))}" target="_blank" rel="noopener">🧭 Navigation</a>
        <button class="knopf klein-knopf" data-track="${s.track}">${eig && !eig.geteilt ? "Ändern" : "Ergebnis eintragen"}</button></div></div>`;
  }
  const neue = KON.filter((x) => x.art === "neu" && String(x.bef_id) === String(f.bef_id));
  if (neue.length) {
    h += `<h3 class="klein" style="margin-top:14px">AM HANDY NEU ERFASST (${neue.length})</h3>`;
    for (const x of neue) h += `<button class="eintrag" data-neu="${esc(x.id)}" style="border-left:5px solid #7B2D8E">
      <b>Neue Stelle</b> <span class="status ${x.befund === "ja" ? "rot" : "grau"}">${x.befund === "ja" ? "Befall" : "kein Befall"}${x.geteilt ? "" : " · nicht geteilt"}</span>
      <div class="klein">${esc(befundText(x))} · ${esc(isoDe(x.datum))}${x.genauigkeit_m ? " · GPS ±" + Math.round(x.genauigkeit_m) + " m" : ""}</div></button>`;
  }
  h += `</div>`;
  m.innerHTML = h;
  const basis = { kid: d.kid, pid: d.pid, fid: d.fid, bef_id: f.bef_id, bef_datum: f.bef_datum, kunde: k.name,
    flur: f.flurnummer, gemarkung: f.gemarkung || "" };
  m.querySelectorAll("button[data-track]").forEach((b) => (b.onclick = () => {
    const s = stellen.find((x) => String(x.track) === b.dataset.track);
    const eig = kontrolleZu(f.bef_id, s.track);
    kEntwurf = eig && !eig.geteilt ? JSON.parse(JSON.stringify(eig))
      : neueKontrolle(Object.assign({}, basis, { art: "stelle", track: s.track, stelle_id: s.id, klasse: s.klasse, ziel_lat: s.lat, ziel_lon: s.lon }));
    zeige("stelle", d);
  }));
  m.querySelectorAll("button[data-neu]").forEach((b) => (b.onclick = () => {
    kEntwurf = JSON.parse(JSON.stringify(KON.find((x) => x.id === b.dataset.neu))); zeige("stelle", d);
  }));
  $("neuHier").onclick = () => { kEntwurf = neueKontrolle(Object.assign({}, basis, { art: "neu", stelle_id: "neu" })); zeige("stelle", d); gpsKontrolle(); };
  $("sortOrt").onclick = () => ortHolen((pos) => { meinOrt = pos; zeige("wald", d, true); });
}
function neueKontrolle(basis) {
  return Object.assign({ id: null, erstellt: null, geteilt: null, befund: "", kaefer: "", stadium: "", ursache: "", notiz: "",
    datum: jetztLokal().slice(0, 10), lat: null, lon: null, genauigkeit_m: null, fotos: [] }, basis);
}
function ortHolen(ok) {
  if (!navigator.geolocation) { toast("Dieses Gerät kann keinen Standort liefern."); return; }
  toast("Standort wird bestimmt … (unter Bäumen kann es dauern)", 4000);
  navigator.geolocation.getCurrentPosition((p) => ok({ lat: p.coords.latitude, lon: p.coords.longitude, acc: p.coords.accuracy }),
    (err) => toast(err.code === 1 ? "Standort nicht erlaubt. Bitte in Chrome den Standortzugriff erlauben."
      : "Standort konnte nicht bestimmt werden. Bitte erneut versuchen.", 4500),
    { enableHighAccuracy: true, timeout: 30000, maximumAge: 5000 });
}
function ansichtStelle() {
  const x = kEntwurf, m = $("inhalt");
  if (!x) { zeige("kunden"); return; }
  const nurLesen = !!x.geteilt;
  const opt = (liste, wert) => liste.map(([v, t]) => `<option value="${esc(v)}"${v === wert ? " selected" : ""}>${esc(t)}</option>`).join("");
  let h = "";
  if (nurLesen) h += `<div class="ok">Am ${esc(isoDe(x.geteilt))} an den PC geteilt – nicht mehr änderbar.</div>`;
  h += `<div class="karte"><h2>${x.art === "neu" ? "Neue Stelle (nicht gemeldet)" : esc(x.stelle_id) + " · " + esc(x.klasse || "")}</h2>
    <div class="klein">${esc(x.kunde)} · Flur ${esc(x.flur)}${x.gemarkung ? " · " + esc(x.gemarkung) : ""} · Befliegung ${esc(isoDe(x.bef_datum))}</div>
    ${x.art === "stelle" ? `<a class="knopf zweit" href="${esc(navLink(x.ziel_lat, x.ziel_lon))}" target="_blank" rel="noopener">🧭 Navigation zur Stelle</a>` : ""}
    </div>
    <div class="karte"><h2 class="pflicht">Ergebnis vor Ort</h2>
      <div class="reihe"><button class="knopf wahl ${x.befund === "ja" ? "an-rot" : "zweit"}" id="bJa">Befall bestätigt</button>
        <button class="knopf wahl ${x.befund === "nein" ? "an-grau" : "zweit"}" id="bNein">Kein Befall</button></div>
      <div id="jaFelder" class="${x.befund === "ja" ? "" : "versteckt"}">
        <label for="kKaefer">Käferart (freiwillig)</label><select id="kKaefer">${opt(KAEFER, x.kaefer)}</select>
        <label for="kStadium">Stadium (freiwillig)</label><select id="kStadium">${opt(STADIEN, x.stadium)}</select></div>
      <div id="neinFelder" class="${x.befund === "nein" ? "" : "versteckt"}">
        <label for="kUrsache">Was war es? (freiwillig)</label><select id="kUrsache">${opt(URSACHEN, x.ursache)}</select></div>
      ${feld("kDatum", "Kontrolldatum", x.datum, "date")}
      ${feld("kNotiz", "Notiz", x.notiz, "textarea", 'placeholder="z. B. Bohrmehl an 3 Fichten, Nachbarbäume ok"')}
      <label${x.art === "neu" ? ' class="pflicht"' : ""}>Mein Standort${x.art === "neu" ? "" : " (freiwillig)"}</label>
      <div id="kGps" class="klein"></div>
      ${nurLesen ? "" : `<button class="knopf zweit" id="kGpsKnopf">📍 Standort ${x.lat != null ? "neu " : ""}übernehmen</button>`}
    </div>
    <div class="karte"><h2>Fotos (bis ${MAX_FOTOS_KONTROLLE})</h2><div class="fotos" id="kFotos"></div>
      ${nurLesen ? "" : `<div class="reihe"><button class="knopf zweit" id="kKamera">📷 Foto</button>
      <button class="knopf zweit" id="kGalerie">🖼 Galerie</button></div>`}</div>`;
  if (!nurLesen) h += `<button class="knopf" id="kSpeichern">Speichern (auf dem Handy)</button>`;
  if (x.id) h += `<button class="knopf rot" id="kLoeschen">Eintrag löschen</button>`;
  m.innerHTML = h;
  if (nurLesen) m.querySelectorAll("input,select,textarea,button.wahl").forEach((e) => (e.disabled = true));
  const lesen = () => {
    x.kaefer = $("kKaefer").value; x.stadium = $("kStadium").value; x.ursache = $("kUrsache").value;
    x.datum = $("kDatum").value || x.datum; x.notiz = $("kNotiz").value.trim();
  };
  kentwurfLesen = lesen;
  const setze = (w) => { lesen(); x.befund = w; ansichtStelle(); };
  $("bJa").onclick = () => setze("ja"); $("bNein").onclick = () => setze("nein");
  kGpsZeigen(); kFotosZeigen();
  if ($("kGpsKnopf")) $("kGpsKnopf").onclick = gpsKontrolle;
  if ($("kKamera")) $("kKamera").onclick = () => { lesen(); kFotoWaehlen(true); };
  if ($("kGalerie")) $("kGalerie").onclick = () => { lesen(); kFotoWaehlen(false); };
  if ($("kSpeichern")) $("kSpeichern").onclick = () => { lesen(); kontrolleSpeichern(); };
  if ($("kLoeschen")) $("kLoeschen").onclick = () => kontrolleLoeschen(x.id);
}
let kentwurfLesen = null;
function kGpsZeigen() {
  const x = kEntwurf, el = $("kGps"); if (!el || !x) return;
  if (x.lat == null) { el.textContent = "noch kein Standort"; return; }
  let t = `${x.lat.toFixed(6)}, ${x.lon.toFixed(6)} (Genauigkeit ca. ${Math.round(x.genauigkeit_m || 0)} m)`;
  if (x.genauigkeit_m > 15) t += " – ungenau, evtl. kurz warten und neu übernehmen";
  if (x.art === "stelle" && x.ziel_lat != null) {
    const r = 6371000, q = Math.PI / 180, dl = (x.lat - x.ziel_lat) * q, dn = (x.lon - x.ziel_lon) * q;
    const a = Math.sin(dl / 2) ** 2 + Math.cos(x.lat * q) * Math.cos(x.ziel_lat * q) * Math.sin(dn / 2) ** 2;
    t += ` · ${mText(2 * r * Math.asin(Math.sqrt(a)))} von der Stelle entfernt`;
  }
  el.textContent = t;
}
function gpsKontrolle() {
  ortHolen((pos) => {
    if (!kEntwurf) return;
    if (kentwurfLesen && $("kNotiz")) kentwurfLesen();
    kEntwurf.lat = pos.lat; kEntwurf.lon = pos.lon; kEntwurf.genauigkeit_m = pos.acc; meinOrt = pos;
    kGpsZeigen(); toast("Standort übernommen (±" + Math.round(pos.acc) + " m).");
  });
}
function kFotosZeigen() {
  const el = $("kFotos"); if (!el) return;
  el.innerHTML = kEntwurf.fotos.map((f, i) => `<div><img src="${f.data}" alt="Foto ${i + 1}">${kEntwurf.geteilt ? "" :
    `<button data-i="${i}" aria-label="Foto entfernen">✕</button>`}</div>`).join("") || '<span class="klein">keine Fotos</span>';
  el.querySelectorAll("button").forEach((b) => (b.onclick = () => { kEntwurf.fotos.splice(+b.dataset.i, 1); kFotosZeigen(); }));
}
function kFotoWaehlen(kamera) {
  const inp = $("dateiFoto");
  if (kamera) inp.setAttribute("capture", "environment"); else inp.removeAttribute("capture");
  inp.multiple = !kamera; inp.value = "";
  inp.onchange = async () => {
    for (const f of inp.files) {
      if (kEntwurf.fotos.length >= MAX_FOTOS_KONTROLLE) { toast("Höchstens " + MAX_FOTOS_KONTROLLE + " Fotos je Stelle."); break; }
      try { kEntwurf.fotos.push({ name: f.name, data: await verkleinern(f, 1600, 0.8) }); } catch (e) { toast("Foto konnte nicht gelesen werden."); }
    }
    kFotosZeigen();
  };
  inp.click();
}
async function kontrolleSpeichern() {
  const x = kEntwurf;
  if (x.befund !== "ja" && x.befund !== "nein") { toast("Bitte „Befall bestätigt“ oder „Kein Befall“ wählen."); return; }
  if (x.art === "neu" && x.lat == null) { toast("Bei einer neuen Stelle bitte erst den Standort übernehmen."); return; }
  if (x.befund === "nein") { x.kaefer = ""; x.stadium = ""; } else x.ursache = "";
  if (!x.id) { x.id = neueId(); x.erstellt = jetztLokal(); }
  await speichere("k:" + x.id, x);
  KON = KON.filter((y) => y.id !== x.id); KON.unshift(JSON.parse(JSON.stringify(x)));
  kEntwurf = null;
  toast("Gespeichert. Später unter „Erfassungen“ an den PC senden.", 3200);
  const v = verlauf.pop(); if (v) zeige(v.ansicht, v.daten, true); else zeige("erfassungen");
}
async function kontrolleLoeschen(id) {
  const x = KON.find((y) => y.id === id);
  const warn = x && !x.geteilt ? "Dieser Eintrag wurde noch NICHT an den PC geteilt und ist danach verloren.\n\n" : "";
  if (!confirm(warn + "Eintrag wirklich vom Handy löschen?")) return;
  await dbLoesche("k:" + id);
  KON = KON.filter((y) => y.id !== id); kEntwurf = null;
  toast("Gelöscht.");
  const v = verlauf.pop(); if (v) zeige(v.ansicht, v.daten, true); else zeige("erfassungen");
}
function kontrollDatei(liste) {
  const inhalt = { format: "bk-handy-kontrolle", version: 1, app: APP_VERSION, erstellt: jetztLokal(),
    kontrollen: liste.map((x) => ({ id: x.id, erstellt: x.erstellt, art: x.art, kunde: x.kunde, flur: x.flur, gemarkung: x.gemarkung,
      bef_id: x.bef_id, bef_datum: x.bef_datum, track: x.track == null ? null : x.track, stelle_id: x.stelle_id,
      befund: x.befund, kaefer: x.kaefer, stadium: x.stadium, ursache: x.ursache, datum: x.datum, notiz: x.notiz,
      lat: x.lat, lon: x.lon, genauigkeit_m: x.genauigkeit_m, fotos: x.fotos })) };
  const name = "BK-Kontrolle_" + jetztLokal().slice(0, 16).replace("T", "_").replace(":", "-") + ".txt";
  return new File([JSON.stringify(inhalt)], name, { type: "text/plain" });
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
        nicht geteilte Erfassungen und Kontrollen nicht).</div>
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
    const n = ungeteilt().length + kUngeteilt().length;
    if (!confirm((n ? `ACHTUNG: ${n} Eintrag/Einträge sind noch nicht geteilt und gehen verloren!\n\n` : "") +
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
  for (const x of KON) recs.push(["k:" + x.id, x]);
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
