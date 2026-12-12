"use strict";
const dataset = window.CYBER_WATCH_DATA;
const cards = document.querySelector("#records");
const search = document.querySelector("#search");
const filter = document.querySelector("#type");
const status = document.querySelector("#status");
const count = document.querySelector("#n");
function append(parent, tag, value, style) {
  const element = document.createElement(tag);
  element.textContent = value;
  if (style) element.className = style;
  parent.append(element);
  return element;
}
function sourceLink(parent, item) {
  try {
    const url = new URL(item.url);
    if (url.protocol !== "https:" || url.username || url.password) return;
    const link = append(parent, "a", "Read the source: " + item.source);
    link.href = url.href;
  } catch {}
}
function render() {
  const keyword = search.value.trim().toLowerCase();
  const matches = (dataset?.records ?? []).filter(r => (!filter.value || filter.value === r.type) &&
    [r.title, r.organization, r.region, r.source, r.impact, r.action].filter(Boolean).join(" ").toLowerCase().includes(keyword));
  cards.replaceChildren();
  count.textContent = matches.length + (matches.length === 1 ? " record" : " records");
  if (!matches.length) append(cards,"li", "No records match the current filters.");
  for (const item of matches) {
    const card = append(cards, "li", "", "card " + item.type);
    append(card, "span", item.type === "incident" ? "CONFIRMED INCIDENT" : item.type === "catalog" ? "PUBLIC BREACH CATALOG" : "OFFICIAL ADVISORY", "badge");
    append(card, "h2", item.title);
    const dates = item.type === "incident"
      ? [item.region, "Incident reported or detected: " + (item.incidentDate ?? "Date not specified"), "Source published: " + (item.publishedDate ?? "Date not specified")]
      : item.type === "catalog"
      ? ["Breach date: " + item.incidentDate, "Indexed by HIBP: " + item.indexedDate]
      : [item.source, "Source published: " + (item.publishedDate ?? "Date not specified")];
    for (const date of dates.filter(Boolean)) append(card, "div", date, "details");
    if (item.impact) append(card, "p", "Impact: " + item.impact);
    if (item.action) append(card, "p", "Defensive action: " + item.action);
    else if (item.type === "catalog") append(card, "p", "Starting point: follow the organization's official notice. If a password was exposed, change it wherever it was reused and enable MFA.");
    else if (item.type === "advisory") append(card, "p", "Starting point: check whether the advisory applies to your systems and follow the vendor or authority's mitigation guidance.");
    sourceLink(card, item);
  }
}
if (dataset?.lastChecked) {
  const sources = dataset.feeds.map(f => f.name + (f.ok ? "" : " (unavailable)")).join(" · ");
  const hours = (Date.now() - Date.parse(dataset.lastChecked)) / 3_600_000;
  status.textContent = (hours > 3 ? "Snapshot may be out of date. " : "") +
    "Feed check: " + dataset.lastChecked.replace("T", " ").replace("Z", " UTC") + (sources ? " · " + sources : "");
} else {
  status.textContent = dataset ? "Offline snapshot · Curated incidents only; no advisory feed check is recorded." : "The data snapshot could not be loaded.";
}
search.addEventListener("input", render);
filter.addEventListener("change", render);
render();
