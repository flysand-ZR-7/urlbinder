// Simulated Vite production bundle
import { a as e } from "./vendor-9f2a1c.js";
const assets = ["assets/styles-88c1.css", "assets/logo.svg"];
const apiBase = import.meta.env.VITE_API_BASE;
async function getTrips(id) {
  await fetch("/api/trips");
  await fetch(`${apiBase}/api/v1/trips/${id}`);
  return fetch("api/v1/users");
}
const mime = "application/json";
const tz = "America/New_York";
const cdn = "//cdn.target.tld/static/widget.js";
const external = "https://api.partner.tld/v2/status";
//# sourceMappingURL=index.js.map
