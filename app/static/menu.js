// The left-hand menu shared by the dashboard and the settings page. It stays in place while the page
// scrolls; on a phone it is a drawer opened from a bar across the top.
//
// A page says what it can do itself by setting window.woodMenuHandler = (kind, key) => true|false
// before or after this script runs. kind is "filter", "settings", "check" or "signout". When the
// handler returns true the menu does nothing more; otherwise the entry works as an ordinary link.
(function () {
  const here = location.pathname.replace(/\/+$/, "").endsWith("/settings") ? "settings" : "dashboard";
  const FILTERS = [["all", "All"], ["attention", "Needs attention"], ["outdated", "Updates"], ["cve", "CVEs"],
                   ["maintenance", "Maintenance mode"], ["error", "Unreachable"], ["components", "Components"]];
  const SETTINGS = [["config", "Configuration"], ["secrets", "Secrets"], ["ssh", "SSH keys"], ["keys", "API keys"], ["users", "Users"]];
  const href = (kind, key) => kind === "filter" ? "./?f=" + key : kind === "order" ? "./?order=1" : "settings#" + key;
  const entry = (kind, key, label) => `<a href="${href(kind, key)}" data-kind="${kind}" data-key="${key}">${label}</a>`;

  const css = document.createElement("style");
  css.textContent = `
body{padding-left:max(216px,calc(216px*var(--fs,1)))}
#menu{position:fixed;top:0;left:0;bottom:0;width:max(216px,calc(216px*var(--fs,1)));z-index:20;display:flex;flex-direction:column;gap:2px;overflow-y:auto;
  background:var(--panel);border-right:1px solid var(--line);padding:16px 10px 12px}
#menu .brand{font-size:calc(16px*var(--fs,1));font-weight:700;letter-spacing:-.01em;padding:0 10px 14px;color:var(--text);text-decoration:none}
#menu details{margin-bottom:4px}
#menu summary{list-style:none;cursor:pointer;padding:calc(7px*var(--pad,1)) 10px;border-radius:8px;font-weight:600;display:flex;align-items:center;gap:8px;user-select:none}
#menu summary::-webkit-details-marker{display:none}
#menu summary::after{content:"";margin-left:auto;width:6px;height:6px;border-right:1.5px solid var(--muted);border-bottom:1.5px solid var(--muted);transform:rotate(-45deg);transition:transform .15s}
#menu details[open]>summary::after{transform:rotate(45deg)}
#menu summary:hover,#menu a:hover{background:var(--chip)}
#menu details a{display:block;padding:calc(6px*var(--pad,1)) 10px calc(6px*var(--pad,1)) 22px;border-radius:8px;color:var(--text);text-decoration:none}
#menu a[aria-current]{background:var(--accent);color:var(--bg)}
#menu .grow{flex:1;min-height:12px}
#menu .checknow{width:100%;margin:6px 0 10px}
#menu summary:focus-visible,#menu a:focus-visible{outline:2px solid var(--info);outline-offset:1px}
#menuBar,#menuShade{display:none}
body.viewer #menu .adminonly{display:none}
@media (max-width:860px){
  body{padding-left:0}
  #menuBar{display:flex;position:sticky;top:0;z-index:15;align-items:center;gap:10px;padding:8px 14px;background:var(--panel);border-bottom:1px solid var(--line)}
  #menuBar b{flex:1;font-size:calc(15px*var(--fs,1))}
  #menuBar button{padding:6px 12px}
  #menu{transform:translateX(-100%);transition:transform .18s ease;width:min(280px,84vw);box-shadow:none}
  body.menu-open #menu{transform:none}
  body.menu-open #menuShade{display:block;position:fixed;inset:0;z-index:19;background:rgba(0,0,0,.45)}
  #menu details a{padding-top:calc(9px*var(--pad,1));padding-bottom:calc(9px*var(--pad,1))}
  #menu summary{padding-top:calc(9px*var(--pad,1));padding-bottom:calc(9px*var(--pad,1))}
}
@media (prefers-reduced-motion:reduce){#menu{transition:none}}`;
  document.head.appendChild(css);

  const bar = document.createElement("div");
  bar.id = "menuBar";
  bar.innerHTML = `<button id="menuOpen" aria-label="Open the menu" aria-expanded="false" aria-controls="menu">&#9776;</button>
    <b>What's Out of Date</b><button class="checknow primary">Check now</button>`;
  const shade = document.createElement("div");
  shade.id = "menuShade";
  const menu = document.createElement("nav");
  menu.id = "menu";
  menu.setAttribute("aria-label", "Main menu");
  menu.innerHTML = `<a class="brand" href="./">What's Out of Date</a>
    <details data-section="dashboard"><summary>Dashboard</summary>${FILTERS.map(f => entry("filter", ...f)).join("")}</details>
    <details data-section="settings" class="adminonly"><summary>Settings</summary>${SETTINGS.map(s => entry("settings", ...s)).join("")}</details>
    <button class="checknow primary">Check now</button>
    <div class="grow"></div>
    <details data-section="user"><summary id="menuUser">Account</summary>
      ${entry("order", "", "Reorder dashboard")}
      <a href="settings#theme" data-kind="settings" data-key="theme">Theme</a>
      <a href="settings#account" data-kind="settings" data-key="account">Change password</a>
      <a href="login" data-kind="signout" data-key="" id="menuSignOut">Sign out</a></details>`;
  document.body.prepend(menu, shade, bar);

  // Which sections are open is remembered; the section of the page you are on starts open.
  let saved = {};
  try { saved = JSON.parse(localStorage.getItem("wood-menu") || "{}"); } catch (e) {}
  menu.querySelectorAll("details").forEach(d => {
    const name = d.dataset.section;
    d.open = name in saved ? !!saved[name] : name === here;
    d.addEventListener("toggle", () => {
      saved[name] = d.open;
      try { localStorage.setItem("wood-menu", JSON.stringify(saved)); } catch (e) {}
    });
  });

  const setOpen = on => {
    document.body.classList.toggle("menu-open", on);
    document.getElementById("menuOpen").setAttribute("aria-expanded", String(on));
  };
  document.getElementById("menuOpen").onclick = () => setOpen(!document.body.classList.contains("menu-open"));
  shade.onclick = () => setOpen(false);
  document.addEventListener("keydown", e => { if (e.key === "Escape") setOpen(false); });

  const handled = (kind, key) => typeof window.woodMenuHandler === "function" && window.woodMenuHandler(kind, key) === true;
  menu.addEventListener("click", async e => {
    const a = e.target.closest("a[data-kind]");
    if (!a) return;
    setOpen(false);
    if (handled(a.dataset.kind, a.dataset.key)) { e.preventDefault(); return; }
    if (a.dataset.kind === "signout") {
      e.preventDefault();
      await fetch("api/logout", {method: "POST", headers: {"X-Wood": "1"}});
      location.href = "login";
    }
  });
  document.querySelectorAll(".checknow").forEach(b => b.onclick = async () => {
    setOpen(false);
    if (handled("check", "")) return;
    await fetch("api/check", {method: "POST", headers: {"X-Wood": "1"}});
    location.href = "./";
  });

  window.woodMenu = {
    // Mark the entry for what the page is showing, e.g. active("filter", "cve") or active("settings", "users").
    active(kind, key) {
      menu.querySelectorAll("a[data-kind]").forEach(a =>
        a.dataset.kind === kind && a.dataset.key === key ? a.setAttribute("aria-current", "page") : a.removeAttribute("aria-current"));
    },
    // While a check runs the Check now buttons are switched off.
    busy(on) { document.querySelectorAll(".checknow").forEach(b => { b.disabled = !!on; }); },
  };

  fetch("api/me", {headers: {"X-Wood": "1"}}).then(r => r.ok ? r.json() : null).then(me => {
    if (!me) return;
    document.body.classList.toggle("viewer", me.role !== "admin");
    document.getElementById("menuUser").textContent = me.login ? me.name : "Login is off";
    if (!me.login) document.getElementById("menuSignOut").remove();
  }).catch(() => {});
})();
