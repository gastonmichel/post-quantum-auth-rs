// Builds the page index shared by every spec page. Plain script include so it works from file://.
(function () {
  var script = document.currentScript;
  var root = script.src.replace(/assets\/nav\.js(\?.*)?$/, "");

  var groups = [
    ["Start here", [
      ["index.html", "Overview"],
      ["decisions.html", "Decisions and open questions"],
      ["upstream-map.html", "Upstream feature map"],
      ["10-roadmap.html", "Roadmap"]
    ]],
    ["Foundation", [
      ["01-principles.html", "Principles and PQ policy"],
      ["02-workspace.html", "Workspace layout"],
      ["03-dependencies.html", "Dependency policy"],
      ["04-cryptography.html", "Cryptography"],
      ["05-architecture.html", "Kernel architecture"],
      ["06-http-api.html", "HTTP API and client"],
      ["07-storage.html", "Storage"],
      ["08-adapters.html", "Adapters and runtimes"],
      ["09-assurance.html", "Assurance and testing"]
    ]],
    ["Features", [
      ["features/sessions.html", "Sessions"],
      ["features/credentials.html", "Passwords and email"],
      ["features/oauth-client.html", "Social and OAuth sign-in"],
      ["features/passwordless.html", "Passwordless"],
      ["features/two-factor.html", "Two-factor"],
      ["features/passkeys.html", "Passkeys"],
      ["features/tokens.html", "Tokens and API keys"],
      ["features/organizations.html", "Organizations and admin"],
      ["features/oauth-provider.html", "OAuth and OIDC provider"],
      ["features/enterprise.html", "Enterprise SSO and SCIM"],
      ["features/platform.html", "Platform features"]
    ]]
  ];

  var here = location.pathname.replace(/\\/g, "/");
  if (/\/$/.test(here)) here += "index.html";

  var html = '<a class="brand" href="' + root + 'index.html">pqauth<small>architecture spec, draft 1</small></a>';
  html += '<details class="navbox"><summary>Spec pages</summary>';
  groups.forEach(function (g) {
    html += '<p class="nav-group">' + g[0] + '</p><ul class="nav-list">';
    g[1].forEach(function (p) {
      var current = here.slice(-("/" + p[0]).length) === "/" + p[0];
      html += '<li><a href="' + root + p[0] + '"' + (current ? ' aria-current="page"' : "") + ">" + p[1] + "</a></li>";
    });
    html += "</ul>";
  });
  html += "</details>";

  var mount = document.getElementById("nav");
  if (!mount) return;
  mount.innerHTML = html;
  var box = mount.querySelector("details");
  var wide = window.matchMedia("(min-width: 901px)");
  function sync() { box.open = wide.matches; }
  sync();
  if (wide.addEventListener) wide.addEventListener("change", sync);
})();
