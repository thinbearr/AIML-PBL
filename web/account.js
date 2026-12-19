/* Team mode: sign-in screen, workspace switcher, members dialog. Unused when the server runs in local mode. */
let signInShown = false;
function showSignIn(message = "") {
  if (signInShown) return;
  signInShown = true;
  document.body.classList.remove("is-intro");
  $("#view").innerHTML = `<section class="card signin" style="max-width:420px;margin:48px auto">
    <h2 id="signin-title">Sign in</h2>
    <p class="sub">This planner is shared by a team. Use the account an administrator created for you.</p>
    ${message ? `<p class="callout" role="alert">${esc(message)}</p>` : ""}
    <form id="signin" aria-labelledby="signin-title">
      <label class="f" for="si-user">Username</label><input id="si-user" autocomplete="username" required>
      <label class="f" for="si-pass">Password</label><input id="si-pass" type="password" autocomplete="current-password" required>
      <p class="small" id="si-err" role="alert" style="color:var(--bad,#b3261e);min-height:1.2em"></p>
      <button class="btn" id="si-go">Sign in</button>
    </form></section>`;
  $("#si-user").focus();
  $("#signin").onsubmit = async e => {
    e.preventDefault();
    $("#si-go").disabled = true;
    try {
      await api("/api/login", { username: $("#si-user").value, password: $("#si-pass").value }, "POST");
      location.reload();
    } catch (err) {
      signInShown = false;
      $("#si-err").textContent = err.message;
      $("#si-go").disabled = false;
    }
  };
}

function accountMenu(session) {
  const ws = session.workspaces || [];
  const current = session.workspace?.id;
  const options = ws.map(w => `<option value="${esc(w.id)}" ${w.id === current ? "selected" : ""}>${esc(w.name)} (${w.role})</option>`).join("");
  $("#top .themes").insertAdjacentHTML("beforebegin", `<span class="account" style="display:flex;gap:6px;align-items:center;white-space:nowrap;flex:none">
    <select id="ws-pick" aria-label="Workspace" title="Workspace" style="font:inherit;font-size:13px;color:inherit;background:transparent;border:1px solid var(--line);padding:3px 4px;max-width:11em">${options}<option value="__new">+ New workspace…</option></select>
    ${current ? `<button class="pill" id="ws-members" title="Who can see this workspace">Members</button>` : ""}
    <button class="pill" id="sign-out" title="Signed in as ${esc(session.user)}">Sign out</button></span>`);
  $("#top").style.flexWrap = "wrap";   // the extra controls wrap instead of forcing a sideways scroll
  $("#ws-pick").onchange = async e => {
    try {
      if (e.target.value === "__new") {
        const name = prompt("Name for the new workspace");
        if (!name) { e.target.value = current || ""; return; }
        await api("/api/workspaces", { name }, "POST");
      } else {
        await api("/api/workspaces/select", { workspace: e.target.value }, "POST");
      }
      location.reload();
    } catch (err) { toast("Error: " + err.message); }
  };
  $("#sign-out").onclick = async () => { await api("/api/logout", {}, "POST").catch(() => {}); location.reload(); };
  if ($("#ws-members")) $("#ws-members").onclick = () => openMembers(session.role === "owner");
}

async function openMembers(owner) {
  const m = $("#modal");
  const draw = members => {
    m.innerHTML = `<h2>Workspace members</h2>
      <p class="sub">Viewers read plans, editors also replace the inventory, owners also manage members.</p>
      <table class="tbl"><tbody>${members.map(x => `<tr><td>${esc(x.username)}</td><td>${x.role}</td></tr>`).join("")}</tbody></table>
      ${owner ? `<label class="f" for="mb-user">Username</label><input id="mb-user">
        <label class="f" for="mb-role">Role</label><select id="mb-role"><option>viewer</option><option>editor</option><option>owner</option><option value="none">remove</option></select>` : ""}
      <div style="display:flex;gap:10px;margin-top:20px">${owner ? `<button class="btn" id="mb-go">Apply</button>` : ""}<button class="btn ghost" id="mb-x">Close</button></div>
      ${owner ? `<details class="mt"><summary><b>Reset a member's password</b></summary>
        <p class="small mut">Owners only. At least 10 characters. Every session of that account ends, so resetting your own password signs you out.</p>
        <form id="pw-form"><label class="f" for="pw-user">Member</label><select id="pw-user">${members.map(x => `<option>${esc(x.username)}</option>`).join("")}</select>
          <label class="f" for="pw-new">New password</label><input id="pw-new" type="password" autocomplete="new-password" minlength="10" required>
          <p class="small" id="pw-err" role="alert" style="color:var(--st-bad);min-height:1.2em;margin:6px 0 0"></p>
          <button class="btn" id="pw-go">Set new password</button></form></details>` : ""}`;
    $("#mb-x").onclick = closeDrawer;
    if (owner) $("#mb-go").onclick = async () => {
      try { draw(await api("/api/workspaces/members", { username: $("#mb-user").value, role: $("#mb-role").value }, "POST")); toast("Members updated"); }
      catch (err) { toast("Error: " + err.message); }
    };
    if (owner) $("#pw-form").onsubmit = async e => {
      e.preventDefault();
      const go = $("#pw-go"); go.disabled = true; $("#pw-err").textContent = "";
      try { await api("/api/workspaces/members/reset-password", { username: $("#pw-user").value, password: $("#pw-new").value }, "POST"); $("#pw-new").value = ""; toast(`Password reset for ${$("#pw-user").value}`); }
      catch (err) { $("#pw-err").textContent = err.message; }
      finally { go.disabled = false; }
    };
  };
  try { draw(await api("/api/workspaces/members")); } catch (err) { toast("Error: " + err.message); return; }
  m.classList.add("on"); $("#scrim").classList.add("on");
  enterOverlay($("#mb-x"));
}
