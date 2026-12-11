import secrets
from html import escape
from urllib.parse import urlsplit

from starlette.responses import HTMLResponse

from src.mcp_auth.config import TOOLS_READ, TOOLS_WRITE
from src.mcp_auth.issuer import NO_STORE


def page(title, content, *, script="", callback_origin=""):
    nonce = secrets.token_urlsafe(24)
    policy = (
        f"default-src 'none'; script-src 'nonce-{nonce}'; style-src 'nonce-{nonce}'; "
        f"connect-src 'self'; form-action 'self' {callback_origin}; frame-ancestors 'none'; base-uri 'none'"
    )
    return HTMLResponse(
        f"""<!doctype html><html lang="es"><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1"><title>{title} · api.auth</title>
<style nonce="{nonce}">body{{font:1rem/1.5 Inter,Roboto,system-ui,sans-serif;color:#172a35;max-width:34rem;margin:3vh auto;padding:1.5rem;overflow-wrap:anywhere}}
[hidden]{{display:none!important}}label,input{{display:block}}input,button,select{{font:inherit;padding:.5rem;max-width:100%;box-sizing:border-box}}
input{{margin-bottom:1rem}}button,.choice{{cursor:pointer}}dt{{font-weight:600}}dd{{margin:0 0 .6rem}}
.choice{{display:flex;gap:.75rem;margin:1rem 0;padding:.75rem;border:1px solid #c6d4de;border-radius:.5rem}}
.choice input{{flex:none;width:1.15rem;height:1.15rem;margin:.2rem 0}}.choice code{{display:block;color:#465866}}
button{{background:#fff;border:1px solid #8198a6;border-radius:.45rem;padding:.55rem .9rem}}
button[value="allow"]{{background:#134967;color:white;border-color:#134967}}</style>
<main><h1>{title}</h1>{content}</main><script nonce="{nonce}">{script}</script></html>""",
        # A native form under no-referrer sends Origin: null even on the same origin.
        # Preserve only the origin so consent can verify it without leaking the OAuth query.
        headers={
            **NO_STORE,
            "Referrer-Policy": "strict-origin",
            "Content-Security-Policy": policy,
            "X-Frame-Options": "DENY",
        },
    )


def project_links(choices):
    if len(choices) < 2:
        return ""
    return (
        '<nav aria-label="Elegir proyecto">Proyecto: '
        + " · ".join(f'<a href="{escape(url)}">{escape(name)}</a>' for name, url in choices)
        + "</nav>"
    )


RESUME_SESSION_JS = """
document.getElementById("resume").addEventListener("click", async (event) => {
  const status = document.getElementById("status");
  const target = event.currentTarget.dataset.project;
  try {
    const result = await fetch(target ? "/auth/switch-project" : "/auth/refresh", {
      method: "POST", credentials: "same-origin",
      body: target ? new URLSearchParams({project_hash: target}) : undefined
    });
    if (result.ok) { location.reload(); return; }
    status.textContent = "Inicia sesión con una cuenta de este proyecto.";
  } catch {
    status.textContent = "El servicio no está disponible.";
  }
});
"""


def signed_project_page(service, choices):
    return page("Elige tu proyecto", f"<p>Conectar a {escape(service)}.</p>{project_links(choices)}")


def choose_project_page(service, params, ticket):
    fields = "".join(
        f'<input type="hidden" name="{escape(key)}" value="{escape(value)}">' for key, value in params.items()
    )
    return page(
        "Inicia sesión en api.auth",
        f"""
<p>Elige con qué proyecto conectar a {escape(service)}.</p>
<button type="button" id="resume">Continuar con mi sesión de api.auth</button>
<form id="picker" action="/oauth/login/projects" method="post">
<input type="hidden" name="ticket" value="{escape(ticket)}">
<label>Usuario o correo<input name="username" autocomplete="username" required></label>
<label>Contraseña<input name="password" type="password" autocomplete="current-password" required></label>
<label hidden id="choices">Proyecto<select name="project_hash"></select></label>
<button>Consultar mis proyectos</button></form><p role="status" id="status"></p>
<details><summary>Entrar con el proveedor de mi proyecto</summary>
<form method="get" action="/oauth/authorize">{fields}
<label>Identificador de tu proyecto<input name="login_project" maxlength="255" required></label>
<button>Continuar</button></form></details>""",
        script=RESUME_SESSION_JS
        + """
const form = document.getElementById("picker");
const fields = form.elements;
const choices = document.getElementById("choices");
const status = document.getElementById("status");
const button = form.querySelector("button");
function clearChoices() {
  fields.project_hash.replaceChildren();
  choices.hidden = true;
  button.textContent = "Consultar mis proyectos";
  status.textContent = "";
}
fields.username.addEventListener("input", clearChoices);
fields.password.addEventListener("input", clearChoices);
form.addEventListener("submit", async (event) => {
  event.preventDefault();
  button.disabled = true;
  const lookup = choices.hidden;
  const body = new URLSearchParams({username: fields.username.value, password: fields.password.value});
  if (lookup) { body.set("ticket", fields.ticket.value); }
  else { body.set("project_hash", fields.project_hash.value); }
  try {
    const result = await fetch(lookup ? form.action : "/auth/login", {method:"POST", body});
    if (!result.ok) {
      status.textContent = result.status === 429 ? "Espera un momento y vuelve a intentarlo."
        : result.status === 401 ? "Usuario o contraseña incorrectos."
        : "No se pudo continuar. Recarga la página para volver a intentarlo.";
      return;
    }
    if (lookup) {
      const { projects } = await result.json();
      if (!projects.length) { status.textContent = "Tu cuenta no tiene proyectos disponibles para este servicio."; return; }
      for (const project of projects) { fields.project_hash.add(new Option(project.name, project.id)); }
      choices.hidden = false;
      button.textContent = "Iniciar sesión";
      status.textContent = "";
    } else {
      fields.password.value = "";
      const address = new URL(location.href);
      address.searchParams.set("login_project", fields.project_hash.value);
      location.replace(address.href);
    }
  } catch { status.textContent = "El servicio no está disponible."; }
  finally { button.disabled = false; }
});""",
    )


def login_page(project, choices, providers, ticket, *, switch_session=False):
    resume = (
        f'<button type="button" id="resume" data-project="{escape(project)}">Cambiar mi sesión a este proyecto</button>'
        if switch_session
        else '<button type="button" id="resume">Continuar con mi sesión de api.auth</button>'
    )
    buttons = "".join(
        f'<button name="connection" value="{escape(key)}">{escape(label)}</button>'
        for key, label in providers
    )
    federation = (
        (
            f'<form action="/oauth/federation/start" method="post"><input type="hidden" name="ticket" '
            f'value="{escape(ticket)}">{buttons}</form>'
        )
        if buttons
        else ""
    )
    return page(
        "Inicia sesión en api.auth",
        f"""
{project_links(choices)}
<p>Accede al proyecto <strong>{escape(project)}</strong> para revisar la solicitud.</p>
<p>{resume}</p>
<form id="login" action="/auth/login" method="post">
<input type="hidden" name="project_hash" value="{escape(project)}">
<label>Usuario o correo<input name="username" autocomplete="username" required></label>
<label>Contraseña<input name="password" type="password" autocomplete="current-password" required></label>
<button>Iniciar sesión</button></form><p role="status" id="status"></p>{federation}""",
        callback_origin="https:",
        script=RESUME_SESSION_JS
        + """
const form = document.getElementById("login");
form.addEventListener("submit", async (event) => {
  event.preventDefault();
  const button = form.querySelector("button");
  button.disabled = true;
  try {
    const result = await fetch(form.action, {method: "POST", body: new URLSearchParams(new FormData(form))});
    if (result.ok) { location.reload(); return; }
    document.getElementById("status").textContent = "No se pudo iniciar sesión en este proyecto (" + result.status + ").";
  } catch {
    document.getElementById("status").textContent = "El servicio no está disponible.";
  }
  button.disabled = false;
});""",
    )


def consent_page(client, redirect_uri, resource, project, username, ticket, scopes, choices):
    callback = urlsplit(redirect_uri)
    admin_choices = ""
    if TOOLS_READ in scopes:
        admin_choices += f"""<label class="choice"><input type="checkbox" name="allow_reads" value="yes">
<span>Permitir las consultas administrativas habilitadas de api.auth. Pueden incluir datos de todos los proyectos y usuarios.
<code>{TOOLS_READ}</code></span></label>"""
    if TOOLS_WRITE in scopes:
        admin_choices += f"""<label class="choice"><input type="checkbox" name="allow_changes" value="yes">
<span>Permitir solicitar cambios administrativos en api.auth. Cada acción requiere mi aprobación en el dashboard.
<code>{TOOLS_WRITE}</code></span></label>"""
    scope = " ".join(sorted(scopes - {TOOLS_READ, TOOLS_WRITE}))
    return page(
        "Autorizar acceso al proyecto",
        f"""
{project_links(choices)}
<p><strong>{escape(client.display_name or client.client_id)}</strong> solicita conectarse como <strong>{escape(username)}</strong>.</p>
<dl><dt>Proyecto</dt><dd>{escape(project)}</dd><dt>Servicio MCP</dt><dd>{escape(resource.display_name)} · {escape(resource.audience)}</dd>
<dt>Acceso solicitado</dt><dd>{escape(scope)}</dd>
<dt>Retorno al cliente</dt><dd>{escape(redirect_uri)}</dd></dl>
<form action="/oauth/consent" method="post"><input name="ticket" type="hidden" value="{escape(ticket)}">
{admin_choices}
<button name="decision" value="allow">Autorizar conexión</button>
<button name="decision" value="deny">Denegar</button></form>""",
        callback_origin=f"{callback.scheme}://{callback.netloc}",
    )
