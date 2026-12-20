"""Same-origin login and consent views for the Magic Auth OAuth issuer."""

import secrets
from functools import wraps
from html import escape
from pathlib import Path
from urllib.parse import urlsplit

from starlette.responses import FileResponse, HTMLResponse, JSONResponse, RedirectResponse

from src.mcp_auth.client_metadata import gemini_redirect_uris
from src.mcp_auth.config import (
    ACCESS_SCOPE,
    INTERNAL_RESOURCE,
    OFFLINE_SCOPE,
    PROJECT_SCOPE,
    TOOLS_READ,
    TOOLS_WRITE,
)
from src.mcp_auth.issuer import NO_STORE

_UI = Path(__file__).with_name("ui")
_STYLES = (_UI / "auth.css").read_text(encoding="utf-8")
_SCRIPT = (_UI / "auth.js").read_text(encoding="utf-8")
_ICONS = (_UI / "lucide.svg").read_text(encoding="utf-8")


async def font(request):
    return FileResponse(
        _UI / "geist-latin.woff2",
        media_type="font/woff2",
        headers={"Cache-Control": "public, max-age=86400", "Cross-Origin-Resource-Policy": "same-origin"},
    )


def icon(name, extra=""):
    return f'<svg class="icon {extra}" aria-hidden="true"><use href="#icon-{name}"></use></svg>'


def _steps(current):
    items = (
        ("user-round", "Cuenta", "Inicia sesión en Magic Auth."),
        ("folder-kanban", "Proyecto", "Elige el proyecto para esta conexión."),
        ("shield-check", "Permisos", "Revisa y autoriza el acceso."),
    )
    rows = []
    for index, (symbol, title, hint) in enumerate(items, 1):
        active = ' aria-current="step"' if current == index else ""
        done = " complete" if current > index else ""
        rows.append(
            f'<li data-step="{index}" class="step{done}"{active}>'
            f'<span class="tile">{icon(symbol, "step-icon")}{icon("check", "done-icon")}</span>'
            f"<div><strong>{title}</strong><small>{hint}</small></div></li>"
        )
    return '<ol aria-label="Progreso de la conexión">' + "".join(rows) + "</ol>"


def page(title, content, *, client="", service="", step=1, callback_origin="", footer="", status=200):
    nonce = secrets.token_urlsafe(24)
    form_action = f"'self' {callback_origin}" if callback_origin else "'self'"
    policy = (
        f"default-src 'none'; script-src 'nonce-{nonce}'; style-src 'nonce-{nonce}'; "
        f"font-src 'self'; connect-src 'self'; form-action {form_action}; "
        "frame-ancestors 'none'; base-uri 'none'"
    )
    brand = f'<div class="brand"><span class="mark">{icon("shield-check")}</span>Magic Auth</div>'
    caption = (
        f"Conecta <bdi>{escape(client)}</bdi> con <bdi>{escape(service)}</bdi>"
        if client
        else "Conexión con Magic Auth"
    )
    mobile = (
        f'<div class="mobile-context"><p class="kicker mobile-step" id="mobile-step">Paso {step} de 3</p>{caption}</div>'
        if step
        else ""
    )
    return HTMLResponse(
        f"""<!doctype html>
<html lang="es"><head>
<meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1">
<title>{escape(title)} · Magic Auth</title>
<style nonce="{nonce}">{_STYLES}</style>
<script nonce="{nonce}">{_SCRIPT}</script>
</head>
<body>
{_ICONS}
<aside aria-label="Conexión MCP">
  {brand}
  <div class="context">
    <p class="kicker">Conexión MCP</p>
    <h2>{caption}</h2>
    {_steps(step) if step else ""}
  </div>
  <div class="trust">{icon("lock-keyhole")} Acceso seguro con OAuth</div>
</aside>
<main>
  <header>
    {brand}
    <button type="button" class="theme" id="theme">
      {icon("sun", "if-dark")}<span class="if-dark">Tema claro</span>
      {icon("moon", "if-light")}<span class="if-light">Tema oscuro</span>
    </button>
  </header>
  <div class="stage">
    <div class="panel{" wide" if step == 3 else ""}">{mobile}{content}</div>
  </div>
  <p class="footnote">{footer}</p>
</main></body></html>""",
        status_code=status,
        headers={
            **NO_STORE,
            # Preserve Origin on same-origin POSTs without forwarding the OAuth query.
            "Referrer-Policy": "strict-origin",
            "Content-Security-Policy": policy,
            "X-Frame-Options": "DENY",
            "X-Content-Type-Options": "nosniff",
        },
    )


def browser_view(handler):
    """Format local errors on top-level browser visits. Keep protocol redirects and JSON intact."""

    @wraps(handler)
    async def view(request):
        response = await handler(request)
        if not (
            isinstance(response, JSONResponse)
            and response.status_code >= 400
            and "text/html" in request.headers.get("accept", "").lower()
        ):
            return response
        title, detail = {
            400: ("Solicitud no válida", "Inicia una nueva conexión desde la aplicación."),
            403: (
                "Conexión no disponible",
                "La solicitud pudo vencer o tu cuenta no tiene acceso al proyecto.",
            ),
            429: ("Demasiados intentos", "Espera unos minutos antes de volver a intentarlo."),
            503: ("Servicio no disponible", "Magic Auth no pudo completar la conexión. Inténtalo más tarde."),
        }.get(response.status_code, ("No se pudo conectar", "Inicia otra conexión desde la aplicación."))
        result = page(
            title,
            f'{icon("circle-alert", "caution")}<h1>{title}</h1><p class="intro">{detail}</p>'
            "<p>Puedes cerrar esta pestaña y volver a la aplicación que solicitó el acceso.</p>",
            step=0,
            status=response.status_code,
        )
        if "retry-after" in response.headers:
            result.headers["Retry-After"] = response.headers["retry-after"]
        return result

    return view


def _project_row(name="", url=None):
    tag = "a" if url else "button"
    action = f'href="{escape(url)}"' if url else 'type="button"'
    return (
        f'<{tag} class="project" {action}><span class="tile">{icon("folder-kanban")}</span>'
        f'<bdi class="project-name">{escape(name)}</bdi>{icon("chevron-right", "end")}</{tag}>'
    )


def _projects(choices):
    rows = "".join(_project_row(name, url) for name, url in choices)
    scroll = len(choices) > 5
    return f"""
<div class="control search"{"" if scroll else " hidden"}>
  {icon("search")}<input id="search" type="search" placeholder="Buscar proyecto" aria-label="Buscar proyecto" autocomplete="off">
</div>
<div id="projects" class="projects{" scroll" if scroll else ""}" role="group" aria-label="Proyectos disponibles">{rows}</div>
<p class="empty" id="empty" role="status" hidden>No hay proyectos que coincidan.</p>"""


def _selected_project(name, choices):
    selection = (
        f'<span class="tile">{icon("folder-kanban")}</span>'
        f"<span><small>Proyecto</small><bdi>{escape(name)}</bdi></span>"
    )
    if len(choices) < 2:
        return f'<div class="selected">{selection}</div>'
    return f"""<details class="changer">
<summary class="selected">{selection}
  <span class="change-label">Cambiar proyecto{icon("chevrons-up-down")}</span>
</summary>{_projects(choices)}</details>"""


def _chooser(choices, username):
    return f"""
<h1 id="choose-title" tabindex="-1">Elige tu proyecto</h1>
<p class="intro">Selecciona el proyecto que quieres usar. Después podrás revisar los permisos.</p>
<div class="user">{icon("user-round")}<bdi id="signed-user">{escape(username)}</bdi></div>
{_projects(choices)}"""


def signed_project_page(client, service, choices, username):
    return page(
        "Elige tu proyecto",
        _chooser(choices, username),
        client=client,
        service=service,
        step=2,
        footer="Para cambiar de proyecto más adelante, vuelve a conectar la aplicación.",
    )


def _credentials(submit):
    return f"""
<div class="field">
  <label for="username">Usuario o correo</label>
  <input id="username" name="username" autocomplete="username" autocapitalize="none" spellcheck="false" required>
</div>
<div class="field">
  <label for="password">Contraseña</label>
  <div class="control">
    <input id="password" name="password" type="password" autocomplete="current-password" placeholder="Escribe tu contraseña" required>
    <button type="button" id="reveal" class="reveal" aria-label="Mostrar contraseña" aria-pressed="false">
      {icon("eye", "show-icon")}{icon("eye-off", "hide-icon")}
    </button>
  </div>
</div>
<button class="action primary" type="submit" id="submit" disabled>{submit}{icon("arrow-right")}</button>"""


def _resume(project=None):
    if project:
        return (
            f'<button class="action primary" type="button" id="resume" data-project="{escape(project)}">'
            f"{icon('refresh-cw')}Cambiar mi sesión a este proyecto</button>"
        )
    return (
        f'<button class="action" type="button" id="resume">{icon("user-round")}'
        "Continuar con mi sesión de api.auth</button>"
    )


_FEEDBACK = """<div id="status" role="alert" class="message" tabindex="-1"></div>
<noscript><p class="message">Activa JavaScript para iniciar sesión con tu contraseña.</p></noscript>"""
_LOGIN_FOOTER = "Tu contraseña se verifica en Magic Auth y no se comparte con la aplicación."


def choose_project_page(client, service, params, ticket):
    fields = "".join(
        f'<input type="hidden" name="{escape(key)}" value="{escape(value)}">' for key, value in params.items()
    )
    return page(
        "Inicia sesión",
        f"""
<section id="account">
  <h1>Inicia sesión</h1>
  <p class="intro">Usa tu cuenta de Magic Auth para ver los proyectos a los que tienes acceso.</p>
  <form class="stack" id="picker" action="/oauth/login/projects" method="post">
    <input type="hidden" name="ticket" value="{escape(ticket)}">
    {_credentials("Consultar mis proyectos")}
    <div class="or">o</div>{_resume()}
  </form>
  <details class="provider">
    <summary>Entrar con el proveedor de mi proyecto{icon("chevron-right")}</summary>
    <form class="stack" method="get" action="/oauth/authorize">{fields}
      <div class="field">
        <label for="login-project">Identificador de tu proyecto</label>
        <input id="login-project" name="login_project" maxlength="255" required>
      </div>
      <button class="action" type="submit">Continuar{icon("arrow-right")}</button>
    </form>
  </details>
</section>
<section id="chooser" hidden>
  {_chooser([], "")}
  <template id="project-template">{_project_row()}</template>
  <button type="button" class="back" id="back">{icon("arrow-left")}Usar otra cuenta</button>
</section>{_FEEDBACK}""",
        client=client,
        service=service,
        footer=_LOGIN_FOOTER,
    )


def login_page(
    client, service, project, choices, providers, ticket, *, switch_session=False, project_name=None
):
    buttons = "".join(
        f'<button type="submit" class="action" name="connection" value="{escape(key)}">'
        f"Continuar con {escape(label)}{icon('arrow-up-right')}</button>"
        for key, label in providers
    )
    federation = (
        f'<form class="stack" action="/oauth/federation/start" method="post">'
        f'<input type="hidden" name="ticket" value="{escape(ticket)}">{buttons}</form>'
        if buttons
        else ""
    )
    return page(
        "Inicia sesión",
        f"""
<h1>Inicia sesión</h1><p class="intro">Accede a tu cuenta para revisar la solicitud.</p>
<div class="stack">
  {_selected_project(project_name or project, choices)}
  {_resume(project) + '<div class="or">o usa otra cuenta</div>' if switch_session else ""}
  <form class="stack" id="login" action="/auth/login" method="post">
    <input type="hidden" name="project_hash" value="{escape(project)}">
    {_credentials("Iniciar sesión")}
  </form>
  {"" if switch_session else '<div class="or">o</div>' + _resume()}
  {federation}
</div>{_FEEDBACK}""",
        client=client,
        service=service,
        callback_origin="https:" if providers else "",
        footer=_LOGIN_FOOTER,
    )


def _permission(symbol, title, description):
    return (
        f'<div class="permission">{icon(symbol)}'
        f"<div><strong>{title}</strong><small>{description}</small></div></div>"
    )


def _admin_choice(name, title, description):
    return f"""<label class="choice">
<input type="checkbox" name="{name}" value="yes">
<span><strong>{title}</strong><small>{description}</small></span></label>"""


def consent_response(request, client_id, response):
    """End the form submission before Google's relay redirects to another origin."""
    if not isinstance(response, RedirectResponse) or "text/html" not in request.headers.get("accept", "").lower():
        return response
    location = response.headers["location"]
    if location.partition("?")[0] not in gemini_redirect_uris(client_id):
        return response

    # Chromium applies form-action to the whole 302 chain. Refresh starts a new
    # GET after the POST completes and keeps the issuer's code and state out of the DOM.
    return HTMLResponse(
        '<!doctype html><html lang="es"><head><meta charset="utf-8">'
        '<meta name="color-scheme" content="light dark"><title>Volviendo a Google</title></head>'
        '<body><p>Volviendo a Google…</p>'
        '<p>Si la página no avanza, inicia una nueva conexión desde Gemini.</p></body></html>',
        headers={
            **NO_STORE,
            "Refresh": f"0; url={location}",
            "Content-Security-Policy": (
                "default-src 'none'; form-action 'none'; frame-ancestors 'none'; base-uri 'none'"
            ),
            "X-Frame-Options": "DENY",
            "X-Content-Type-Options": "nosniff",
        },
    )


def consent_page(client, redirect_uri, resource, project, project_name, username, ticket, scopes, choices):
    callback = urlsplit(redirect_uri)
    name = client.display_name or client.client_id
    permissions = (
        _permission(
            "folder-kanban", "Consultar el proyecto", "Ver el nombre y el identificador del proyecto elegido."
        )
        if PROJECT_SCOPE in scopes
        else _permission(
            "user-round",
            "Identificar tu cuenta",
            "Compartir tu identificador de usuario y el proyecto con el servicio.",
        )
    )
    if resource.admin_only:
        permissions += _permission(
            "folder-kanban",
            "Administrar el servicio seleccionado",
            "Se compartirá tu rol de administrador con este servicio. La aplicación podrá consultar "
            "datos y solicitar cambios administrativos en el proyecto elegido según su política.",
        )
    elif ACCESS_SCOPE in scopes:
        permissions += _permission(
            "folder-kanban",
            f"Usar las herramientas de <bdi>{escape(resource.display_name)}</bdi>",
            "La aplicación podrá acceder a datos y realizar acciones con los permisos "
            "que tengas en este servicio para el proyecto elegido.",
        )
    link = client.binding(resource.resource_id)
    if link and link.profile:
        permissions += _permission(
            "folder-kanban", "Perfil de acceso",
            f"El servicio aplicará el perfil <bdi>{escape(link.profile)}</bdi> a esta conexión.",
        )
    if OFFLINE_SCOPE in scopes:
        permissions += _permission(
            "refresh-cw",
            "Mantener la conexión",
            "Renovar el acceso mientras tu sesión siga vigente."
            if resource.resource_id == INTERNAL_RESOURCE
            else "Renovar el acceso mientras la uses. Se cierra tras 30 días sin uso o cuando la revoques.",
        )
    options = ""
    if TOOLS_READ in scopes:
        options += _admin_choice(
            "allow_reads",
            "Permitir consultas administrativas",
            "Incluye datos de usuarios y de todos los proyectos de api.auth.",
        )
    if TOOLS_WRITE in scopes:
        options += _admin_choice(
            "allow_changes",
            "Permitir solicitar cambios administrativos",
            "Cada acción requiere tu aprobación en el dashboard.",
        )
    optional = f"<h2>Permisos opcionales</h2>{options}" if options else ""
    return page(
        "Autorizar conexión",
        f"""
<h1>Revisa el acceso</h1>
<p class="intro"><strong><bdi>{escape(name)}</bdi></strong> solicita conectarse a
<strong><bdi>{escape(resource.display_name)}</bdi></strong> con tu cuenta <strong><bdi>{escape(username)}</bdi></strong>.</p>
{_selected_project(project_name or project, choices)}
<form action="/oauth/consent" method="post"><input name="ticket" type="hidden" value="{escape(ticket)}">
  <section class="permissions"><h2>Acceso solicitado</h2>{permissions}</section>
  {f'<section class="permissions">{optional}</section>' if optional else ""}
  <details class="technical"><summary>{icon("chevron-right")}Detalles de la conexión</summary>
    <dl><dt>Identificador del proyecto</dt><dd>{escape(project)}</dd>
    <dt>Servicio MCP</dt><dd>{escape(resource.audience)}</dd>
    <dt>Cliente OAuth</dt><dd>{escape(client.client_id)}</dd>
    <dt>Permisos solicitados</dt><dd>{escape(" ".join(sorted(scopes)))}</dd>
    <dt>Retorno al cliente</dt><dd>{escape(redirect_uri)}</dd></dl>
  </details>
  <div class="actions">
    <button class="action" name="decision" value="deny">Denegar</button>
    <button class="action primary" name="decision" value="allow">Autorizar conexión{icon("arrow-right")}</button>
  </div>
</form>
<p class="return">Volverás a <bdi>{escape(callback.netloc)}</bdi></p>""",
        client=name,
        service=resource.display_name,
        step=3,
        callback_origin=(
            "" if redirect_uri in gemini_redirect_uris(client.client_id)
            else f"{callback.scheme}://{callback.netloc}"
        ),
    )
