(() => {
  const root = document.documentElement;
  let theme;
  try { theme = localStorage.getItem("theme"); } catch { /* Storage is optional. */ }
  root.classList.toggle("light", theme === "light" ||
    (theme === "system" && matchMedia("(prefers-color-scheme: light)").matches));

  document.addEventListener("DOMContentLoaded", () => {
    const byId = (id) => document.getElementById(id);
    byId("theme").addEventListener("click", () => {
      const light = root.classList.toggle("light");
      try { localStorage.setItem("theme", light ? "light" : "dark"); } catch { /* Session only. */ }
    });

    const form = byId("picker") || byId("login");
    const resume = byId("resume");
    const status = byId("status");
    const account = byId("account");
    const chooser = byId("chooser");
    const list = byId("projects");
    const search = byId("search");
    const password = byId("password");
    const reveal = byId("reveal");
    const footer = document.querySelector(".footnote");
    const initialFooter = footer.textContent;
    const initialTitle = document.title;

    function setStep(number) {
      document.querySelectorAll("[data-step]").forEach((step) => {
        const index = Number(step.dataset.step);
        step.classList.toggle("complete", index < number);
        if (index === number) step.setAttribute("aria-current", "step");
        else step.removeAttribute("aria-current");
      });
      byId("mobile-step").textContent = "Paso " + number + " de 3";
      document.title = number === 2 ? "Elige tu proyecto · Magic Auth" : initialTitle;
      footer.textContent = number === 2
        ? "Para cambiar de proyecto más adelante, vuelve a conectar la aplicación."
        : initialFooter;
    }

    function setPasswordVisible(visible) {
      password.type = visible ? "text" : "password";
      reveal.setAttribute("aria-pressed", String(visible));
      reveal.setAttribute("aria-label", visible ? "Ocultar contraseña" : "Mostrar contraseña");
    }
    reveal?.addEventListener("click", () => setPasswordVisible(password.type === "password"));

    function filterProjects() {
      const term = search.value.trim().toLocaleLowerCase("es");
      let count = 0;
      for (const row of list.children) {
        row.hidden = !row.querySelector(".project-name").textContent.toLocaleLowerCase("es").includes(term);
        if (!row.hidden) count++;
      }
      byId("empty").hidden = count > 0;
    }
    search?.addEventListener("input", filterProjects);

    function resetAccount() {
      if (chooser) {
        chooser.hidden = true;
        account.hidden = false;
        list.replaceChildren();
        search.value = "";
        setStep(1);
      }
      setPasswordVisible(false);
      password.value = "";
      status.textContent = "";
    }
    byId("back")?.addEventListener("click", () => {
      resetAccount();
      byId("username").focus();
    });

    function showProjects(projects) {
      const template = byId("project-template");
      list.replaceChildren();
      for (const project of projects) {
        const row = template.content.firstElementChild.cloneNode(true);
        row.querySelector(".project-name").textContent = project.name;
        row.addEventListener("click", () => signIn(row, project.id));
        list.append(row);
      }
      list.classList.toggle("scroll", projects.length > 5);
      search.parentElement.hidden = projects.length <= 5;
      search.value = "";
      filterProjects();
      byId("signed-user").textContent = form.elements.username.value.trim();
      account.hidden = true;
      chooser.hidden = false;
      setStep(2);
      byId("choose-title").focus();
    }

    // Prevent overlapping password checks, login and session changes.
    let busy = false;
    async function post(button, path, body, onSuccess) {
      if (busy) return;
      busy = true;
      status.textContent = "";
      const controls = [...document.querySelectorAll("button:not(#theme), input:not([type=hidden])")];
      controls.forEach((control) => { control.disabled = true; });
      button.setAttribute("aria-busy", "true");
      try {
        const result = await fetch(path, {
          method: "POST", credentials: "same-origin", body,
          headers: { Accept: "application/json" }, redirect: "error"
        });
        if (result.ok) {
          await onSuccess(result);
        } else if (result.status === 429) {
          status.textContent = "Demasiados intentos. Espera un momento y vuelve a intentarlo.";
        } else if (button === resume) {
          status.textContent = "No se pudo continuar con tu sesión. Usa tu usuario y contraseña.";
        } else if (result.status === 401) {
          if (chooser && !chooser.hidden) resetAccount();
          status.textContent = "Usuario o contraseña incorrectos. Revisa tus datos.";
          form.elements.username.setAttribute("aria-invalid", "true");
          password.setAttribute("aria-invalid", "true");
        } else if (result.status === 403 && path === "/oauth/login/projects") {
          status.textContent = "La solicitud venció. Vuelve a iniciar la conexión desde la aplicación.";
        } else if (result.status === 403) {
          status.textContent = "Tu cuenta no tiene acceso a este proyecto. Elige otro o cambia de cuenta.";
        } else {
          status.textContent = "No se pudo completar la solicitud. Vuelve a intentarlo.";
        }
      } catch {
        status.textContent = "No pudimos conectar con Magic Auth. Revisa tu conexión e inténtalo de nuevo.";
      } finally {
        button.removeAttribute("aria-busy");
        controls.forEach((control) => { control.disabled = false; });
        busy = false;
        if (status.textContent) status.focus();
      }
    }

    function signIn(button, project) {
      const credentials = new URLSearchParams({
        username: form.elements.username.value.trim(), password: password.value, project_hash: project
      });
      return post(button, "/auth/login", credentials, () => {
        password.value = "";
        const address = new URL(location.href);
        address.searchParams.set("login_project", project);
        location.replace(address.href);
      });
    }

    form?.addEventListener("input", () => {
      status.textContent = "";
      form.elements.username.removeAttribute("aria-invalid");
      password.removeAttribute("aria-invalid");
    });
    form?.addEventListener("submit", (event) => {
      event.preventDefault();
      const fields = form.elements;
      const submit = byId("submit");
      setPasswordVisible(false);
      if (!chooser) {
        signIn(submit, fields.project_hash.value);
        return;
      }
      const data = new URLSearchParams({
        username: fields.username.value.trim(), password: password.value, ticket: fields.ticket.value
      });
      post(submit, form.action, data, async (response) => {
        const { projects } = await response.json();
        if (!projects.length) {
          password.value = "";
          status.textContent = "Tu cuenta no tiene proyectos disponibles para este servicio.";
          return;
        }
        showProjects(projects);
      });
    });
    // Both credential endpoints return JSON. Require the in-page handler first.
    if (form) byId("submit").disabled = false;

    resume?.addEventListener("click", () => {
      const project = resume.dataset.project;
      const body = project ? new URLSearchParams({project_hash: project}) : undefined;
      post(resume, project ? "/auth/switch-project" : "/auth/refresh", body, () => location.reload());
    });

    // Avoid restoring a password, stale consent or another account's project list.
    window.addEventListener("pagehide", () => {
      if (form) resetAccount();
    });
    window.addEventListener("pageshow", (event) => {
      if (event.persisted) location.reload();
    });
  });
})();
