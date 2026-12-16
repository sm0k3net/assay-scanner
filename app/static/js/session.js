const form = document.getElementById("signin");
const key = document.getElementById("access-key");
const message = document.getElementById("access-message");
const button = form.querySelector("button");

async function start(login) {
  button.disabled = true;
  message.textContent = "";
  try {
    const response = await fetch("/api/session", {
      method: login ? "POST" : "GET",
      headers: login ? { "X-API-Key": key.value.trim() } : {},
      cache: "no-store",
      redirect: "error",
    });
    if (!response.ok) {
      if (response.status === 429) {
        message.textContent = "Too many attempts. Retry in " + (response.headers.get("Retry-After") || 60) + " seconds.";
      } else if (response.status === 401) {
        if (login) message.textContent = "The instance key was rejected.";
      } else {
        message.textContent = "Access denied. Check the instance address and host settings.";
      }
      key.focus();
      return;
    }
    await import("./app.js");
    document.body.classList.remove("locked");
  } catch {
    message.textContent = "Could not open the workspace. Check your connection and try again.";
  } finally {
    button.disabled = false;
    key.value = "";
  }
}

form.addEventListener("submit", event => {
  event.preventDefault();
  start(true);
});
document.getElementById("signout").addEventListener("click", async event => {
  try {
    const result = await fetch("/api/session", { method: "DELETE" });
    if (!result.ok && result.status !== 401) throw new Error();
    location.reload();
  } catch {
    event.currentTarget?.focus();
    window.alert("Could not sign out. Reconnect and try again.");
  }
});
start(false);
