import { html, useState, useAction, Button, Field, Problem } from "../lib/ui.js";
import { api, ApiError, setToken } from "../lib/api.js";

export function Login({ notice, onDone }) {
  const [user, setUser] = useState(""), [password, setPassword] = useState("");
  const signIn = useAction(async () => {
    try { setToken((await api.post("/auth/login", { username: user.trim(), password })).token); }
    catch (e) { throw e.status === 401 ? new ApiError(401, "That user name and password don't match.") : e; }
    await onDone();
  });
  return html`<main class="signin"><form onSubmit=${(e) => { e.preventDefault(); signIn.run(); }}>
    <h1 class="mark">flamejob</h1>
    <${Problem} error=${signIn.error || notice} />
    <${Field} label="User name"><input name="username" autocomplete="username" autocapitalize="none" spellcheck=${false} autofocus required value=${user} onInput=${(e) => setUser(e.currentTarget.value)} /><//>
    <${Field} label="Password"><input name="password" type="password" autocomplete="current-password" required value=${password} onInput=${(e) => setPassword(e.currentTarget.value)} /><//>
    <${Button} kind="primary" type="submit" busy=${signIn.busy}>Sign in<//></form></main>`;
}
