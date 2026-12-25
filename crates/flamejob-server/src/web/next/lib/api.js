// The API is on this page's own origin, under /api.
const BASE = "/api";
const TOKEN_KEY = "fj_token"; // the same key as the classic dashboard: one sign-in serves both

let token = null;
let onSignedOut = () => {};
try { token = localStorage.getItem(TOKEN_KEY); } catch { /* storage is blocked: sign in per page load */ }

export const hasToken = () => !!token;
export const whenSignedOut = (fn) => { onSignedOut = fn; };

export function setToken(value) {
  token = value;
  try {
    if (value) localStorage.setItem(TOKEN_KEY, value);
    else localStorage.removeItem(TOKEN_KEY);
  } catch { /* see above */ }
}

export class ApiError extends Error {
  constructor(status, detail) {
    super(detail || fallback(status));
    this.status = status;
  }
}

function fallback(status) {
  if (status === 0) return "Can't reach the server. Check your connection; this page keeps trying.";
  if (status === 403) return "Your role doesn't allow this. An admin can change your role.";
  if (status === 404) return "This no longer exists. Someone may have deleted it.";
  if (status === 413) return "The file is larger than the server accepts.";
  if (status === 429) return "Too many requests. Wait a moment and try again.";
  if (status >= 500) return "The server had a problem. Try again; if it repeats, check the server log.";
  return `The server refused the request (${status}).`;
}

function detailOf(text, status) {
  // "missing capability SubmitJobs" is for developers; the fallback says it plainly.
  if (status === 403 && /missing (any of )?capabilit/i.test(text)) return "";
  try { const j = JSON.parse(text); return detailOf(j.detail || j.title || "", status); } catch { return text.slice(0, 400); }
}

const auth = () => (token ? { Authorization: "Bearer " + token } : {});

function signedOut() {
  if (!token) return;
  setToken(null);
  onSignedOut();
}

async function send(method, path, body, headers = {}) {
  const sentWith = token;
  let res;
  try {
    res = await fetch(BASE + path, { method, body, headers: { ...auth(), ...headers } });
  } catch {
    throw new ApiError(0);
  }
  if (res.status === 401 && path !== "/auth/login") {
    // Ignore a late reply to a request made before a new sign-in.
    if (sentWith === token) signedOut();
    throw new ApiError(401, "Your session ended. Sign in again.");
  }
  const text = await res.text();
  if (!res.ok) throw new ApiError(res.status, detailOf(text, res.status));
  return (res.headers.get("content-type") || "").includes("json") ? { text, data: JSON.parse(text) } : { text, data: text };
}

const json = (method) => (path, body) =>
  send(method, path, body === undefined ? undefined : JSON.stringify(body),
    body === undefined ? {} : { "Content-Type": "application/json" }).then((r) => r.data);

export const api = {
  raw: (path) => send("GET", path),
  get: json("GET"),
  post: json("POST"),
  put: json("PUT"),
  patch: json("PATCH"),
  del: json("DELETE"),
};

// Uploads use XHR because fetch can't report how much of a body has been sent.
function upload(path, body, headers, onProgress, signal) {
  return new Promise((resolve, reject) => {
    const x = new XMLHttpRequest();
    x.open("POST", BASE + path);
    for (const [k, v] of Object.entries({ ...auth(), ...headers })) x.setRequestHeader(k, v);
    x.upload.onprogress = (e) => { if (e.lengthComputable && onProgress) onProgress(e.loaded / e.total); };
    x.onload = () => {
      if (x.status >= 200 && x.status < 300) { resolve(JSON.parse(x.responseText)); return; }
      if (x.status === 401) signedOut();
      reject(new ApiError(x.status, detailOf(x.responseText, x.status)));
    };
    x.onerror = () => reject(new ApiError(0));
    x.onabort = () => reject(new ApiError(0, "The upload was stopped."));
    signal?.addEventListener("abort", () => x.abort());
    x.send(body);
  });
}

export function uploadFile(file, kind, onProgress, signal) {
  const form = new FormData();
  form.append("kind", kind);
  form.append("file", file, file.name);
  return upload("/files", form, {}, onProgress, signal);
}

// The server streams this body, so a File is sent as it is, never read into memory.
export const uploadHashes = (hashlistId, body, onProgress, signal) =>
  upload(`/hashlists/${hashlistId}/hashes`, body, { "Content-Type": "text/plain" }, onProgress, signal);

// GET /events needs the bearer token, which EventSource can't send, so read the
// stream with fetch. Calls onEvent({type, ...}) until the signal aborts.
export async function readEvents(signal, onOpen, onEvent) {
  const res = await fetch(BASE + "/events", { headers: auth(), signal });
  if (!res.ok || !res.body) throw new ApiError(res.status);
  onOpen();
  const reader = res.body.pipeThrough(new TextDecoderStream()).getReader();
  let buffer = "";
  for (;;) {
    const { value, done } = await reader.read();
    if (done) return;
    buffer += value;
    const frames = buffer.split(/\r?\n\r?\n/);
    buffer = frames.pop();
    for (const frame of frames) {
      const data = frame.split(/\r?\n/).filter((l) => l.startsWith("data:")).map((l) => l.slice(5).trim()).join("\n");
      if (!data) continue; // keep-alive comment
      try { onEvent(JSON.parse(data)); } catch { /* not ours */ }
    }
  }
}
