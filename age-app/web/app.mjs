import { Stanza, webauthn } from "age-encryption";
import { EnrollmentError, enrollSecurityKey } from "./enroll.mjs";

let capability = location.hash.slice(1);
history.replaceState(null, "", "/");
const button = document.querySelector("#continue"), message = document.querySelector("#message"), progress = document.querySelector("#progress");
const decline = document.querySelector("#decline");
const encode = bytes => btoa(String.fromCharCode(...bytes));
const decode = text => Uint8Array.from(atob(text), c => c.charCodeAt(0));
let active = null, busy = false, finished = false, polling = false, revision = 0;
let enrollmentLabel, timer;
function finish(text, result = null) {
  clearInterval(timer);
  finished = true; revision++; active = null;
  document.querySelector("#reason").hidden = true;
  document.querySelector("#decision-hint").hidden = true;
  decline.disabled = button.disabled = true; button.textContent = "Session closed";
  const cleanup = enrollmentLabel && !result?.success
    ? ` If you confirm no vault was created, look for “${enrollmentLabel}” under localhost on the authenticator used in this attempt. Remove only that entry. On a YubiKey, open Passkeys in Yubico Authenticator.`
    : "";
  message.textContent = text + cleanup;
  if (result) void api("/api/poll", {displayed:true}).catch(() => {});
  capability = "";
}
function enrollmentFailure(error) {
  if (error instanceof EnrollmentError) return error.message;
  switch (error?.name) {
    case "NotAllowedError":
      return "The browser did not complete enrollment. The request may have been cancelled or timed out, or the security key may not meet the requirements.";
    case "ConstraintError":
      return "The browser reported that a security-key requirement could not be met. Check that the key supports discoverable credentials and user verification and has room for another passkey.";
    case "QuotaExceededError":
      return "The browser reported that credential storage is full. Choose another compatible security key or free a slot by removing a passkey you no longer use.";
    default:
      return "The browser could not create a discoverable security-key credential. Check the browser’s prompt for details.";
  }
}
async function api(path, value) {
  const response = await fetch(path, { method: "POST", credentials: "omit", cache: "no-store",
    signal: AbortSignal.timeout(15000),
    headers: { "Content-Type": "application/json", "X-Unlock-Capability": capability }, body: JSON.stringify(value) });
  if (!response.ok) throw new Error("Local request rejected");
  return await response.json();
}
async function poll() {
  if (busy || finished || polling) return;
  polling = true;
  const expected = revision;
  try {
    const page = await api("/api/poll", {});
    // A request started before a click/failure must not restore the old step.
    if (busy || finished || expected !== revision) return;
    const title = document.querySelector("#title");
    if (title.textContent !== page.title) title.textContent = page.title;
    const reason = document.querySelector("#reason");
    if (reason.textContent !== page.reason) reason.textContent = page.reason;
    if (page.done) {
      const success = enrollmentLabel
        ? `Vault verified. On a compatible YubiKey, look for “${enrollmentLabel}” under localhost in Yubico Authenticator’s Passkeys list. You can close this page.`
        : "Finished. You can close this page and return to your application.";
      finish(page.success ? success : "Operation failed. Check the terminal for the result.", page);
      button.textContent = page.success ? "Completed" : "Operation failed";
    } else if (page.request) {
      if (active?.id === page.request.id) return;
      active = page.request; decline.disabled = button.disabled = false;
      progress.textContent = `Step ${active.step} of ${active.total}`;
      button.textContent = ({enroll:"Set up security key",wrap:"Protect the vault",unwrap:active.total > 1 && active.step === active.total ? "Verify the encrypted vault" : "Unlock with security key"})[active.op];
      message.textContent = ({enroll:"Choose your external security key in the browser prompt to create a discoverable Kubeconfig Vault credential.",wrap:"Protect this new vault generation with your YubiKey.",unwrap:"Authenticate with your YubiKey to decrypt and verify this vault."})[active.op];
    } else {
      active = null; decline.disabled = button.disabled = true; button.textContent = "Checking…";
      if (message.textContent !== "Waiting for the local application…") message.textContent = "Waiting for the local application…";
    }
  } catch {
    if (!busy && !finished && expected === revision) finish("This page can no longer reach the vault. Check the result in your terminal or Kubernetes app before starting again.");
  } finally { polling = false; }
}
decline.addEventListener("click", async () => {
  if (busy || finished || !active) return;
  busy = true; revision++; decline.disabled = button.disabled = true;
  const id = active.id;
  active.fileKey = ""; active = null;
  try {
    await api("/api/reply", {id, declined:true});
    finish("Request declined. You can close this page.");
  } catch {
    finish("The local helper did not confirm the decline. You can close this page.");
  }
});
button.addEventListener("click", async () => {
  if (busy || finished || !active) return;
  busy = true; revision++; decline.disabled = button.disabled = true; button.textContent = "Waiting for security key…";
  message.textContent = "Complete your browser’s security-key prompt. This step stays disabled while the browser is waiting.";
  const request = active; active = null;
  let reply = { id: request.id }, key, failure;
  try {
    if (request.op === "enroll") {
      reply.identity = await enrollSecurityKey(label => { enrollmentLabel = label; });
    } else if (request.op === "wrap") {
      key = decode(request.fileKey); request.fileKey = "";
      reply.stanzas = (await new webauthn.WebAuthnRecipient({ identity: request.identity }).wrapFileKey(key)).map(s => ({ type:s.args[0], args:s.args.slice(1), body:encode(s.body) }));
    } else if (request.op === "unwrap") {
      key = await new webauthn.WebAuthnIdentity({ identity: request.identity }).unwrapFileKey(request.stanzas.map(s => new Stanza([s.type,...s.args],decode(s.body))));
      if (!key) throw new Error("No matching key");
      reply.fileKey = encode(key);
    } else throw new Error("Unsupported operation");
  } catch (error) {
    failure = request.op === "enroll" ? enrollmentFailure(error) : "Security-key authentication failed or was cancelled.";
    reply = {id:request.id, failed:true};
  }
  finally { key?.fill(0); request.fileKey = ""; }
  message.textContent = failure ? `${failure} Notifying the local application…` : "Security-key response received. Checking it with the local application…";
  button.textContent = "Checking…";
  try {
    await api("/api/reply", reply);
    if (failure) finish(`${failure} Start a new operation from your application to retry.`);
  } catch { finish("Local application rejected the response or stopped responding. Check the terminal and start a new operation."); }
  finally { reply.fileKey = ""; busy = false; }
  await poll();
});
if (!/^[a-f0-9]{64}$/.test(capability)) finish("Start an operation from kubeconfig-vault to open a new authentication page.");
else { await poll(); if (!finished) timer = setInterval(poll, 300); }
