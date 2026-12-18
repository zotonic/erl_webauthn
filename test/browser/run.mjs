// Run from the project root after rebar3 compile. No npm dependencies.
import { spawn } from "node:child_process";
import { EventEmitter, once } from "node:events";
import { mkdtemp, rm } from "node:fs/promises";
import { createServer } from "node:http";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { createInterface } from "node:readline";
import { setTimeout as delay } from "node:timers/promises";

const mode = process.argv[2] ?? "virtual";
if (!["virtual", "physical", "synced", "firefox"].includes(mode)) throw new Error("Unknown profile");
const manual = mode === "physical" || mode === "synced";
const executable = process.env.CHROME_BIN || (process.platform === "darwin"
    ? "/Applications/Google Chrome.app/Contents/MacOS/Google Chrome" : "chromium");

// DevTools pipe frames are NUL-delimited JSON. Only commands have IDs.
// Never expose browser control over a listening socket.
function devtools(chrome, events) {
    const pending = new Map();
    let buffer = "";
    let sequence = 0;
    chrome.stdio[4].setEncoding("utf8").on("data", chunk => {
        const frames = (buffer + chunk).split("\0");
        buffer = frames.pop();
        for (const frame of frames) {
            const { id, result, error, method, sessionId } = JSON.parse(frame);
            if (method === "Page.loadEventFired") events.emit("loaded:" + sessionId);
            pending.get(id)?.(result, error);
            pending.delete(id);
        }
    });
    chrome.once("exit", () => {
        for (const reply of pending.values()) reply(null, { message: "Chrome exited" });
        pending.clear();
    });
    return (method, params = {}, sessionId) => new Promise((resolve, reject) => {
        const id = ++sequence;
        const timer = setTimeout(() => {
            pending.delete(id);
            reject(new Error(method + " timed out"));
        }, manual ? 120000 : 20000);
        pending.set(id, (result, error) => {
            clearTimeout(timer);
            if (error) reject(new Error(method + ": " + error.message));
            else resolve(result);
        });
        chrome.stdio[3].write(JSON.stringify({ id, method, params, sessionId }) + "\0");
    });
}

// This function runs in the page. Exercise the browser's native JSON conversions
// in both directions, including the credential's exact clientDataJSON bytes.
async function ceremony(action, options) {
    try {
        const credential = action === "create" || action === "create_without_uv"
            ? await navigator.credentials.create({
                publicKey: PublicKeyCredential.parseCreationOptionsFromJSON(options)
            })
            : await navigator.credentials.get({
                publicKey: PublicKeyCredential.parseRequestOptionsFromJSON(options)
            });
        return credential.toJSON();
    } catch (error) {
        if (error.name === "InvalidStateError") return { error: error.name };
        throw error;
    }
}

async function run(chrome, origin) {
    const events = new EventEmitter();
    const send = devtools(chrome, events);
    const { targetId } = await send("Target.createTarget", { url: "about:blank" });
    const { sessionId } = await send("Target.attachToTarget", { targetId, flatten: true });
    const page = (method, params) => send(method, params, sessionId);
    await page("Page.enable");
    const [, navigation] = await Promise.all([
        once(events, "loaded:" + sessionId, { signal: AbortSignal.timeout(10000) }),
        page("Page.navigate", { url: origin })
    ]);
    if (navigation.errorText) throw new Error(navigation.errorText);
    await page("Page.bringToFront");
    if (manual) return runSuite(page, origin, "ES256", mode);
    await page("WebAuthn.enable", { enableUI: false });
    // A separate authenticator keeps discoverable sign-in unambiguous and
    // resets credential exclusions, counters and response overrides.
    for (const algorithm of ["Ed25519", "ES256", "RS256"]) {
        console.log("Testing " + algorithm);
        await runSuite(page, origin, algorithm);
        await runSuite(page, origin, algorithm, "usb");
        await runSuite(page, origin, algorithm, "backup");
    }
}

async function runSuite(page, origin, algorithm, profile = "full") {
    const usb = profile === "usb";
    const { authenticatorId } = manual ? {} : await page("WebAuthn.addVirtualAuthenticator", {
        options: {
            protocol: "ctap2", transport: usb ? "usb" : "internal", hasResidentKey: !usb,
            defaultBackupEligibility: profile === "backup", defaultBackupState: false,
            hasUserVerification: true, isUserVerified: true, automaticPresenceSimulation: true
        }
    });
    try {
        await exchange(origin, algorithm, profile, async (action, publicKey) => {
            if (action === "back_up") {
                const credentialId = Buffer.from(publicKey, "base64url").toString("base64");
                await page("WebAuthn.setCredentialProperties", { authenticatorId, credentialId, backupState: true });
                return true;
            }
            if (action === "clear_credentials") {
                await page("WebAuthn.clearCredentials", { authenticatorId });
                return true;
            }
            if (!manual) await page("WebAuthn.setResponseOverrideBits", {
                authenticatorId,
                isBadUV: action === "missing_uv" || action === "create_without_uv",
                isBogusSignature: action === "invalid_signature"
            });
            const { result, exceptionDetails } = await page("Runtime.evaluate", {
                expression: "(" + ceremony + ")(" + JSON.stringify(action) + "," + JSON.stringify(publicKey) + ")",
                awaitPromise: true, returnByValue: true, userGesture: true
            });
            if (exceptionDetails) throw new Error(exceptionDetails.exception?.description || exceptionDetails.text);
            return result.value;
        });
    } finally {
        if (!manual) await page("WebAuthn.removeVirtualAuthenticator", { authenticatorId });
    }
}

async function exchange(origin, algorithm, profile, perform) {
    const server = spawn("escript", ["test/browser/ceremonies.escript", origin, algorithm, profile], {
        stdio: ["pipe", "pipe", "inherit"]
    });
    await once(server, "spawn");
    const exited = once(server, "exit");
    try {
        for await (const line of createInterface({ input: server.stdout })) {
            const { action, publicKey } = JSON.parse(line);
            server.stdin.write(JSON.stringify(await perform(action, publicKey)) + "\n");
        }
        const [code] = await exited;
        if (code !== 0) throw new Error("Erlang integration tests failed for " + algorithm + " / " + profile);
    } finally {
        server.kill();
    }
}

// Serve only an empty document. A loopback origin is a secure context.
const http = createServer((_, response) => response.end("<!doctype html><title>WebAuthn test</title>"));
const profile = await mkdtemp(join(tmpdir(), "erl-webauthn-"));
const chrome = mode === "firefox" ? null : spawn(executable, [
    ...(manual ? [] : ["--headless"]), "--no-first-run", "--no-default-browser-check", "--disable-background-networking",
    "--user-data-dir=" + profile, "--remote-debugging-pipe", "about:blank"
], { stdio: ["ignore", "ignore", "ignore", "pipe", "pipe"] });
try {
    if (chrome) await once(chrome, "spawn");
    http.listen(0, "127.0.0.1");
    await once(http, "listening");
    const origin = "http://localhost:" + http.address().port;
    if (chrome) await run(chrome, origin);
    else {
        const { firefox } = await import("./firefox.mjs");
        await firefox(profile, origin, ceremony, perform => exchange(origin, "ES256", "firefox", perform));
    }
} finally {
    http.close();
    if (chrome?.pid && chrome.exitCode === null && chrome.signalCode === null) {
        const exited = once(chrome, "exit");
        chrome.kill();
        await Promise.race([exited, delay(3000, undefined, { ref: false })]);
        if (chrome.signalCode === null && chrome.exitCode === null) {
            chrome.kill("SIGKILL");
            await exited;
        }
    }
    await rm(profile, { recursive: true, force: true, maxRetries: 3 });
}
