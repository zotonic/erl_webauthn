// Use Firefox's bundled Marionette driver with an isolated, temporary
// profile. Only one WebDriver request is outstanding at a time.
import { spawn } from "node:child_process";
import { once } from "node:events";
import { writeFile } from "node:fs/promises";
import { createConnection } from "node:net";
import { join } from "node:path";
import { createInterface } from "node:readline";

async function listeningPort(browser) {
    const lines = createInterface({ input: browser.stdout });
    for await (const line of lines) {
        const match = /Marionette.*Listening on port (\d+)/.exec(line);
        if (match) return Number(match[1]);
    }
    throw new Error("Firefox exited before Marionette started");
}

// Marionette frames are length-prefixed UTF-8 JSON.
async function driver(socket) {
    const chunks = socket[Symbol.asyncIterator]();
    let buffer = Buffer.alloc(0);
    async function read() {
        while (true) {
            const colon = buffer.indexOf(":");
            if (colon >= 0) {
                const end = colon + 1 + Number(buffer.subarray(0, colon));
                if (buffer.length >= end) {
                    const value = JSON.parse(buffer.subarray(colon + 1, end));
                    buffer = buffer.subarray(end);
                    return value;
                }
            }
            const { value, done } = await chunks.next();
            if (done) throw new Error("Marionette disconnected");
            buffer = Buffer.concat([buffer, value]);
        }
    }
    const hello = await read();
    if (hello.marionetteProtocol !== 3) throw new Error("Unsupported Marionette protocol");
    let id = 0;
    return async (method, params = {}) => {
        const payload = JSON.stringify([0, ++id, method, params]);
        socket.write(Buffer.byteLength(payload) + ":" + payload);
        const [type, responseId, error, result] = await read();
        if (type !== 1 || responseId !== id) throw new Error("Unexpected Marionette message");
        if (error) throw new Error(method + ": " + error.message);
        return result?.value;
    };
}

export async function firefox(profile, origin, ceremony, exchange) {
    const executable = process.env.FIREFOX_BIN || (process.platform === "darwin"
        ? "/Applications/Firefox.app/Contents/MacOS/firefox" : "firefox");
    await writeFile(join(profile, "user.js"), [
        'user_pref("marionette.port", 0);',
        'user_pref("security.webauthn.enable_macos_passkeys", false);',
        'user_pref("security.webauth.webauthn_enable_usbtoken", false);',
        'user_pref("security.webauth.webauthn_enable_softtoken", true);'
    ].join("\n"));
    const browser = spawn(executable, ["-headless", "-no-remote", "-profile", profile, "-marionette"],
        { stdio: ["ignore", "pipe", "ignore"] });
    await once(browser, "spawn");
    const exited = once(browser, "exit");
    const timeout = setTimeout(() => browser.kill("SIGKILL"), 45000);
    let socket;
    try {
        socket = createConnection({ host: "127.0.0.1", port: await listeningPort(browser) });
        const send = await driver(socket);
        await send("WebDriver:NewSession", { capabilities: { alwaysMatch: { "webauthn:virtualAuthenticators": true } } });
        await send("WebDriver:Navigate", { url: origin });
        await send("WebAuthn:AddVirtualAuthenticator", {
            protocol: "ctap2", transport: "usb", hasResidentKey: false,
            hasUserVerification: true, isUserVerified: true, isUserConsenting: true
        });
        await exchange(async (action, options) => {
            const value = await send("WebDriver:ExecuteAsyncScript", {
                script: "const [action, options, done] = arguments; (" + ceremony +
                    ")(action, options).then(done, e => done({failure: String(e)}));",
                args: [action, options], newSandbox: true
            });
            if (value.failure) throw new Error(action + ": " + value.failure);
            return value;
        });
        await send("WebDriver:DeleteSession");
    } finally {
        socket?.destroy();
        browser.kill();
        await exited;
        clearTimeout(timeout);
    }
}
