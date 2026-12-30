// Passkey (WebAuthn) login and registration. No dependencies and no build step.
(() => {
    "use strict";

    const GENERIC_ERROR = "Something went wrong. Please try again.";
    // the server accepts a challenge for 5 minutes
    const AUTOFILL_MAX_AGE_MS = 4 * 60 * 1000;
    const AUTOFILL_CHECK_INTERVAL_MS = 30 * 1000;

    // A message that can be shown to the user.
    class PasskeyError extends Error {}

    const decode = (value) => {
        const base64 = value.replace(/-/g, "+").replace(/_/g, "/");
        return Uint8Array.from(atob(base64), (character) => character.charCodeAt(0)).buffer;
    };

    const encode = (buffer) => {
        const binary = Array.from(new Uint8Array(buffer), (byte) => String.fromCharCode(byte)).join("");
        return btoa(binary).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
    };

    const decodeIds = (credentials) => (credentials || []).map((item) => ({ ...item, id: decode(item.id) }));

    const parseCreationOptions = (options) => {
        if (PublicKeyCredential.parseCreationOptionsFromJSON) {
            return PublicKeyCredential.parseCreationOptionsFromJSON(options);
        }
        return {
            ...options,
            challenge: decode(options.challenge),
            user: { ...options.user, id: decode(options.user.id) },
            excludeCredentials: decodeIds(options.excludeCredentials),
        };
    };

    const parseRequestOptions = (options) => {
        if (PublicKeyCredential.parseRequestOptionsFromJSON) {
            return PublicKeyCredential.parseRequestOptionsFromJSON(options);
        }
        return {
            ...options,
            challenge: decode(options.challenge),
            allowCredentials: decodeIds(options.allowCredentials),
        };
    };

    const credentialToJSON = (credential) => {
        // some password managers replace the browser's credential with an object whose toJSON() fails
        try {
            return credential.toJSON();
        } catch (error) {
            const response = {};
            for (const field of ["clientDataJSON", "attestationObject", "authenticatorData", "signature", "userHandle"]) {
                if (credential.response[field]) {
                    response[field] = encode(credential.response[field]);
                }
            }
            if (credential.response.getTransports) {
                response.transports = credential.response.getTransports();
            }
            return { id: credential.id, rawId: encode(credential.rawId), type: credential.type, response };
        }
    };

    const post = async (url, csrfToken, body, signal) => {
        const response = await fetch(url, {
            method: "POST",
            credentials: "same-origin",
            headers: { "Content-Type": "application/json", "X-CSRFToken": csrfToken },
            body: JSON.stringify(body),
            signal,
        });
        if (response.redirected) {
            // the session has ended and this is the login page
            window.location.reload();
            throw new PasskeyError("Your session has ended. Please sign in again.");
        }
        const isJSON = (response.headers.get("Content-Type") || "").startsWith("application/json");
        const data = isJSON ? await response.json() : {};
        if (!response.ok || !isJSON) {
            throw new PasskeyError(data.error || GENERIC_ERROR);
        }
        return data;
    };

    // Runs an action with its button disabled and shows errors in the container's error box. Returns whether it worked.
    const run = async (container, button, action) => {
        const errorBox = container.querySelector("[data-passkey-error]");
        errorBox.classList.add("hidden");
        button.disabled = true;
        try {
            window.location.assign((await action()).redirect);
            return true;
        } catch (error) {
            button.disabled = false;
            if (error.name === "NotAllowedError" || error.name === "AbortError") {
                // the user cancelled
                return false;
            }
            errorBox.textContent = error instanceof PasskeyError ? error.message : GENERIC_ERROR;
            errorBox.classList.remove("hidden");
            return false;
        }
    };

    // Offers passkeys in the autofill menu of the username field. The browser keeps the request open without showing
    // anything until the user picks a passkey. Only one passkey request can be open, so stop() it before others.
    const createAutofill = (getCredential, onCredential) => {
        let controller = null;
        let startedAt = 0;

        const stop = () => {
            if (controller) {
                controller.abort();
                controller = null;
            }
            startedAt = 0;
        };

        const start = async () => {
            stop();
            controller = new AbortController();
            startedAt = Date.now();
            let credential;
            try {
                credential = await getCredential({ mediation: "conditional", signal: controller.signal });
            } catch (error) {
                // stopped or not possible right now. The user didn't ask for anything yet, so don't show an error.
                return;
            }
            onCredential(credential);
        };

        // hidden pages wait until the user returns to them
        const isDue = () => !document.hidden && Date.now() - startedAt >= AUTOFILL_MAX_AGE_MS;

        return { start, stop, isDue };
    };

    const setUpLogin = (container) => {
        const { optionsUrl, verifyUrl, next, csrfToken } = container.dataset;
        const button = container.querySelector("[data-passkey-login-button]");
        const usernameField = document.querySelector("input[autocomplete~=webauthn]");
        let autofill = null;

        const getCredential = async (request = {}) => {
            const options = await post(optionsUrl, csrfToken, {}, request.signal);
            return navigator.credentials.get({ ...request, publicKey: parseRequestOptions(options) });
        };

        const logIn = async (getLoginCredential) => {
            const loggedIn = await run(container, button, async () => {
                const credential = await getLoginCredential();
                return post(verifyUrl, csrfToken, { credential: credentialToJSON(credential), next });
            });
            if (!loggedIn && autofill) {
                autofill.start();
            }
        };

        const setUpAutofill = async () => {
            if (!usernameField || !(await PublicKeyCredential.isConditionalMediationAvailable?.())) {
                return;
            }
            autofill = createAutofill(getCredential, (credential) => logIn(() => credential));
            const refresh = () => {
                // the button is disabled during a login
                if (!button.disabled && autofill.isDue()) {
                    autofill.start();
                }
            };
            usernameField.form.addEventListener("submit", autofill.stop);
            document.addEventListener("visibilitychange", refresh);
            window.setInterval(refresh, AUTOFILL_CHECK_INTERVAL_MS);
            refresh();
        };

        button.addEventListener("click", () => {
            autofill?.stop();
            logIn(getCredential);
        });
        container.classList.remove("hidden");
        setUpAutofill();
    };

    const createCredential = async (options) => {
        try {
            return await navigator.credentials.create({ publicKey: parseCreationOptions(options) });
        } catch (error) {
            if (error.name === "InvalidStateError") {
                throw new PasskeyError("This device or password manager already has a passkey for this login. Delete it here first if you want a new one.");
            }
            throw error;
        }
    };

    const setUpRegistration = (dialog) => {
        const { optionsUrl, verifyUrl, csrfToken } = dialog.dataset;
        const form = dialog.querySelector("form");
        const submitButton = form.querySelector("button[type=submit]");

        document.querySelector("[data-passkey-add]").addEventListener("click", () => {
            form.reset();
            dialog.querySelector("[data-passkey-error]").classList.add("hidden");
            dialog.showModal();
            form.elements.namedItem("password").focus();
        });
        dialog.querySelector("[data-passkey-cancel]").addEventListener("click", () => dialog.close());

        form.addEventListener("submit", (event) => {
            event.preventDefault();
            run(dialog, submitButton, async () => {
                const password = form.elements.namedItem("password").value;
                const options = await post(optionsUrl, csrfToken, { password });
                const credential = await createCredential(options);
                return post(verifyUrl, csrfToken, {
                    credential: credentialToJSON(credential),
                    name: form.elements.namedItem("name").value,
                });
            });
        });
    };

    const login = document.querySelector("[data-passkey-login]");
    const dialog = document.querySelector("[data-passkey-dialog]");
    if (window.PublicKeyCredential) {
        if (login) {
            setUpLogin(login);
        }
        if (dialog) {
            setUpRegistration(dialog);
        }
    } else if (dialog) {
        document.querySelector("[data-passkey-unsupported]").classList.remove("hidden");
        document.querySelector("[data-passkey-add]").disabled = true;
    }
})();
