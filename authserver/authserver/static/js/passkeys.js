// Passkey (WebAuthn) login and registration. No dependencies and no build step.
(() => {
    "use strict";

    const GENERIC_ERROR = "Something went wrong. Please try again.";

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

    const post = async (url, csrfToken, body) => {
        const response = await fetch(url, {
            method: "POST",
            credentials: "same-origin",
            headers: { "Content-Type": "application/json", "X-CSRFToken": csrfToken },
            body: JSON.stringify(body),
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

    // Runs an action with its button disabled and shows errors in the container's error box.
    const run = async (container, button, action) => {
        const errorBox = container.querySelector("[data-passkey-error]");
        errorBox.classList.add("hidden");
        button.disabled = true;
        try {
            window.location.assign((await action()).redirect);
        } catch (error) {
            button.disabled = false;
            if (error.name === "NotAllowedError" || error.name === "AbortError") {
                // the user cancelled
                return;
            }
            errorBox.textContent = error instanceof PasskeyError ? error.message : GENERIC_ERROR;
            errorBox.classList.remove("hidden");
        }
    };

    const setUpLogin = (container) => {
        const { optionsUrl, verifyUrl, next, csrfToken } = container.dataset;
        const button = container.querySelector("[data-passkey-login-button]");
        button.addEventListener("click", () => run(container, button, async () => {
            const options = await post(optionsUrl, csrfToken, {});
            const credential = await navigator.credentials.get({ publicKey: parseRequestOptions(options) });
            return post(verifyUrl, csrfToken, { credential: credentialToJSON(credential), next });
        }));
        container.classList.remove("hidden");
    };

    const createCredential = async (options) => {
        try {
            return await navigator.credentials.create({ publicKey: parseCreationOptions(options) });
        } catch (error) {
            if (error.name === "InvalidStateError") {
                throw new PasskeyError("This device or password manager already has a passkey for this login.");
            }
            throw error;
        }
    };

    const setUpRegistration = (dialog) => {
        const { optionsUrl, verifyUrl, csrfToken } = dialog.dataset;
        const form = dialog.querySelector("form");
        const submitButton = form.querySelector("button[type=submit]");
        let replaces = null;

        const open = (replacedId, name) => {
            replaces = replacedId;
            form.reset();
            form.elements.namedItem("name").value = name;
            dialog.querySelector("[data-passkey-error]").classList.add("hidden");
            dialog.querySelector("[data-passkey-dialog-title]").textContent = replaces ? "Replace passkey" : "Add passkey";
            dialog.querySelector("[data-passkey-replace-note]").classList.toggle("hidden", !replaces);
            dialog.showModal();
            form.elements.namedItem("password").focus();
        };

        document.querySelector("[data-passkey-add]").addEventListener("click", () => open(null, ""));
        for (const button of document.querySelectorAll("[data-passkey-replace]")) {
            button.addEventListener("click", () => open(Number(button.dataset.passkeyReplace), button.dataset.passkeyName));
        }
        dialog.querySelector("[data-passkey-cancel]").addEventListener("click", () => dialog.close());

        form.addEventListener("submit", (event) => {
            event.preventDefault();
            run(dialog, submitButton, async () => {
                const password = form.elements.namedItem("password").value;
                const options = await post(optionsUrl, csrfToken, { password, replaces });
                const credential = await createCredential(options);
                return post(verifyUrl, csrfToken, {
                    credential: credentialToJSON(credential),
                    name: form.elements.namedItem("name").value,
                });
            });
        });
    };

    for (const form of document.querySelectorAll("form[data-confirm]")) {
        form.addEventListener("submit", (event) => {
            if (!window.confirm(form.dataset.confirm)) {
                event.preventDefault();
            }
        });
    }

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
        for (const button of document.querySelectorAll("[data-passkey-add], [data-passkey-replace]")) {
            button.disabled = true;
        }
    }
})();
