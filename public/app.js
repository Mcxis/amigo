/* =====================================================
   AMIGO FRONTEND APP
===================================================== */


/* =====================================================
   API
===================================================== */

const API = "/api";
const ERROR_MESSAGES = {
    "AMIGO-AUTH-400": "Please enter your email/phone and password.",
    "AMIGO-AUTH-401": "The email/phone or password is incorrect.",
    "AMIGO-AUTH-500": "We could not complete sign in right now.",
    "AMIGO-REG-400": "Please complete all required registration fields.",
    "AMIGO-REG-409": "An account with that email or phone already exists.",
    "AMIGO-REG-500": "We could not create your account right now."
};

function errorText(data, fallbackCode = "AMIGO-SYS-500", fallbackMessage = "Something went wrong.") {
    const code = data && (data.errorCode || data.code) ? (data.errorCode || data.code) : fallbackCode;
    const message = data && data.error ? data.error : (ERROR_MESSAGES[code] || fallbackMessage);
    return `${message} Error code: ${code}`;
}

function showAuthError(message) {
    const el = document.getElementById("authMessage");
    if (!el) return;
    el.textContent = message;
    el.className = "message error show";
}



/* =====================================================
   TOKEN
===================================================== */

function getToken() {

    return localStorage.getItem("amigo_token");

}


function setToken(token) {

    localStorage.setItem(
        "amigo_token",
        token
    );

}


function clearSession() {

    localStorage.removeItem("amigo_token");

    localStorage.removeItem(
        "amigo_user"
    );

}


/* =====================================================
   AUTH CHECK
===================================================== */

function requireLogin() {

    const token = getToken();

    if (!token) {

        window.location.href = "auth.html";

        return false;

    }

    return true;

}


/* =====================================================
   LOGOUT
===================================================== */

function logout() {

    clearSession();

    window.location.href = "auth.html";

}


/* =====================================================
   SHOW LOGIN / REGISTER
===================================================== */

function showRegister() {

    const loginBox =
        document.getElementById("loginBox");

    const registerBox =
        document.getElementById("registerBox");

    if (loginBox) {

        loginBox.classList.add("hidden");

    }

    if (registerBox) {

        registerBox.classList.remove("hidden");

    }

}


function showLogin() {

    const loginBox =
        document.getElementById("loginBox");

    const registerBox =
        document.getElementById("registerBox");

    if (registerBox) {

        registerBox.classList.add("hidden");

    }

    if (loginBox) {

        loginBox.classList.remove("hidden");

    }

}


/* =====================================================
   LOGIN
===================================================== */

async function login() {
    const button = document.getElementById("loginButton");
    const identifierEl = document.getElementById("loginIdentifier");
    const passwordEl = document.getElementById("loginPassword");
    if (!identifierEl || !passwordEl) return;

    const identifier = identifierEl.value.trim();
    const password = passwordEl.value;
    showAuthError("");

    if (!identifier) {
        showAuthError("Please enter your email or phone. Error code: AMIGO-AUTH-001");
        identifierEl.focus(); return;
    }
    if (!password) {
        showAuthError("Please enter your password. Error code: AMIGO-AUTH-002");
        passwordEl.focus(); return;
    }

    if (button) {
        button.disabled = true;
        button.innerHTML = '<span class="loader"></span>Signing in…';
    }

    try {
        const response = await fetch(`${API}/auth/login`, {
            method: "POST",
            headers: {"Content-Type":"application/json"},
            body: JSON.stringify({identifier, password})
        });
        const data = await response.json().catch(() => ({}));

        if (!response.ok) {
            showAuthError(errorText(data, response.status === 401 ? "AMIGO-AUTH-401" : "AMIGO-AUTH-500", "Login failed."));
            return;
        }

        setToken(data.token);
        if (data.user) localStorage.setItem("amigo_user", JSON.stringify(data.user));
        window.location.href = "home.html";
    } catch (error) {
        console.error(error);
        showAuthError("We could not connect to the server. Error code: AMIGO-AUTH-503");
    } finally {
        if (button) {
            button.disabled = false;
            button.textContent = "Log in";
        }
    }
}


/* =====================================================
   REGISTER
===================================================== */

async function register() {
    const button = document.getElementById("registerButton");
    const fullNameEl = document.getElementById("registerName");
    const emailEl = document.getElementById("registerEmail");
    const phoneEl = document.getElementById("registerPhone");
    const passwordEl = document.getElementById("registerPassword");

    const fullName = fullNameEl.value.trim();
    const email = emailEl.value.trim();
    const phone = phoneEl.value.trim();
    const password = passwordEl.value;
    showAuthError("");

    if (!fullName) { showAuthError("Please enter your full name. Error code: AMIGO-REG-001"); fullNameEl.focus(); return; }
    if (!email) { showAuthError("Please enter your email address. Error code: AMIGO-REG-002"); emailEl.focus(); return; }
    if (!phone) { showAuthError("Please enter your phone number. Error code: AMIGO-REG-003"); phoneEl.focus(); return; }
    if (!password) { showAuthError("Please enter a password. Error code: AMIGO-REG-004"); passwordEl.focus(); return; }
    if (password.length < 8) { showAuthError("Password must be at least 8 characters. Error code: AMIGO-REG-005"); passwordEl.focus(); return; }

    if (button) {
        button.disabled = true;
        button.innerHTML = '<span class="loader"></span>Creating account…';
    }

    try {
        const response = await fetch(`${API}/auth/register`, {
            method:"POST",
            headers:{"Content-Type":"application/json"},
            body:JSON.stringify({fullName,email,phone,password})
        });
        const data = await response.json().catch(() => ({}));

        if (!response.ok) {
            showAuthError(errorText(data, response.status === 409 ? "AMIGO-REG-409" : "AMIGO-REG-500", "Registration failed."));
            return;
        }

        setToken(data.token);
        if (data.user) localStorage.setItem("amigo_user", JSON.stringify(data.user));
        window.location.href = "home.html";
    } catch (error) {
        console.error(error);
        showAuthError("We could not connect to the server. Error code: AMIGO-REG-503");
    } finally {
        if (button) {
            button.disabled = false;
            button.textContent = "Create account";
        }
    }
}


/* =====================================================
   LOAD CURRENT USER
===================================================== */

async function loadCurrentUser() {

    const token = getToken();

    if (!token) {

        return null;

    }


    try {

        const response =
            await fetch(
                `${API}/me`,
                {

                    headers: {

                        "Authorization":
                            `Bearer ${token}`

                    }

                }
            );


        if (
            response.status === 401
        ) {

            clearSession();

            window.location.href =
                "index.html";

            return null;

        }


        const data =
            await response.json();


        if (!response.ok) {

            return null;

        }


        if (data.user) {

            localStorage.setItem(
                "amigo_user",
                JSON.stringify(data.user)
            );

        }


        return data.user;

    }

    catch (error) {

        console.error(error);

        return null;

    }

}


/* =====================================================
   DISPLAY USER INFORMATION
===================================================== */

async function displayUser() {

    const user =
        await loadCurrentUser();


    if (!user) {

        return;

    }


    const nameElements =
        document.querySelectorAll(
            "[data-user-name]"
        );


    nameElements.forEach(
        element => {

            element.textContent =
                user.full_name ||
                user.name ||
                "User";

        }
    );


    const emailElements =
        document.querySelectorAll(
            "[data-user-email]"
        );


    emailElements.forEach(
        element => {

            element.textContent =
                user.email || "";

        }
    );


    const phoneElements =
        document.querySelectorAll(
            "[data-user-phone]"
        );


    phoneElements.forEach(
        element => {

            element.textContent =
                user.phone || "";

        }
    );

}


/* =====================================================
   PROTECT PAGE
===================================================== */

document.addEventListener(
    "DOMContentLoaded",
    () => {

        const protectedPage =
            document.body.dataset.protected;


        if (
            protectedPage === "true"
        ) {

            if (!requireLogin()) {

                return;

            }


            displayUser();

        }

    }
);