/* =====================================================
   AMIGO FRONTEND APP
===================================================== */


/* =====================================================
   API
===================================================== */

const API = "/api";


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

        window.location.href = "index.html";

        return false;

    }

    return true;

}


/* =====================================================
   LOGOUT
===================================================== */

function logout() {

    clearSession();

    window.location.href = "index.html";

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

    const identifier =
        document
            .getElementById("loginIdentifier")
            .value
            .trim();

    const password =
        document
            .getElementById("loginPassword")
            .value;

    const message =
        document.getElementById("authMessage");


    message.textContent = "";


    if (!identifier || !password) {

        message.textContent =
            "Enter your login details.";

        return;

    }


    try {

        const response =
            await fetch(
                `${API}/auth/login`,
                {

                    method: "POST",

                    headers: {
                        "Content-Type":
                            "application/json"
                    },

                    body:
                        JSON.stringify({
                            identifier,
                            password
                        })

                }
            );


        const data =
            await response.json();


        if (!response.ok) {

            message.textContent =
                data.error ||
                "Login failed.";

            return;

        }


        setToken(data.token);


        if (data.user) {

            localStorage.setItem(
                "amigo_user",
                JSON.stringify(data.user)
            );

        }


        window.location.href =
            "home.html";

    }

    catch (error) {

        console.error(error);

        message.textContent =
            "Unable to connect to server.";

    }

}


/* =====================================================
   REGISTER
===================================================== */

async function register() {

    const fullName =
        document
            .getElementById("registerName")
            .value
            .trim();

    const email =
        document
            .getElementById("registerEmail")
            .value
            .trim();

    const phone =
        document
            .getElementById("registerPhone")
            .value
            .trim();

    const password =
        document
            .getElementById("registerPassword")
            .value;


    const message =
        document.getElementById("authMessage");


    message.textContent = "";


    if (
        !fullName ||
        !email ||
        !phone ||
        !password
    ) {

        message.textContent =
            "Complete all fields.";

        return;

    }


    try {

        const response =
            await fetch(
                `${API}/auth/register`,
                {

                    method: "POST",

                    headers: {
                        "Content-Type":
                            "application/json"
                    },

                    body:
                        JSON.stringify({

                            fullName,
                            email,
                            phone,
                            password

                        })

                }
            );


        const data =
            await response.json();


        if (!response.ok) {

            message.textContent =
                data.error ||
                "Registration failed.";

            return;

        }


        setToken(data.token);


        if (data.user) {

            localStorage.setItem(
                "amigo_user",
                JSON.stringify(data.user)
            );

        }


        window.location.href =
            "home.html";

    }

    catch (error) {

        console.error(error);

        message.textContent =
            "Unable to connect to server.";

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