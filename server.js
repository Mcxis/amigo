require("dotenv").config();

const express = require("express");
const path = require("path");
const crypto = require("crypto");
const fs = require("fs");
const bcrypt = require("bcrypt");
const jwt = require("jsonwebtoken");
const Database = require("better-sqlite3");
const helmet = require("helmet");
const rateLimit = require("express-rate-limit");


/* =====================================================
   CONFIG
===================================================== */

const app = express();

const PORT = process.env.PORT || 3000;

const JWT_SECRET = process.env.JWT_SECRET;

const PAYSTACK_SECRET_KEY =
    process.env.PAYSTACK_SECRET_KEY;

const APP_URL =
    process.env.APP_URL ||
    `http://localhost:${PORT}`;


if (!JWT_SECRET) {

    console.error("Missing JWT_SECRET in .env");
    process.exit(1);

}

if (!PAYSTACK_SECRET_KEY) {

    console.error("Missing PAYSTACK_SECRET_KEY in .env");
    process.exit(1);

}

if (!process.env.ADMIN_EMAIL || !process.env.ADMIN_PASSWORD) {

    console.error("Missing ADMIN_EMAIL or ADMIN_PASSWORD in environment.");
    process.exit(1);

}


/* =====================================================
   DATABASE
===================================================== */

const dataDirectory =
    path.join(__dirname, "data");


if (!fs.existsSync(dataDirectory)) {

    fs.mkdirSync(
        dataDirectory,
        {
            recursive: true
        }
    );

}


const db =
    new Database(
        path.join(
            dataDirectory,
            "amigo.db"
        )
    );


db.pragma("journal_mode = WAL");


/* =====================================================
   DATABASE TABLES
===================================================== */

db.exec(`

CREATE TABLE IF NOT EXISTS users (

    id INTEGER PRIMARY KEY AUTOINCREMENT,

    full_name TEXT NOT NULL,

    email TEXT NOT NULL UNIQUE,

    phone TEXT NOT NULL UNIQUE,

    password_hash TEXT NOT NULL,

    created_at TEXT NOT NULL

);


CREATE TABLE IF NOT EXISTS loan_applications (

    id INTEGER PRIMARY KEY AUTOINCREMENT,

    user_id INTEGER NOT NULL,

    loan_type TEXT NOT NULL,

    requested_amount INTEGER NOT NULL,

    preapproved_amount INTEGER NOT NULL,

    monthly_income INTEGER NOT NULL,

    marital_status TEXT NOT NULL,

    children TEXT NOT NULL,

    purpose TEXT NOT NULL,

    full_name TEXT NOT NULL,

    dob TEXT NOT NULL,

    phone TEXT NOT NULL,

    bvn TEXT,

    nin TEXT,

    bank_name TEXT,

    account_number TEXT,

    account_name TEXT,

    payment_reference TEXT UNIQUE,

    payment_status TEXT NOT NULL DEFAULT 'unpaid',

    status TEXT NOT NULL DEFAULT 'draft',

    created_at TEXT NOT NULL,

    updated_at TEXT NOT NULL,

    FOREIGN KEY(user_id)
        REFERENCES users(id)

);


CREATE TABLE IF NOT EXISTS payment_events (

    id INTEGER PRIMARY KEY AUTOINCREMENT,

    reference TEXT NOT NULL UNIQUE,

    application_id INTEGER NOT NULL,

    amount INTEGER NOT NULL,

    currency TEXT NOT NULL,

    status TEXT NOT NULL,

    raw_event TEXT,

    created_at TEXT NOT NULL,

    FOREIGN KEY(application_id)
        REFERENCES loan_applications(id)

);

`);

/* =====================================================
   LOAN TERM / INTEREST MIGRATION
===================================================== */

try {
    const columns = db.prepare("PRAGMA table_info(loan_applications)").all();
    const names = new Set(columns.map(column => column.name));

    if (!names.has("term_months")) {
        db.exec("ALTER TABLE loan_applications ADD COLUMN term_months INTEGER NOT NULL DEFAULT 1");
    }

    if (!names.has("interest_rate")) {
        db.exec("ALTER TABLE loan_applications ADD COLUMN interest_rate REAL NOT NULL DEFAULT 4");
    }

    if (!names.has("rejection_reason")) {
        db.exec("ALTER TABLE loan_applications ADD COLUMN rejection_reason TEXT");
    }
}
catch (error) {
    console.error("Loan schema migration error:", error);
    process.exit(1);
}

const MONTHLY_INTEREST_RATE = 0.04;
const ALLOWED_LOAN_TERMS = [1, 2];

function calculateLoanTerms(amount, months) {
    const interest = Math.round(amount * MONTHLY_INTEREST_RATE * months);
    return {
        interest,
        totalRepayment: amount + interest
    };
}

/* =====================================================
   SECURITY
===================================================== */

app.disable("x-powered-by");


app.use(
    helmet({
        contentSecurityPolicy: false
    })
);


/*
   JSON parser.

   The Paystack webhook is handled separately
   with express.raw() below.
*/

app.use(
    express.json({
        limit: "100kb",
        verify: (req, res, buf) => {
            if (req.originalUrl === "/api/paystack/webhook") {
                req.rawBody = Buffer.from(buf);
            }
        }
    })
);


/* =====================================================
   RATE LIMITERS
===================================================== */

const authLimiter =
    rateLimit({

        windowMs:
            15 * 60 * 1000,

        limit: 20,

        standardHeaders: true,

        legacyHeaders: false,

        message: {
            error:
                "Too many attempts. Please try again later."
        }

    });


const paymentLimiter =
    rateLimit({

        windowMs:
            15 * 60 * 1000,

        limit: 30,

        standardHeaders: true,

        legacyHeaders: false,

        message: {
            error:
                "Too many payment requests."
        }

    });

/* =====================================================
   ADMIN SYSTEM
===================================================== */

/*
   Development admin credentials.

   IMPORTANT:
   Change these before putting the application
   into production.

   ADMIN_EMAIL and ADMIN_PASSWORD should eventually
   be stored in your .env file.
*/

const ADMIN_EMAIL = process.env.ADMIN_EMAIL;

const ADMIN_PASSWORD = process.env.ADMIN_PASSWORD;


/* =====================================================
   ADMIN TOKEN
===================================================== */

function createAdminToken() {

    return jwt.sign(

        {
            admin: true
        },

        JWT_SECRET,

        {
            expiresIn: "4h"
        }

    );

}


/* =====================================================
   ADMIN AUTHENTICATION
===================================================== */

function authenticateAdmin(
    req,
    res,
    next
) {

    const header =
        req.headers.authorization || "";


    if (
        !header.startsWith("Bearer ")
    ) {

        return res.status(401).json({

            error:
                "Admin authentication required."

        });

    }


    const token =
        header.slice(7);


    try {

        const decoded =
            jwt.verify(
                token,
                JWT_SECRET
            );


        if (
            decoded.admin !== true
        ) {

            return res.status(403).json({

                error:
                    "Admin access required."

            });

        }


        req.isAdmin = true;

        next();

    }

    catch {

        return res.status(401).json({

            error:
                "Invalid or expired admin session."

        });

    }

}


/* =====================================================
   ADMIN LOGIN
===================================================== */

app.post(
    "/api/admin/login",
    authLimiter,
    (req, res) => {

        try {

            const email =
                clean(
                    req.body.email
                ).toLowerCase();

            const password =
                String(
                    req.body.password || ""
                );


            if (
                !email ||
                !password
            ) {

                return res.status(400).json({

                    error:
                        "Email and password are required."

                });

            }

            if (
                email !==
                ADMIN_EMAIL.toLowerCase() ||
                password !==
                ADMIN_PASSWORD
            ) {

                return res.status(401).json({

                    error:
                        "Invalid admin credentials."

                });

            }


            const token =
                createAdminToken();


            return res.json({

                message:
                    "Admin login successful.",

                token

            });

        }

        catch (error) {

            console.error(
                "Admin login error:",
                error
            );


            return res.status(500).json({

                error:
                    "Admin login failed."

            });

        }

    }
);


/* =====================================================
   ADMIN DASHBOARD
===================================================== */

app.get(
    "/api/admin/dashboard",
    authenticateAdmin,
    (req, res) => {

        try {

            const users =
                db.prepare(`

                    SELECT COUNT(*) AS count

                    FROM users

                `).get().count;


            const applications =
                db.prepare(`

                    SELECT COUNT(*) AS count

                    FROM loan_applications

                `).get().count;


            const underReview =
                db.prepare(`

                    SELECT COUNT(*) AS count

                    FROM loan_applications

                    WHERE status = 'under_review'

                `).get().count;


            const approved =
                db.prepare(`

                    SELECT COUNT(*) AS count

                    FROM loan_applications

                    WHERE status = 'approved'

                `).get().count;


            const rejected =
                db.prepare(`

                    SELECT COUNT(*) AS count

                    FROM loan_applications

                    WHERE status = 'rejected'

                `).get().count;


            const successfulPayments =
                db.prepare(`

                    SELECT COUNT(*) AS count

                    FROM payment_events

                    WHERE status = 'success'

                `).get().count;


            const paymentTotal =
                db.prepare(`

                    SELECT
                        COALESCE(
                            SUM(amount),
                            0
                        ) AS total

                    FROM payment_events

                    WHERE status = 'success'

                `).get().total;


            return res.json({

                users,

                applications,

                underReview,

                approved,

                rejected,

                successfulPayments,

                paymentTotal,

                currency:
                    "NGN"

            });

        }

        catch (error) {

            console.error(
                "Admin dashboard error:",
                error
            );


            return res.status(500).json({

                error:
                    "Unable to load dashboard."

            });

        }

    }
);


/* =====================================================
   ADMIN LOANS
===================================================== */

app.get(
    "/api/admin/loans",
    authenticateAdmin,
    (req, res) => {

        try {

            const loans =
                db.prepare(`

                    SELECT

                        l.id,

                        l.loan_type,

                        l.requested_amount,

                        l.preapproved_amount,

                        l.monthly_income,

                        l.full_name,

                        l.phone,

                        l.payment_status,

                        l.status,

                        l.created_at,

                        l.updated_at,

                        u.email

                    FROM loan_applications l

                    JOIN users u
                    ON u.id = l.user_id

                    ORDER BY
                        l.id DESC

                `).all();


            return res.json({

                applications:
                    loans

            });

        }

        catch (error) {

            console.error(
                "Admin loans error:",
                error
            );


            return res.status(500).json({

                error:
                    "Unable to load loan applications."

            });

        }

    }
);


/* =====================================================
   ADMIN SINGLE LOAN
===================================================== */

app.get(
    "/api/admin/loans/:id",
    authenticateAdmin,
    (req, res) => {

        try {

            const id =
                Number(
                    req.params.id
                );


            if (
                !Number.isInteger(id)
            ) {

                return res.status(400).json({

                    error:
                        "Invalid application ID."

                });

            }


            const application =
                db.prepare(`

                    SELECT

                        l.id,
                        l.loan_type,
                        l.requested_amount,
                        l.preapproved_amount,
                        l.monthly_income,
                        l.marital_status,
                        l.children,
                        l.purpose,
                        l.full_name,
                        l.dob,
                        l.phone,

                        l.bvn,
                        l.nin,

                        l.bank_name,
                        l.account_number,
                        l.account_name,

                        l.payment_reference,
                        l.payment_status,

                        l.status,
                        l.rejection_reason,
                        l.created_at,
                        l.updated_at,

                        u.email

                    FROM loan_applications l

                    JOIN users u
                    ON u.id = l.user_id

                    WHERE l.id = ?

                `).get(id);


            if (!application) {

                return res.status(404).json({

                    error:
                        "Application not found.",
                    errorCode:
                        "AMIGO-BANK-404"

                });

            }


            /*
              Mask sensitive information.
            */

            const masked =
                {

                    ...application,

                    bvn:
                        application.bvn
                            ? "********" +
                              application.bvn.slice(-3)
                            : null,

                    nin:
                        application.nin
                            ? "********" +
                              application.nin.slice(-3)
                            : null,

                    account_number:
                        application.account_number
                            ? "******" +
                              application.account_number.slice(-4)
                            : null

                };


            return res.json({

                application:
                    masked

            });

        }

        catch (error) {

            console.error(
                "Admin loan error:",
                error
            );


            return res.status(500).json({

                error:
                    "Unable to load application."

            });

        }

    }
);


/* =====================================================
   ADMIN UPDATE LOAN STATUS
===================================================== */

app.patch(
    "/api/admin/loans/:id/status",
    authenticateAdmin,
    (req, res) => {

        try {

            const id =
                Number(
                    req.params.id
                );


            const status =
                clean(
                    req.body.status
                );

            const rejectionReason =
                clean(req.body.rejection_reason || "");


            const allowedStatuses = [

                "draft",

                "under_review",

                "approved",

                "rejected"

            ];


            if (
                !Number.isInteger(id)
            ) {

                return res.status(400).json({

                    error:
                        "Invalid application ID."

                });

            }


            if (
                !allowedStatuses.includes(
                    status
                )
            ) {

                return res.status(400).json({

                    error:
                        "Invalid application status.",
                    errorCode:
                        "AMIGO-ADM-STATUS-400"

                });

            }

            if (status === "rejected" && !rejectionReason) {
                return res.status(400).json({
                    error: "A rejection reason is required.",
                    errorCode: "AMIGO-ADM-REJECT-001"
                });
            }

            const existing = db.prepare(`
                SELECT status, payment_status
                FROM loan_applications
                WHERE id = ?
            `).get(id);

            if (!existing) {
                return res.status(404).json({
                    error: "Application not found.",
                    errorCode: "AMIGO-ADM-STATUS-404"
                });
            }

            if (status === "approved" && existing.payment_status !== "paid") {
                return res.status(402).json({
                    error: "Verification payment has not been confirmed yet.",
                    errorCode: "AMIGO-ADM-APPROVE-402",
                    paymentStatus: existing.payment_status || "pending"
                });
            }

            const result =
                db.prepare(`

                    UPDATE loan_applications

                    SET
                        status = ?,
                        rejection_reason = ?,
                        updated_at = ?

                    WHERE id = ?

                `).run(

                    status,
                    status === "rejected" ? rejectionReason : null,
                    now(),

                    id

                );


            if (
                result.changes === 0
            ) {

                return res.status(404).json({

                    error:
                        "Application not found."

                });

            }


            return res.json({

                message:
                    "Application status updated.",

                applicationId:
                    id,

                status,

                rejectionReason:
                    status === "rejected" ? rejectionReason : null

            });

        }

        catch (error) {

            console.error(
                "Admin status error:",
                error
            );


            return res.status(500).json({

                error:
                    "Unable to update application."

            });

        }

    }
);


/* =====================================================
   ADMIN PAYMENTS
===================================================== */

app.get(
    "/api/admin/payments",
    authenticateAdmin,
    (req, res) => {

        try {

            const payments =
                db.prepare(`

                    SELECT

                        p.id,

                        p.reference,

                        p.application_id,

                        p.amount,

                        p.currency,

                        p.status,

                        p.created_at,

                        l.full_name,

                        l.loan_type

                    FROM payment_events p

                    LEFT JOIN loan_applications l

                    ON l.id =
                       p.application_id

                    ORDER BY
                        p.id DESC

                `).all();


            const total =
                db.prepare(`

                    SELECT

                        COALESCE(
                            SUM(amount),
                            0
                        ) AS total

                    FROM payment_events

                    WHERE status = 'success'

                `).get().total;


            return res.json({

                payments,

                total,

                currency:
                    "NGN"

            });

        }

        catch (error) {

            console.error(
                "Admin payments error:",
                error
            );


            return res.status(500).json({

                error:
                    "Unable to load payments."

            });

        }

    }
);


/* =====================================================
   ADMIN USERS
===================================================== */

app.get(
    "/api/admin/users",
    authenticateAdmin,
    (req, res) => {

        try {

            const users =
                db.prepare(`

                    SELECT

                        u.id,

                        u.full_name,

                        u.email,

                        u.phone,

                        u.created_at,

                        COUNT(l.id)
                        AS loan_count

                    FROM users u

                    LEFT JOIN loan_applications l

                    ON l.user_id = u.id

                    GROUP BY u.id

                    ORDER BY
                        u.id DESC

                `).all();


            return res.json({

                users

            });

        }

        catch (error) {

            console.error(
                "Admin users error:",
                error
            );


            return res.status(500).json({

                error:
                    "Unable to load users."

            });

        }

    }
);

/* =====================================================
   HELPERS
===================================================== */

function now() {

    return new Date().toISOString();

}


function clean(value) {

    if (
        typeof value !== "string"
    ) {

        return "";

    }

    return value.trim();

}


function validEmail(email) {

    return /^[^\s@]+@[^\s@]+\.[^\s@]+$/
        .test(email);

}


function validPhone(phone) {

    return /^[0-9+()\-\s]{7,20}$/
        .test(phone);

}


function validAmount(value) {

    const amount =
        Number(value);

    return (
        Number.isSafeInteger(amount) &&
        amount > 0
    );

}


function createToken(user) {

    return jwt.sign(

        {
            userId: user.id
        },

        JWT_SECRET,

        {
            expiresIn: "2h"
        }

    );

}


/* =====================================================
   AUTHENTICATION
===================================================== */

function authenticate(
    req,
    res,
    next
) {

    const header =
        req.headers.authorization || "";


    if (
        !header.startsWith("Bearer ")
    ) {

        return res.status(401).json({

            error:
                "Authentication required."

        });

    }


    const token =
        header.slice(7);


    try {

        const decoded =
            jwt.verify(
                token,
                JWT_SECRET
            );


        req.userId =
            decoded.userId;


        next();

    }

    catch (error) {

        return res.status(401).json({

            error:
                "Invalid or expired session."

        });

    }

}


/* =====================================================
   PAYSTACK REQUEST
===================================================== */

async function paystackRequest(
    endpoint,
    options = {}
) {

    const response =
        await fetch(

            `https://api.paystack.co${endpoint}`,

            {

                ...options,

                headers: {

                    "Authorization":
                        `Bearer ${PAYSTACK_SECRET_KEY}`,

                    "Content-Type":
                        "application/json",

                    ...(options.headers || {})

                }

            }

        );


    const data =
        await response.json();


    if (!response.ok) {

        throw new Error(
            data.message ||
            "Paystack request failed."
        );

    }


    return data;

}


/* =====================================================
   HEALTH CHECK
===================================================== */

app.get(
    "/api/health",
    (req, res) => {

        res.json({

            ok: true,

            service:
                "Amigo API",

            time:
                now()

        });

    }
);


/* =====================================================
   REGISTER
===================================================== */

app.post(
    "/api/auth/register",
    authLimiter,
    async (req, res) => {

        try {

            const fullName =
                clean(
                    req.body.fullName
                );

            const email =
                clean(
                    req.body.email
                ).toLowerCase();

            const phone =
                clean(
                    req.body.phone
                );

            const password =
                String(
                    req.body.password || ""
                );


            if (
                !fullName ||
                !email ||
                !phone ||
                !password
            ) {

                return res.status(400).json({

                    error:
                        "All fields are required.",
                    errorCode:
                        "AMIGO-REG-400"

                });

            }


            if (!validEmail(email)) {

                return res.status(400).json({

                    error:
                        "Invalid email address.",
                    errorCode:
                        "AMIGO-REG-401"

                });

            }


            if (!validPhone(phone)) {

                return res.status(400).json({

                    error:
                        "Invalid phone number.",
                    errorCode:
                        "AMIGO-REG-402"

                });

            }


            if (password.length < 8) {

                return res.status(400).json({

                    error:
                        "Password must be at least 8 characters.",
                    errorCode:
                        "AMIGO-REG-403"

                });

            }


            const existing =
                db.prepare(`

                    SELECT id
                    FROM users
                    WHERE email = ?
                    OR phone = ?

                `).get(
                    email,
                    phone
                );


            if (existing) {

                return res.status(409).json({

                    error:
                        "An account with that email or phone already exists.",
                    errorCode:
                        "AMIGO-REG-409"

                });

            }


            const passwordHash =
                await bcrypt.hash(
                    password,
                    12
                );


            const result =
                db.prepare(`

                    INSERT INTO users
                    (
                        full_name,
                        email,
                        phone,
                        password_hash,
                        created_at
                    )

                    VALUES (?, ?, ?, ?, ?)

                `).run(

                    fullName,
                    email,
                    phone,
                    passwordHash,
                    now()

                );


            const user = {

                id:
                    result.lastInsertRowid,

                full_name:
                    fullName,

                email,

                phone

            };


            const token =
                createToken(user);


            res.status(201).json({

                message:
                    "Account created successfully.",

                token,

                user: {

                    id:
                        user.id,

                    name:
                        user.full_name,

                    email:
                        user.email,

                    phone:
                        user.phone

                }

            });

        }

        catch (error) {

            console.error(error);

            res.status(500).json({

                error:
                    "Unable to create account."

            });

        }

    }
);


/* =====================================================
   LOGIN
===================================================== */

app.post(
    "/api/auth/login",
    authLimiter,
    async (req, res) => {

        try {

            const identifier =
                clean(
                    req.body.identifier
                )
                .toLowerCase();

            const password =
                String(
                    req.body.password || ""
                );


            if (
                !identifier ||
                !password
            ) {

                return res.status(400).json({

                    error:
                        "Phone/email and password are required.",
                    errorCode:
                        "AMIGO-AUTH-400"

                });

            }


            const user =
                db.prepare(`

                    SELECT *
                    FROM users

                    WHERE email = ?
                    OR phone = ?

                `).get(

                    identifier,
                    identifier

                );


            if (!user) {

                return res.status(401).json({

                    error:
                        "Invalid login details.",
                    errorCode:
                        "AMIGO-AUTH-401"

                });

            }


            const valid =
                await bcrypt.compare(

                    password,

                    user.password_hash

                );


            if (!valid) {

                return res.status(401).json({

                    error:
                        "Invalid login details.",
                    errorCode:
                        "AMIGO-AUTH-401"

                });

            }


            const token =
                createToken(user);


            res.json({

                message:
                    "Login successful.",

                token,

                user: {

                    id:
                        user.id,

                    name:
                        user.full_name,

                    email:
                        user.email,

                    phone:
                        user.phone

                }

            });

        }

        catch (error) {

            console.error(error);

            res.status(500).json({

                error:
                    "Login failed.",
                errorCode:
                    "AMIGO-AUTH-500"

            });

        }

    }
);


/* =====================================================
   CURRENT USER
===================================================== */

app.get(
    "/api/me",
    authenticate,
    (req, res) => {

        try {

            const user =
                db.prepare(`

                    SELECT
                        id,
                        full_name,
                        email,
                        phone,
                        created_at

                    FROM users

                    WHERE id = ?

                `).get(
                    req.userId
                );


            if (!user) {

                return res.status(404).json({

                    error:
                        "User not found."

                });

            }


            res.json({

                user

            });

        }

        catch (error) {

            console.error(error);

            res.status(500).json({

                error:
                    "Unable to load user."

            });

        }

    }
);


/* =====================================================
   CREATE LOAN APPLICATION
===================================================== */

app.post(
    "/api/loans",
    authenticate,
    (req, res) => {

        try {

            const loanType =
                clean(
                    req.body.loanType
                );

            const fullName =
                clean(
                    req.body.fullName
                );

            const dob =
                clean(
                    req.body.dob
                );

            const phone =
                clean(
                    req.body.phone
                );

            const bvn =
                clean(
                    req.body.bvn
                );

            const nin =
                clean(
                    req.body.nin
                );

            const requestedAmount =
                Number(
                    req.body.requestedAmount
                );

            const monthlyIncome =
                Number(
                    req.body.monthlyIncome
                );

            const termMonths =
                Number(
                    req.body.termMonths
                );

            const maritalStatus =
                clean(
                    req.body.maritalStatus
                );

            const children =
                clean(
                    req.body.children
                );

            const purpose =
                clean(
                    req.body.purpose
                );


            if (
                ![
                    "Personal Loan",
                    "Business Loan"
                ].includes(loanType)
            ) {

                return res.status(400).json({

                    error:
                        "Invalid loan type.",
                    errorCode:
                        "AMIGO-APP-400"

                });

            }


            if (
                !fullName ||
                !dob ||
                !phone ||
                !maritalStatus ||
                !children ||
                !purpose
            ) {

                return res.status(400).json({

                    error:
                        "Required information is missing.",
                    errorCode:
                        "AMIGO-APP-401"

                });

            }


            if (!/^\d{11}$/.test(bvn)) {
                return res.status(400).json({
                    error: "BVN is required and must contain exactly 11 digits.",
                    errorCode: "AMIGO-VAL-IDENTITY-001"
                });
            }

            if (!/^\d{11}$/.test(nin)) {
                return res.status(400).json({
                    error: "NIN is required and must contain exactly 11 digits.",
                    errorCode: "AMIGO-VAL-IDENTITY-002"
                });
            }

            if (
                !validAmount(
                    requestedAmount
                )
            ) {

                return res.status(400).json({

                    error:
                        "Invalid requested amount.",
                    errorCode:
                        "AMIGO-APP-402"

                });

            }


            if (
                !Number.isSafeInteger(
                    monthlyIncome
                ) ||
                monthlyIncome < 0
            ) {

                return res.status(400).json({

                    error:
                        "Invalid monthly income.",
                    errorCode:
                        "AMIGO-APP-403"

                });

            }

            if (!ALLOWED_LOAN_TERMS.includes(termMonths)) {
                return res.status(400).json({
                    error: "Loan term must be 1 or 2 months.",
                    errorCode: "AMIGO-APP-404"
                });
            }


            /*
              Interest is calculated server-side at 4% per month.
            */

            const loanTerms =
                calculateLoanTerms(
                    requestedAmount,
                    termMonths
                );

            const preApprovedAmount =
                Math.floor(
                    requestedAmount * 0.50
                );

            const result =
                db.prepare(`

                    INSERT INTO loan_applications
                    (
                        user_id,
                        loan_type,
                        requested_amount,
                        preapproved_amount,
                        monthly_income,
                        term_months,
                        interest_rate,
                        marital_status,
                        children,
                        purpose,
                        full_name,
                        dob,
                        phone,
                        bvn,
                        nin,
                        created_at,
                        updated_at
                    )

                    VALUES
                    (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)

                `).run(

                    req.userId,

                    loanType,

                    requestedAmount,

                    preApprovedAmount,

                    monthlyIncome,

                    termMonths,

                    4,

                    maritalStatus,

                    children,

                    purpose,

                    fullName,

                    dob,

                    phone,

                    bvn || null,

                    nin || null,

                    now(),

                    now()

                );


            res.status(201).json({

                applicationId:
                    result.lastInsertRowid,

                preApprovedAmount,

                termMonths,

                interestRate:
                    4,

                interest:
                    loanTerms.interest,

                totalRepayment:
                    loanTerms.totalRepayment,

                status:
                    "draft"

            });

        }

        catch (error) {

            console.error(error);

            res.status(500).json({

                error:
                    "Unable to create loan application.",
                errorCode:
                    "AMIGO-APP-500"

            });

        }

    }
);


/* =====================================================
   ADD BANK DETAILS
===================================================== */

app.post(
    "/api/loans/:id/bank",
    authenticate,
    (req, res) => {

        try {

            const applicationId =
                Number(
                    req.params.id
                );

            const bankName =
                clean(
                    req.body.bankName
                );

            const accountNumber =
                clean(
                    req.body.accountNumber
                );

            const accountName =
                clean(
                    req.body.accountName
                );


            if (
                !Number.isInteger(
                    applicationId
                )
            ) {

                return res.status(400).json({

                    error:
                        "Invalid application.",
                    errorCode:
                        "AMIGO-BANK-400"

                });

            }


            if (
                !bankName ||
                !accountNumber ||
                !accountName
            ) {

                return res.status(400).json({

                    error:
                        "Bank details are required.",
                    errorCode:
                        "AMIGO-BANK-401"

                });

            }


            if (
                !/^\d{10}$/.test(
                    accountNumber
                )
            ) {

                return res.status(400).json({

                    error:
                        "Account number must contain 10 digits.",
                    errorCode:
                        "AMIGO-BANK-402"

                });

            }


            const application =
                db.prepare(`

                    SELECT *

                    FROM loan_applications

                    WHERE id = ?
                    AND user_id = ?

                `).get(

                    applicationId,
                    req.userId

                );


            if (!application) {

                return res.status(404).json({

                    error:
                        "Application not found."

                });

            }


            db.prepare(`

                UPDATE loan_applications

                SET
                    bank_name = ?,
                    account_number = ?,
                    account_name = ?,
                    updated_at = ?

                WHERE id = ?
                AND user_id = ?

            `).run(

                bankName,

                accountNumber,

                accountName,

                now(),

                applicationId,

                req.userId

            );


            res.json({

                message:
                    "Bank details saved.",

                applicationId

            });

        }

        catch (error) {

            console.error(error);

            res.status(500).json({

                error:
                    "Unable to save bank details.",
                errorCode:
                    "AMIGO-BANK-500"

            });

        }

    }
);


/* =====================================================
   INITIALIZE ₦100 PAYMENT
===================================================== */

app.post(
    "/api/loans/:id/payment",
    authenticate,
    paymentLimiter,
    async (req, res) => {

        try {

            const applicationId =
                Number(
                    req.params.id
                );


            const application =
                db.prepare(`

                    SELECT
                        l.*,
                        u.email,
                        u.full_name AS user_name

                    FROM loan_applications l

                    JOIN users u
                    ON u.id = l.user_id

                    WHERE l.id = ?
                    AND l.user_id = ?

                `).get(

                    applicationId,
                    req.userId

                );


            if (!application) {

                return res.status(404).json({

                    error:
                        "Application not found."

                });

            }


            if (
                application.payment_status ===
                "paid"
            ) {

                return res.status(400).json({

                    error:
                        "Verification fee has already been paid.",
                    errorCode:
                        "AMIGO-PAY-409"

                });

            }


            if (
                !application.bank_name ||
                !application.account_number ||
                !application.account_name
            ) {

                return res.status(400).json({

                    error:
                        "Complete your bank details first.",
                    errorCode:
                        "AMIGO-PAY-400"

                });

            }


            /*
              ₦100 = 10,000 kobo.
            */

            const reference =
                `AMIGO_${applicationId}_${Date.now()}_${crypto.randomBytes(4).toString("hex")}`;


            const payment =
                await paystackRequest(

                    "/transaction/initialize",

                    {

                        method:
                            "POST",

                        body:
                            JSON.stringify({

                                email:
                                    application.email,

                                amount:
                                    "10000",

                                currency:
                                    "NGN",

                                reference,

                                callback_url:
                                    `${APP_URL}/payment-complete`,

                                metadata: {

                                    application_id:
                                        String(
                                            applicationId
                                        ),

                                    purpose:
                                        "loan_application_verification"

                                }

                            })

                    }

                );


            db.prepare(`

                UPDATE loan_applications

                SET
                    payment_reference = ?,
                    payment_status = 'pending',
                    updated_at = ?

                WHERE id = ?
                AND user_id = ?

            `).run(

                reference,

                now(),

                applicationId,

                req.userId

            );


            res.json({

                authorizationUrl:
                    payment.data.authorization_url,

                reference,

                applicationId

            });

        }

        catch (error) {

            console.error(error);

            res.status(502).json({

                error:
                    "Unable to initialize payment.",
                errorCode:
                    "AMIGO-PAY-502"

            });

        }

    }
);


/* =====================================================
   VERIFY PAYMENT
===================================================== */

app.get(
    "/api/payments/verify/:reference",
    authenticate,
    async (req, res) => {

        try {

            const reference =
                clean(
                    req.params.reference
                );


            const application =
                db.prepare(`

                    SELECT *

                    FROM loan_applications

                    WHERE payment_reference = ?

                    AND user_id = ?

                `).get(

                    reference,

                    req.userId

                );


            if (!application) {

                return res.status(404).json({

                    error:
                        "Payment/application not found."

                });

            }


            const result =
                await paystackRequest(

                    `/transaction/verify/${encodeURIComponent(reference)}`,

                    {
                        method:
                            "GET"
                    }

                );


            const transaction =
                result.data;


            const successful =
                transaction.status ===
                "success";


            const correctAmount =
                Number(
                    transaction.amount
                ) === 10000;


            const correctCurrency =
                transaction.currency ===
                "NGN";


            const correctReference =
                transaction.reference ===
                reference;


            if (
                successful &&
                correctAmount &&
                correctCurrency &&
                correctReference
            ) {

                db.transaction(() => {

                    db.prepare(`

                        UPDATE loan_applications

                        SET
                            payment_status = 'paid',
                            status = 'under_review',
                            updated_at = ?

                        WHERE id = ?

                        AND user_id = ?
                        AND status NOT IN ('approved', 'rejected')

                    `).run(

                        now(),

                        application.id,

                        req.userId

                    );


                    db.prepare(`

                        INSERT OR IGNORE
                        INTO payment_events
                        (
                            reference,
                            application_id,
                            amount,
                            currency,
                            status,
                            raw_event,
                            created_at
                        )

                        VALUES
                        (?, ?, ?, ?, ?, ?, ?)

                    `).run(

                        reference,

                        application.id,

                        Number(
                            transaction.amount
                        ),

                        transaction.currency,

                        "success",

                        JSON.stringify(
                            transaction
                        ),

                        now()

                    );

                })();


                return res.json({

                    paid:
                        true,

                    status:
                        "under_review",

                    reference

                });

            }


            res.json({

                paid:
                    false,

                status:
                    transaction.status,

                reference

            });

        }

        catch (error) {

            console.error(error);

            res.status(502).json({

                error:
                    "Unable to verify payment."

            });

        }

    }
);


/* =====================================================
   PAYSTACK WEBHOOK
===================================================== */

app.post(
    "/api/paystack/webhook",
    express.raw({
        type: "application/json"
    }),
    (req, res) => {

        try {

            const signature =
                req.headers[
                    "x-paystack-signature"
                ];


            if (!signature) {

                return res.sendStatus(401);

            }


            const rawBody = req.rawBody || req.body;

            const hash =
                crypto
                    .createHmac(
                        "sha512",
                        PAYSTACK_SECRET_KEY
                    )
                    .update(rawBody)
                    .digest("hex");


            const signatureBuffer =
                Buffer.from(
                    signature,
                    "utf8"
                );

            const hashBuffer =
                Buffer.from(
                    hash,
                    "utf8"
                );


            if (
                signatureBuffer.length !==
                hashBuffer.length
            ) {

                return res.sendStatus(401);

            }


            if (
                !crypto.timingSafeEqual(
                    hashBuffer,
                    signatureBuffer
                )
            ) {

                return res.sendStatus(401);

            }


            const event =
                JSON.parse(
                    rawBody.toString("utf8")
                );


            if (
                event.event ===
                "charge.success"
            ) {

                const data =
                    event.data;


                const reference =
                    data.reference;


                const application =
                    db.prepare(`

                        SELECT *

                        FROM loan_applications

                        WHERE payment_reference = ?

                    `).get(
                        reference
                    );


                if (application) {

                    const amountCorrect =
                        Number(
                            data.amount
                        ) === 10000;


                    const currencyCorrect =
                        data.currency ===
                        "NGN";


                    if (
                        amountCorrect &&
                        currencyCorrect
                    ) {

                        db.transaction(() => {

                            db.prepare(`

                                UPDATE loan_applications

                                SET
                                    payment_status = 'paid',
                                    status = 'under_review',
                                    updated_at = ?

                                WHERE id = ?
                                AND status NOT IN ('approved', 'rejected')

                            `).run(

                                now(),

                                application.id

                            );


                            db.prepare(`

                                INSERT OR IGNORE
                                INTO payment_events
                                (
                                    reference,
                                    application_id,
                                    amount,
                                    currency,
                                    status,
                                    raw_event,
                                    created_at
                                )

                                VALUES
                                (?, ?, ?, ?, ?, ?, ?)

                            `).run(

                                reference,

                                application.id,

                                Number(
                                    data.amount
                                ),

                                data.currency,

                                "success",

                                JSON.stringify(
                                    event
                                ),

                                now()

                            );

                        })();

                    }

                }

            }


            return res.sendStatus(200);

        }

        catch (error) {

            console.error(
                "Webhook error:",
                error
            );

            return res.sendStatus(400);

        }

    }
);


/* =====================================================
   GET ONE LOAN
===================================================== */

app.get(
    "/api/loans/:id",
    authenticate,
    (req, res) => {

        try {

            const application =
                db.prepare(`

                    SELECT
                        id,
                        loan_type,
                        requested_amount,
                        preapproved_amount,
                        monthly_income,
                        term_months,
                        interest_rate,
                        marital_status,
                        children,
                        purpose,
                        full_name,
                        dob,
                        phone,
                        bank_name,
                        account_name,
                        payment_status,
                        status,
                        rejection_reason,
                        created_at,
                        updated_at

                    FROM loan_applications

                    WHERE id = ?

                    AND user_id = ?

                `).get(

                    Number(
                        req.params.id
                    ),

                    req.userId

                );


            if (!application) {

                return res.status(404).json({

                    error:
                        "Application not found."

                });

            }


            res.json({

                application

            });

        }

        catch (error) {

            console.error(error);

            res.status(500).json({

                error:
                    "Unable to load application."

            });

        }

    }
);


/* =====================================================
   USER LOANS
===================================================== */

app.get(
    "/api/loans",
    authenticate,
    (req, res) => {

        try {

            const applications =
                db.prepare(`

                    SELECT
                        id,
                        loan_type,
                        requested_amount,
                        preapproved_amount,
                        monthly_income,
                        term_months,
                        interest_rate,
                        payment_status,
                        status,
                        created_at,
                        updated_at

                    FROM loan_applications

                    WHERE user_id = ?

                    ORDER BY id DESC

                `).all(
                    req.userId
                );


            res.json({

                applications

            });

        }

        catch (error) {

            console.error(error);

            res.status(500).json({

                error:
                    "Unable to load loans."

            });

        }

    }
);

/* =====================================================
   ADMIN FRONTEND
===================================================== */

app.use(
    "/admin",
    express.static(
        path.join(
            __dirname,
            "admin"
        )
    )
);
/* =====================================================
   STATIC FRONTEND
===================================================== */

app.use(
    express.static(
        path.join(
            __dirname,
            "public"
        )
    )
);


/* =====================================================
   EXPRESS 5 SAFE FALLBACK
===================================================== */

/*
   IMPORTANT:

   Do NOT use:

       app.get("*", ...)

   because newer Express versions can throw
   a PathError when using that wildcard.

   This middleware handles normal webpage
   requests without interfering with /api/*
   routes.
*/

app.use(
    (req, res, next) => {

        /*
           Never send index.html for an API route.
        */

        if (
            req.path.startsWith("/api/")
        ) {

            return res.status(404).json({

                error:
                    "API route not found."

            });

        }


        /*
           Only return index.html for GET
           requests that expect HTML.
        */

        if (
            req.method === "GET" &&
            req.accepts("html")
        ) {

            return res.sendFile(

                path.join(
                    __dirname,
                    "public",
                    "index.html"
                )

            );

        }


        next();

    }
);


/* =====================================================
   ERROR HANDLER
===================================================== */

app.use(
    (err, req, res, next) => {

        console.error(
            "Server error:",
            err
        );


        if (res.headersSent) {

            return next(err);

        }


        res.status(500).json({

            error:
                "Internal server error."

        });

    }
);


/* =====================================================
   START SERVER
===================================================== */

app.listen(
    PORT,
    () => {

        console.log(
            `Amigo running on ${APP_URL}`
        );

    }
);