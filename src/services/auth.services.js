// src/services/auth.services.js

import crypto from "node:crypto";
import bcrypt from "bcrypt";

import { pool, redis, env } from "#config";
import { MAIL_PURPOSES, MAIL_SUBJECTS } from "#constants";
import {
    BadRequestError,
    ConflictError,
    ExpiredSessionError,
    ForbiddenError,
    TooManyRequestsError,
    UnauthorizedError,
} from "#errors";
import {
    generateOTP,
    generateRefreshToken,
    hashToken,
    signAccessToken,
} from "#utils";
import { MailService } from "./email.services.js";
import {
    createSecurityNotification,
    logAudit,
    parseUserAgent,
    purgeExpiredDeletedUsers,
} from "./userAudit.helpers.js";

const DEFAULT_DUMMY_HASH =
    "$2b$12$C6UzMDM.H6dfI/f/IKcEeO9u6M6p2r9x8H5v2lY1yP6x8b4p2q1W.";

const MAGIC_LINK_TTL_SEC = 900; // 15 minutes

function getSessionTtls(tenant) {
    const accessTtlSec = Number(
        tenant.auth_config?.session?.access_token_ttl_sec || 900,
    );
    const refreshTtlSec = Number(
        tenant.auth_config?.session?.refresh_token_ttl_sec ||
            env.REFRESH_TTL_SECONDS ||
            604800,
    );
    return { accessTtlSec, refreshTtlSec };
}

function normalizeEmail(email) {
    return String(email || "").trim().toLowerCase();
}

function looksLikeEmail(value) {
    return /^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(String(value || "").trim());
}

function pendingSignupKey(envId, email) {
    return `user:signup:pending:${envId}:${normalizeEmail(email)}`;
}

function signinChallengeKey(envId, challengeId) {
    return `user:signin:challenge:${envId}:${challengeId}`;
}

function passwordlessOtpKey(envId, identifier) {
    return `user:otp:signin:${envId}:${String(identifier).trim().toLowerCase()}`;
}

function magicLinkKey(envId, tokenHash) {
    return `user:magic:${envId}:${tokenHash}`;
}

function resetPasswordKey(envId, email) {
    return `user:reset:otp:${envId}:${normalizeEmail(email)}`;
}

function resendCooldownKey(envId, purpose, target) {
    return `user:otp:cooldown:${envId}:${purpose}:${String(target).trim().toLowerCase()}`;
}

async function enforceCooldown(envId, purpose, target, cooldownSec = 60) {
    const key = resendCooldownKey(envId, purpose, target);
    const ttl = await redis.ttl(key);
    if (ttl > 0) {
        throw new TooManyRequestsError({
            message: `Please wait ${ttl} seconds before requesting another code`,
        });
    }
    await redis.set(key, "1", "EX", cooldownSec);
}

async function assertUsernameAvailable(db, envId, username, ownerUserId = null) {
    const existingUsername = await db.query(
        `SELECT id FROM users
         WHERE env_id = $1 AND lower(username) = lower($2)
         LIMIT 1`,
        [envId, username],
    );
    if (
        existingUsername.rows.length > 0 &&
        existingUsername.rows[0].id !== ownerUserId
    ) {
        throw new ConflictError({ message: "Username is already taken" });
    }

    const reservedUsername = await db.query(
        `SELECT user_id FROM username_history
         WHERE env_id = $1
           AND lower(old_username) = lower($2)
           AND reserved_until > NOW()
         ORDER BY reserved_until DESC
         LIMIT 1`,
        [envId, username],
    );
    if (
        reservedUsername.rows.length > 0 &&
        reservedUsername.rows[0].user_id !== ownerUserId
    ) {
        throw new ConflictError({
            message: "Username is temporarily reserved during its cooldown window",
        });
    }
}

function ensureUserCanAuthenticate(user) {
    if (!user) {
        throw new UnauthorizedError({ message: "Invalid credentials" });
    }

    if (user.account_status === "deleted") {
        if (
            user.deletion_scheduled_for &&
            new Date(user.deletion_scheduled_for) <= new Date()
        ) {
            throw new ForbiddenError({
                message: "The 30-day account deletion grace period has expired.",
            });
        }
        // Allow sign-in within the 30-day grace window solely to cancel deletion
        return;
    }

    if (user.account_status === "pending_verification") {
        throw new ForbiddenError({
            message: "Please verify your email address before signing in",
        });
    }

    if (user.account_status !== "active") {
        throw new ForbiddenError({
            message: `Account is ${user.account_status}`,
        });
    }
}

async function lookupUserByIdentifier(db, envId, identifier) {
    const { rows } = await db.query(
        `SELECT DISTINCT u.id,
                u.application_id,
                u.env_id,
                u.username,
                u.hashed_password,
                u.account_status,
                u.mfa_enabled,
                u.deleted_at,
                u.deletion_scheduled_for,
                up.first_name,
                up.last_name,
                up.display_name,
                up.profile_picture,
                up.contact_number,
                up.contact_number_verified,
                pe.email AS primary_email,
                pe.is_verified AS primary_email_verified
         FROM users u
         LEFT JOIN user_profiles up ON up.user_id = u.id
         JOIN user_emails pe
           ON pe.user_id = u.id AND pe.email_type = 'primary'
         LEFT JOIN user_emails any_e
           ON any_e.user_id = u.id
          AND any_e.email_type IN ('primary', 'secondary')
          AND any_e.is_verified = true
         WHERE u.env_id = $1
           AND (
                lower(u.username) = lower($2)
                OR lower(any_e.email) = lower($2)
                OR (up.contact_number_verified = true AND up.contact_number = $2)
           )
         LIMIT 1`,
        [envId, identifier.trim()],
    );
    return rows[0] || null;
}

async function createUserRecordInTx(
    client,
    {
        tenant,
        email,
        hashedPassword = null,
        username = null,
        firstName = null,
        lastName = null,
        ip = null,
        userAgent = null,
        eventType = "signup.verified",
    },
) {
    await purgeExpiredDeletedUsers(client, tenant.env_id);

    const existingEmail = await client.query(
        `SELECT 1 FROM user_emails
         WHERE env_id = $1 AND lower(email) = lower($2)
         LIMIT 1`,
        [tenant.env_id, email],
    );
    if (existingEmail.rows.length > 0) {
        throw new ConflictError({
            message: "An account with this email already exists",
        });
    }

    if (username) {
        if (tenant.auth_config?.username?.enabled === false) {
            throw new BadRequestError({
                message: "Usernames are disabled for this application",
            });
        }
        await assertUsernameAvailable(client, tenant.env_id, username);
    } else if (tenant.auth_config?.username?.required) {
        throw new BadRequestError({
            message: "Username is required for this application",
        });
    }

    const displayName =
        [firstName, lastName].filter(Boolean).join(" ") ||
        username ||
        email.split("@")[0];

    const userRes = await client.query(
        `INSERT INTO users (
             application_id, env_id, username, hashed_password, account_status
         )
         VALUES ($1, $2, $3, $4, 'active')
         RETURNING id, application_id, env_id, username, account_status,
                   mfa_enabled, deleted_at, deletion_scheduled_for, account_created_at`,
        [
            tenant.application_id,
            tenant.env_id,
            username || null,
            hashedPassword,
        ],
    );
    const user = userRes.rows[0];

    await client.query(
        `INSERT INTO user_profiles (
             user_id, env_id, first_name, last_name, display_name
         )
         VALUES ($1, $2, $3, $4, $5)`,
        [
            user.id,
            tenant.env_id,
            firstName || null,
            lastName || null,
            displayName,
        ],
    );

    await client.query(
        `INSERT INTO user_emails (
             env_id, user_id, email, email_type, is_verified, verified_at
         )
         VALUES ($1, $2, $3, 'primary', true, NOW())`,
        [tenant.env_id, user.id, email],
    );

    await logAudit(client, {
        envId: tenant.env_id,
        userId: user.id,
        eventType,
        ip,
        ua: userAgent,
        metadata: { email, username: username || null },
    });

    return {
        id: user.id,
        application_id: user.application_id,
        env_id: user.env_id,
        username: user.username,
        account_status: user.account_status,
        mfa_enabled: user.mfa_enabled,
        deleted_at: user.deleted_at,
        deletion_scheduled_for: user.deletion_scheduled_for,
        first_name: firstName || null,
        last_name: lastName || null,
        display_name: displayName,
        primary_email: email,
    };
}

export async function issueUserSessionAndTokens(
    db,
    { tenant, user, ip = null, userAgent = null, familyId = null },
) {
    const { accessTtlSec, refreshTtlSec } = getSessionTtls(tenant);
    const { rawToken, tokenHash } = generateRefreshToken();
    const resolvedFamilyId = familyId || crypto.randomUUID();
    const expiresAt = new Date(Date.now() + refreshTtlSec * 1000);
    const { browser, os, deviceName } = parseUserAgent(userAgent);

    const sessionRes = await db.query(
        `INSERT INTO user_sessions (
             env_id, user_id, family_id, refresh_token_hash,
             device_name, browser, os, ip_address, expires_at
         )
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9)
         RETURNING id, family_id, expires_at`,
        [
            tenant.env_id,
            user.id,
            resolvedFamilyId,
            tokenHash,
            deviceName,
            browser,
            os,
            ip || null,
            expiresAt,
        ],
    );
    const session = sessionRes.rows[0];

    await db.query(`UPDATE users SET last_active_at = NOW() WHERE id = $1`, [
        user.id,
    ]);

    const accessToken = await signAccessToken({
        userId: user.id,
        sessionId: session.id,
        envId: tenant.env_id,
        applicationId: tenant.application_id,
        email: user.primary_email,
        expiresInSec: accessTtlSec,
    });

    return {
        accessToken,
        refreshToken: rawToken,
        sessionId: session.id,
        familyId: session.family_id,
        expiresIn: accessTtlSec,
        expiresAt: session.expires_at,
        refreshTtlSec,
        user: {
            id: user.id,
            email: user.primary_email,
            username: user.username,
            firstName: user.first_name ?? null,
            lastName: user.last_name ?? null,
            displayName: user.display_name ?? null,
            accountStatus: user.account_status,
            deletedAt: user.deleted_at ?? null,
            deletionScheduledFor: user.deletion_scheduled_for ?? null,
        },
    };
}

// ============================================================================
// 1. SIGNUP (Redis-Pending -> Verify Email OTP -> Atomic DB Creation + Login)
// ============================================================================
export async function signupUser({ tenant, payload, ip, userAgent }) {
    const email = normalizeEmail(payload.email);
    const { password, username, first_name, last_name } = payload;

    if (tenant.auth_config?.methods?.password === false) {
        throw new ForbiddenError({
            message: "Password signup is disabled for this application",
        });
    }

    if (username && tenant.auth_config?.username?.enabled === false) {
        throw new BadRequestError({
            message: "Usernames are disabled for this application",
        });
    }

    if (tenant.auth_config?.username?.required && !username) {
        throw new BadRequestError({
            message: "Username is required for this application",
        });
    }

    await purgeExpiredDeletedUsers(pool, tenant.env_id);

    const existingEmail = await pool.query(
        `SELECT 1 FROM user_emails
         WHERE env_id = $1 AND lower(email) = lower($2)
         LIMIT 1`,
        [tenant.env_id, email],
    );
    if (existingEmail.rows.length > 0) {
        throw new ConflictError({
            message: "An account with this email already exists",
        });
    }

    if (username) {
        await assertUsernameAvailable(pool, tenant.env_id, username);
    }

    await enforceCooldown(tenant.env_id, "signup", email, 60);

    const hashedPassword = await bcrypt.hash(password, env.BCRYPT_ROUNDS || 12);
    const otp = generateOTP({ length: 6, asString: true });
    const otpTtlSec = Number(env.OTP_TTL_SECONDS || 300);

    await redis.set(
        pendingSignupKey(tenant.env_id, email),
        JSON.stringify({
            email,
            hashedPassword,
            username: username || null,
            firstName: first_name || null,
            lastName: last_name || null,
            otpHash: hashToken(otp),
            attempts: 0,
        }),
        "EX",
        otpTtlSec,
    );

    await MailService.sendEmail({
        to: email,
        otp,
        subject: MAIL_SUBJECTS.ACCOUNT_REGISTRATION,
        purposeText: MAIL_PURPOSES.ACCOUNT_REGISTRATION,
        expiryMinutes: Math.ceil(otpTtlSec / 60),
    });

    await logAudit(pool, {
        envId: tenant.env_id,
        eventType: "signup.otp_sent",
        ip,
        ua: userAgent,
        metadata: { email },
    });

    return {
        email,
        expiresInSeconds: otpTtlSec,
        message:
            "Verification OTP sent. Verify your email to complete account creation.",
    };
}

export async function verifyUserEmail({ tenant, email, otp, ip, userAgent }) {
    const normalizedEmail = normalizeEmail(email);
    const key = pendingSignupKey(tenant.env_id, normalizedEmail);
    const raw = await redis.get(key);

    if (!raw) {
        throw new ExpiredSessionError({
            message: "Signup verification code has expired or was not requested",
        });
    }

    const pending = JSON.parse(raw);

    if (pending.attempts >= env.MAX_OTP_ATTEMPTS) {
        await redis.del(key);
        throw new TooManyRequestsError({
            message:
                "Maximum OTP verification attempts exceeded. Please sign up again.",
        });
    }

    if (hashToken(otp) !== pending.otpHash) {
        pending.attempts += 1;
        const ttl = await redis.ttl(key);
        if (ttl > 0) {
            await redis.set(key, JSON.stringify(pending), "EX", ttl);
        }
        throw new BadRequestError({
            message: "Invalid verification code",
        });
    }

    const client = await pool.connect();
    let committed = false;
    try {
        await client.query("BEGIN");

        const user = await createUserRecordInTx(client, {
            tenant,
            email: pending.email,
            hashedPassword: pending.hashedPassword,
            username: pending.username,
            firstName: pending.firstName,
            lastName: pending.lastName,
            ip,
            userAgent,
            eventType: "signup.verified",
        });

        const sessionResult = await issueUserSessionAndTokens(client, {
            tenant,
            user,
            ip,
            userAgent,
        });

        await client.query("COMMIT");
        committed = true;
        await redis.del(key);

        return sessionResult;
    } catch (err) {
        if (!committed) {
            await client.query("ROLLBACK");
        }
        throw err;
    } finally {
        client.release();
    }
}

// ============================================================================
// 2. SIGNIN (Password OR 2-Step Password -> Email OTP)
// ============================================================================
export async function signinUser({
    tenant,
    identifier,
    password,
    requireOtp = false,
    ip,
    userAgent,
}) {
    if (tenant.auth_config?.methods?.password === false) {
        throw new ForbiddenError({
            message: "Password sign-in is disabled for this application",
        });
    }

    await purgeExpiredDeletedUsers(pool, tenant.env_id);

    const failKey = `login_fail:${tenant.env_id}:${identifier.trim().toLowerCase()}`;
    const failCount = Number((await redis.get(failKey)) || 0);
    if (failCount >= (env.MAX_FAILED_LOGINS || 5)) {
        const ttl = await redis.ttl(failKey);
        throw new TooManyRequestsError({
            message: `Too many failed attempts. Please try again in ${Math.max(ttl, 1)} seconds.`,
        });
    }

    const user = await lookupUserByIdentifier(pool, tenant.env_id, identifier);
    const passwordValid = await bcrypt.compare(
        password,
        user?.hashed_password || env.DUMMY_PASSWORD_HASH || DEFAULT_DUMMY_HASH,
    );

    if (!user || !user.hashed_password || !passwordValid) {
        const nextFails = await redis.incr(failKey);
        const backoffSeconds = Math.min(Math.pow(2, nextFails) * 5, 900);
        await redis.expire(failKey, backoffSeconds);

        await logAudit(pool, {
            envId: tenant.env_id,
            userId: user?.id || null,
            eventType: "signin.failed",
            status: "failure",
            ip,
            ua: userAgent,
            metadata: { identifier },
        });

        throw new UnauthorizedError({ message: "Invalid credentials" });
    }

    if (!user.primary_email_verified) {
        throw new ForbiddenError({
            message: "Please verify your email address before signing in",
        });
    }

    ensureUserCanAuthenticate(user);
    await redis.del(failKey);

    if (requireOtp) {
        const challengeId = crypto.randomUUID();
        const otp = generateOTP({ length: 6, asString: true });
        const challengeTtl = Number(env.CHALLENGE_TTL_SECONDS || 300);

        await redis.set(
            signinChallengeKey(tenant.env_id, challengeId),
            JSON.stringify({
                userId: user.id,
                email: user.primary_email,
                otpHash: hashToken(otp),
                attempts: 0,
            }),
            "EX",
            challengeTtl,
        );

        await MailService.sendEmail({
            to: user.primary_email,
            otp,
            subject: MAIL_SUBJECTS.LOGIN_VERIFICATION,
            purposeText: MAIL_PURPOSES.LOGIN_VERIFICATION,
            expiryMinutes: Math.ceil(challengeTtl / 60),
        });

        return {
            requiresOtp: true,
            challengeId,
            expiresInSeconds: challengeTtl,
            message: "Sign-in OTP sent to your primary email address",
        };
    }

    const sessionResult = await issueUserSessionAndTokens(pool, {
        tenant,
        user,
        ip,
        userAgent,
    });

    await logAudit(pool, {
        envId: tenant.env_id,
        userId: user.id,
        eventType: "signin.success",
        ip,
        ua: userAgent,
        metadata: { method: "password", sessionId: sessionResult.sessionId },
    });

    return sessionResult;
}

export async function verifySigninOtp({
    tenant,
    challengeId,
    otp,
    ip,
    userAgent,
}) {
    const key = signinChallengeKey(tenant.env_id, challengeId);
    const raw = await redis.get(key);
    if (!raw) {
        throw new ExpiredSessionError({
            message: "Sign-in OTP challenge has expired or is invalid",
        });
    }

    const challenge = JSON.parse(raw);

    if (challenge.attempts >= env.MAX_OTP_ATTEMPTS) {
        await redis.del(key);
        throw new TooManyRequestsError({
            message: "Too many invalid OTP attempts. Please sign in again.",
        });
    }

    if (hashToken(otp) !== challenge.otpHash) {
        challenge.attempts += 1;
        const ttl = await redis.ttl(key);
        if (ttl > 0) {
            await redis.set(key, JSON.stringify(challenge), "EX", ttl);
        }
        throw new BadRequestError({ message: "Invalid sign-in OTP" });
    }

    const user = await lookupUserByIdentifier(
        pool,
        tenant.env_id,
        challenge.email,
    );
    ensureUserCanAuthenticate(user);

    await redis.del(key);

    const sessionResult = await issueUserSessionAndTokens(pool, {
        tenant,
        user,
        ip,
        userAgent,
    });

    await logAudit(pool, {
        envId: tenant.env_id,
        userId: user.id,
        eventType: "signin.success",
        ip,
        ua: userAgent,
        metadata: {
            method: "password_otp",
            sessionId: sessionResult.sessionId,
        },
    });

    return sessionResult;
}

// ============================================================================
// 3. PASSWORDLESS EMAIL OTP (Signin & Optional Signup)
// ============================================================================
export async function requestPasswordlessOtp({
    tenant,
    identifier,
    allowSignup = true,
    ip,
    userAgent,
}) {
    if (tenant.auth_config?.methods?.email_otp === false) {
        throw new ForbiddenError({
            message: "Email OTP authentication is disabled for this application",
        });
    }

    await purgeExpiredDeletedUsers(pool, tenant.env_id);
    const cleanId = identifier.trim();
    const user = await lookupUserByIdentifier(pool, tenant.env_id, cleanId);

    let targetEmail = null;
    let isNewUser = false;

    if (user) {
        ensureUserCanAuthenticate(user);
        targetEmail = user.primary_email;
    } else if (allowSignup && looksLikeEmail(cleanId)) {
        targetEmail = normalizeEmail(cleanId);
        isNewUser = true;
    } else {
        // Generic response avoids account enumeration
        return {
            expiresInSeconds: Number(env.OTP_TTL_SECONDS || 300),
            message:
                "If an eligible account exists, a 6-digit sign-in code has been sent.",
        };
    }

    await enforceCooldown(tenant.env_id, "email_otp", cleanId, 60);

    const otp = generateOTP({ length: 6, asString: true });
    const otpTtlSec = Number(env.OTP_TTL_SECONDS || 300);

    await redis.set(
        passwordlessOtpKey(tenant.env_id, cleanId),
        JSON.stringify({
            email: targetEmail,
            userId: user?.id || null,
            isNewUser,
            otpHash: hashToken(otp),
            attempts: 0,
        }),
        "EX",
        otpTtlSec,
    );

    await MailService.sendEmail({
        to: targetEmail,
        otp,
        subject: MAIL_SUBJECTS.LOGIN_VERIFICATION,
        purposeText: MAIL_PURPOSES.LOGIN_VERIFICATION,
        expiryMinutes: Math.ceil(otpTtlSec / 60),
    });

    await logAudit(pool, {
        envId: tenant.env_id,
        userId: user?.id || null,
        eventType: "signin.email_otp_sent",
        ip,
        ua: userAgent,
        metadata: { isNewUser },
    });

    return {
        expiresInSeconds: otpTtlSec,
        message: "A 6-digit verification code has been sent to your email.",
    };
}

export async function verifyPasswordlessOtp({
    tenant,
    identifier,
    otp,
    username,
    first_name,
    last_name,
    ip,
    userAgent,
}) {
    if (tenant.auth_config?.methods?.email_otp === false) {
        throw new ForbiddenError({
            message: "Email OTP authentication is disabled for this application",
        });
    }

    const cleanId = identifier.trim();
    const key = passwordlessOtpKey(tenant.env_id, cleanId);
    const raw = await redis.get(key);

    if (!raw) {
        throw new ExpiredSessionError({
            message: "Verification code has expired or was not requested",
        });
    }

    const state = JSON.parse(raw);
    if (state.attempts >= env.MAX_OTP_ATTEMPTS) {
        await redis.del(key);
        throw new TooManyRequestsError({
            message: "Too many invalid OTP attempts. Request a new code.",
        });
    }

    if (hashToken(otp) !== state.otpHash) {
        state.attempts += 1;
        const ttl = await redis.ttl(key);
        if (ttl > 0) {
            await redis.set(key, JSON.stringify(state), "EX", ttl);
        }
        throw new BadRequestError({ message: "Invalid verification code" });
    }

    const client = await pool.connect();
    let committed = false;
    try {
        await client.query("BEGIN");

        let user = await lookupUserByIdentifier(
            client,
            tenant.env_id,
            state.email,
        );
        if (!user) {
            user = await createUserRecordInTx(client, {
                tenant,
                email: state.email,
                hashedPassword: null,
                username: username || null,
                firstName: first_name || null,
                lastName: last_name || null,
                ip,
                userAgent,
                eventType: "signup.email_otp",
            });
        } else {
            ensureUserCanAuthenticate(user);
        }

        const sessionResult = await issueUserSessionAndTokens(client, {
            tenant,
            user,
            ip,
            userAgent,
        });

        await logAudit(client, {
            envId: tenant.env_id,
            userId: user.id,
            eventType: "signin.success",
            ip,
            ua: userAgent,
            metadata: {
                method: "email_otp",
                sessionId: sessionResult.sessionId,
            },
        });

        await client.query("COMMIT");
        committed = true;
        await redis.del(key);

        return sessionResult;
    } catch (err) {
        if (!committed) {
            await client.query("ROLLBACK");
        }
        throw err;
    } finally {
        client.release();
    }
}

// ============================================================================
// 4. PASSWORDLESS MAGIC LINK
// ============================================================================
export async function requestMagicLink({
    tenant,
    email,
    redirectUrl,
    allowSignup = true,
    ip,
    userAgent,
}) {
    if (tenant.auth_config?.methods?.magic_link === false) {
        throw new ForbiddenError({
            message: "Magic link authentication is disabled for this application",
        });
    }

    if (
        redirectUrl &&
        Array.isArray(tenant.redirect_uris) &&
        tenant.redirect_uris.length > 0 &&
        !tenant.redirect_uris.includes(redirectUrl)
    ) {
        throw new ForbiddenError({
            message: "Redirect URL is not in this environment's allowed redirect URIs",
        });
    }

    await purgeExpiredDeletedUsers(pool, tenant.env_id);
    const normalizedEmail = normalizeEmail(email);
    const user = await lookupUserByIdentifier(
        pool,
        tenant.env_id,
        normalizedEmail,
    );

    if (!user && !allowSignup) {
        return {
            expiresInSeconds: MAGIC_LINK_TTL_SEC,
            message:
                "If an account exists for this email, a magic sign-in link has been sent.",
        };
    }

    if (user) {
        ensureUserCanAuthenticate(user);
    }

    await enforceCooldown(tenant.env_id, "magic_link", normalizedEmail, 60);

    const rawToken = crypto.randomBytes(32).toString("base64url");
    const tokenHash = hashToken(rawToken);

    await redis.set(
        magicLinkKey(tenant.env_id, tokenHash),
        JSON.stringify({
            email: normalizedEmail,
            userId: user?.id || null,
        }),
        "EX",
        MAGIC_LINK_TTL_SEC,
    );

    const baseLink = redirectUrl || `${env.FRONTEND_URL.split(",")[0].trim()}/auth/magic-link`;
    const separator = baseLink.includes("?") ? "&" : "?";
    const magicUrl = `${baseLink}${separator}token=${encodeURIComponent(rawToken)}`;

    await MailService.sendEmail({
        to: normalizedEmail,
        subject: `Your ${env.APP_NAME || "Auth SaaS"} sign-in link`,
        html: `
            <div style="font-family: system-ui, sans-serif; max-width: 560px; margin: 0 auto; padding: 24px;">
                <h2 style="margin-top: 0;">Sign in with your Magic Link</h2>
                <p>Click the button below to sign in. This link expires in ${Math.ceil(MAGIC_LINK_TTL_SEC / 60)} minutes and can only be used once.</p>
                <p style="margin: 24px 0;">
                    <a href="${magicUrl}" style="background: #4f46e5; color: #fff; padding: 12px 20px; border-radius: 6px; text-decoration: none; font-weight: 600;">Sign In Now</a>
                </p>
                <p style="font-size: 12px; color: #6b7280; word-break: break-all;">Or use this token directly: <code>${rawToken}</code></p>
            </div>
        `,
    });

    await logAudit(pool, {
        envId: tenant.env_id,
        userId: user?.id || null,
        eventType: "signin.magic_link_sent",
        ip,
        ua: userAgent,
        metadata: { email: normalizedEmail },
    });

    return {
        expiresInSeconds: MAGIC_LINK_TTL_SEC,
        message: "A magic sign-in link has been sent to your email.",
    };
}

export async function verifyMagicLink({
    tenant,
    token,
    username,
    first_name,
    last_name,
    ip,
    userAgent,
}) {
    if (tenant.auth_config?.methods?.magic_link === false) {
        throw new ForbiddenError({
            message: "Magic link authentication is disabled for this application",
        });
    }

    const key = magicLinkKey(tenant.env_id, hashToken(token));
    const raw = await redis.get(key);
    if (!raw) {
        throw new ExpiredSessionError({
            message: "Magic link has expired or has already been used",
        });
    }

    // Consume immediately (single-use)
    await redis.del(key);
    const state = JSON.parse(raw);

    const client = await pool.connect();
    let committed = false;
    try {
        await client.query("BEGIN");

        let user = await lookupUserByIdentifier(
            client,
            tenant.env_id,
            state.email,
        );
        if (!user) {
            user = await createUserRecordInTx(client, {
                tenant,
                email: state.email,
                hashedPassword: null,
                username: username || null,
                firstName: first_name || null,
                lastName: last_name || null,
                ip,
                userAgent,
                eventType: "signup.magic_link",
            });
        } else {
            ensureUserCanAuthenticate(user);
        }

        const sessionResult = await issueUserSessionAndTokens(client, {
            tenant,
            user,
            ip,
            userAgent,
        });

        await logAudit(client, {
            envId: tenant.env_id,
            userId: user.id,
            eventType: "signin.success",
            ip,
            ua: userAgent,
            metadata: {
                method: "magic_link",
                sessionId: sessionResult.sessionId,
            },
        });

        await client.query("COMMIT");
        committed = true;
        return sessionResult;
    } catch (err) {
        if (!committed) {
            await client.query("ROLLBACK");
        }
        throw err;
    } finally {
        client.release();
    }
}

// ============================================================================
// 5. REFRESH TOKEN ROTATION + REUSE DETECTION
// ============================================================================
export async function rotateRefreshToken({
    tenant,
    rawRefreshToken,
    ip,
    userAgent,
}) {
    if (!rawRefreshToken) {
        throw new UnauthorizedError({ message: "Refresh token is required" });
    }

    const incomingHash = hashToken(rawRefreshToken);

    const client = await pool.connect();
    let committed = false;
    try {
        await client.query("BEGIN");

        const { rows } = await client.query(
            `SELECT s.*,
                    u.application_id,
                    u.username,
                    u.account_status,
                    u.deleted_at,
                    u.deletion_scheduled_for,
                    pe.email AS primary_email
             FROM user_sessions s
             JOIN users u ON u.id = s.user_id
             JOIN user_emails pe
               ON pe.user_id = u.id AND pe.email_type = 'primary'
             WHERE s.env_id = $1 AND s.refresh_token_hash = $2
             FOR UPDATE OF s`,
            [tenant.env_id, incomingHash],
        );

        const session = rows[0];
        if (!session) {
            throw new UnauthorizedError({ message: "Invalid refresh token" });
        }

        if (session.is_revoked) {
            await client.query(
                `UPDATE user_sessions
                 SET is_revoked = true, revoked_reason = 'token_reuse_detected'
                 WHERE family_id = $1 AND is_revoked = false`,
                [session.family_id],
            );

            await logAudit(client, {
                envId: tenant.env_id,
                userId: session.user_id,
                eventType: "session.reuse_detected",
                status: "failure",
                ip,
                ua: userAgent,
                metadata: {
                    familyId: session.family_id,
                    compromisedSessionId: session.id,
                },
            });

            await createSecurityNotification(client, {
                envId: tenant.env_id,
                userId: session.user_id,
                title: "Suspicious session activity detected",
                message:
                    "A previously used refresh token was presented. All sessions in that login family were revoked for your protection.",
                channel: "both",
                emailTo: session.primary_email,
            });

            await client.query("COMMIT");
            committed = true;
            throw new UnauthorizedError({
                message:
                    "Refresh token reuse detected. All sessions in family revoked.",
            });
        }

        if (new Date(session.expires_at) <= new Date()) {
            await client.query(
                `UPDATE user_sessions
                 SET is_revoked = true, revoked_reason = 'expired'
                 WHERE id = $1`,
                [session.id],
            );
            await client.query("COMMIT");
            committed = true;
            throw new UnauthorizedError({ message: "Refresh token has expired" });
        }

        ensureUserCanAuthenticate({
            account_status: session.account_status,
            deletion_scheduled_for: session.deletion_scheduled_for,
        });

        await client.query(
            `UPDATE user_sessions
             SET is_revoked = true, revoked_reason = 'rotated'
             WHERE id = $1`,
            [session.id],
        );

        const nextSession = await issueUserSessionAndTokens(client, {
            tenant,
            user: {
                id: session.user_id,
                primary_email: session.primary_email,
                username: session.username,
                account_status: session.account_status,
                deleted_at: session.deleted_at,
                deletion_scheduled_for: session.deletion_scheduled_for,
            },
            ip,
            userAgent,
            familyId: session.family_id,
        });

        await client.query("COMMIT");
        committed = true;

        return nextSession;
    } catch (err) {
        if (!committed) {
            await client.query("ROLLBACK");
        }
        throw err;
    } finally {
        client.release();
    }
}

// ============================================================================
// 6. SIGNOUT
// ============================================================================
export async function signoutUser({ tenant, rawRefreshToken, ip, userAgent }) {
    if (!rawRefreshToken) {
        return { message: "Signed out" };
    }

    const tokenHash = hashToken(rawRefreshToken);
    const { rows } = await pool.query(
        `UPDATE user_sessions
         SET is_revoked = true, revoked_reason = 'user_signout'
         WHERE env_id = $1 AND refresh_token_hash = $2 AND is_revoked = false
         RETURNING id, user_id`,
        [tenant.env_id, tokenHash],
    );

    if (rows[0]) {
        await logAudit(pool, {
            envId: tenant.env_id,
            userId: rows[0].user_id,
            eventType: "signout",
            ip,
            ua: userAgent,
            metadata: { sessionId: rows[0].id },
        });
    }

    return { message: "Signed out successfully" };
}

// ============================================================================
// 7. RESEND OTP
// ============================================================================
export async function resendVerificationOtp({
    tenant,
    purpose = "signup",
    email,
    identifier,
    challengeId,
}) {
    const otpTtlSec = Number(env.OTP_TTL_SECONDS || 300);

    if (purpose === "signup") {
        if (!email) {
            throw new BadRequestError({ message: "Email is required" });
        }
        const normalizedEmail = normalizeEmail(email);
        const key = pendingSignupKey(tenant.env_id, normalizedEmail);
        const raw = await redis.get(key);
        if (!raw) {
            throw new ExpiredSessionError({
                message: "No pending signup found. Please start signup again.",
            });
        }

        await enforceCooldown(tenant.env_id, "signup", normalizedEmail, 60);

        const pending = JSON.parse(raw);
        const otp = generateOTP({ length: 6, asString: true });
        pending.otpHash = hashToken(otp);
        pending.attempts = 0;

        await redis.set(key, JSON.stringify(pending), "EX", otpTtlSec);
        await MailService.sendEmail({
            to: normalizedEmail,
            otp,
            subject: MAIL_SUBJECTS.ACCOUNT_REGISTRATION,
            purposeText: MAIL_PURPOSES.ACCOUNT_REGISTRATION,
            expiryMinutes: Math.ceil(otpTtlSec / 60),
        });

        return { expiresInSeconds: otpTtlSec, message: "Signup OTP resent" };
    }

    if (purpose === "signin") {
        if (!challengeId) {
            throw new BadRequestError({ message: "challengeId is required" });
        }
        const key = signinChallengeKey(tenant.env_id, challengeId);
        const raw = await redis.get(key);
        if (!raw) {
            throw new ExpiredSessionError({
                message: "Sign-in challenge expired. Please sign in again.",
            });
        }

        const challenge = JSON.parse(raw);
        await enforceCooldown(tenant.env_id, "signin", challenge.email, 60);

        const otp = generateOTP({ length: 6, asString: true });
        challenge.otpHash = hashToken(otp);
        challenge.attempts = 0;

        const ttl = await redis.ttl(key);
        const resolvedTtl = ttl > 0 ? ttl : Number(env.CHALLENGE_TTL_SECONDS || 300);
        await redis.set(key, JSON.stringify(challenge), "EX", resolvedTtl);

        await MailService.sendEmail({
            to: challenge.email,
            otp,
            subject: MAIL_SUBJECTS.LOGIN_VERIFICATION,
            purposeText: MAIL_PURPOSES.LOGIN_VERIFICATION,
            expiryMinutes: Math.ceil(resolvedTtl / 60),
        });

        return {
            expiresInSeconds: resolvedTtl,
            message: "Sign-in OTP resent",
        };
    }

    if (purpose === "email_otp") {
        const target = identifier || email;
        if (!target) {
            throw new BadRequestError({
                message: "identifier or email is required",
            });
        }
        const key = passwordlessOtpKey(tenant.env_id, target);
        const raw = await redis.get(key);
        if (!raw) {
            throw new ExpiredSessionError({
                message: "No pending email OTP request found. Request a new code.",
            });
        }

        const state = JSON.parse(raw);
        await enforceCooldown(tenant.env_id, "email_otp", target, 60);

        const otp = generateOTP({ length: 6, asString: true });
        state.otpHash = hashToken(otp);
        state.attempts = 0;
        await redis.set(key, JSON.stringify(state), "EX", otpTtlSec);

        await MailService.sendEmail({
            to: state.email,
            otp,
            subject: MAIL_SUBJECTS.LOGIN_VERIFICATION,
            purposeText: MAIL_PURPOSES.LOGIN_VERIFICATION,
            expiryMinutes: Math.ceil(otpTtlSec / 60),
        });

        return {
            expiresInSeconds: otpTtlSec,
            message: "Email OTP resent",
        };
    }

    throw new BadRequestError({ message: "Unsupported OTP resend purpose" });
}

// ============================================================================
// 8. FORGOT PASSWORD & RESET PASSWORD (Global Session Revocation)
// ============================================================================
export async function forgotPassword({ tenant, email, ip, userAgent }) {
    const normalizedEmail = normalizeEmail(email);
    const otpTtlSec = Number(env.OTP_TTL_SECONDS || 300);

    const { rows } = await pool.query(
        `SELECT u.id, u.account_status, pe.email AS primary_email
         FROM users u
         JOIN user_emails pe
           ON pe.user_id = u.id AND pe.email_type = 'primary'
         LEFT JOIN user_emails any_e
           ON any_e.user_id = u.id
          AND any_e.email_type IN ('primary', 'recovery')
          AND any_e.is_verified = true
         WHERE u.env_id = $1
           AND lower(any_e.email) = lower($2)
           AND u.account_status = 'active'
         LIMIT 1`,
        [tenant.env_id, normalizedEmail],
    );

    const user = rows[0];
    if (user) {
        const cooldownKey = resendCooldownKey(
            tenant.env_id,
            "forgot_password",
            normalizedEmail,
        );
        const ttl = await redis.ttl(cooldownKey);
        if (ttl <= 0) {
            await redis.set(cooldownKey, "1", "EX", 60);
            const otp = generateOTP({ length: 6, asString: true });

            await redis.set(
                resetPasswordKey(tenant.env_id, normalizedEmail),
                JSON.stringify({
                    userId: user.id,
                    primaryEmail: user.primary_email,
                    otpHash: hashToken(otp),
                    attempts: 0,
                }),
                "EX",
                otpTtlSec,
            );

            await MailService.sendEmail({
                to: normalizedEmail,
                otp,
                subject: MAIL_SUBJECTS.PASSWORD_RESET,
                purposeText: MAIL_PURPOSES.PASSWORD_RESET,
                expiryMinutes: Math.ceil(otpTtlSec / 60),
            });

            await logAudit(pool, {
                envId: tenant.env_id,
                userId: user.id,
                eventType: "password.reset_requested",
                ip,
                ua: userAgent,
            });
        }
    }

    return {
        message:
            "If an active account exists with that email, a password reset code has been sent.",
    };
}

export async function resetPassword({
    tenant,
    email,
    otp,
    newPassword,
    ip,
    userAgent,
}) {
    const normalizedEmail = normalizeEmail(email);
    const key = resetPasswordKey(tenant.env_id, normalizedEmail);
    const raw = await redis.get(key);

    if (!raw) {
        throw new ExpiredSessionError({
            message: "Password reset code has expired or is invalid",
        });
    }

    const state = JSON.parse(raw);
    if (state.attempts >= env.MAX_OTP_ATTEMPTS) {
        await redis.del(key);
        throw new TooManyRequestsError({
            message:
                "Too many invalid OTP attempts. Please request a new reset code.",
        });
    }

    if (hashToken(otp) !== state.otpHash) {
        state.attempts += 1;
        const ttl = await redis.ttl(key);
        if (ttl > 0) {
            await redis.set(key, JSON.stringify(state), "EX", ttl);
        }
        throw new BadRequestError({ message: "Invalid password reset code" });
    }

    const hashedPassword = await bcrypt.hash(
        newPassword,
        env.BCRYPT_ROUNDS || 12,
    );

    const client = await pool.connect();
    let committed = false;
    try {
        await client.query("BEGIN");

        const { rows } = await client.query(
            `UPDATE users
             SET hashed_password = $2, updated_at = NOW()
             WHERE id = $1 AND env_id = $3 AND account_status = 'active'
             RETURNING id`,
            [state.userId, hashedPassword, tenant.env_id],
        );

        if (rows.length === 0) {
            await redis.del(key);
            throw new ForbiddenError({
                message: "Account is not eligible for password reset",
            });
        }

        // Global session invalidation across all devices
        await client.query(
            `UPDATE user_sessions
             SET is_revoked = true, revoked_reason = 'password_reset'
             WHERE user_id = $1 AND env_id = $2 AND is_revoked = false`,
            [state.userId, tenant.env_id],
        );

        await logAudit(client, {
            envId: tenant.env_id,
            userId: state.userId,
            eventType: "password.reset_completed",
            ip,
            ua: userAgent,
        });

        await createSecurityNotification(client, {
            envId: tenant.env_id,
            userId: state.userId,
            title: "Your password was reset",
            message:
                "Your password was successfully reset and all active sessions on all devices were signed out.",
            channel: "both",
            emailTo: state.primaryEmail,
        });

        await client.query("COMMIT");
        committed = true;
        await redis.del(key);
        await redis.del(`login_fail:${tenant.env_id}:${normalizedEmail}`);

        return {
            message:
                "Password reset successful. All active sessions have been signed out.",
        };
    } catch (err) {
        if (!committed) {
            await client.query("ROLLBACK");
        }
        throw err;
    } finally {
        client.release();
    }
}
