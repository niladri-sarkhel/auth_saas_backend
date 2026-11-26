import crypto from "node:crypto";
import bcrypt from "bcrypt";

import { env, pool, redis } from "#config";
import {
    BadRequestError,
    ConflictError,
    ExpiredSessionError,
    ForbiddenError,
    NotFoundError,
    TooManyRequestsError,
    UnauthorizedError,
} from "#errors";
import { MailService } from "#services";
import { generateOTP } from "#utils";


export class DevMeServicesClass {
    _normalizeEmail = (email) => email.trim().toLowerCase();

    _otpHash = (otp) =>
        crypto.createHash("sha256").update(String(otp)).digest("hex");

    _emailChangeCurrentOtpKey = (developerId) =>
        `dev:me:email_change:cur_otp:${developerId}`;
    _emailChangeActivePtrKey = (developerId) =>
        `dev:me:email_change:active:${developerId}`;
    _emailChangeSessionKey = (emailChangeToken) =>
        `dev:me:email_change:session:${emailChangeToken}`;
    _passwordChangeOtpKey = (developerId) =>
        `dev:me:password_change:otp:${developerId}`;
    _deleteAccountOtpKey = (developerId) =>
        `dev:me:delete_account:otp:${developerId}`;

    _getDeveloperById = async (developerId) => {
        const { rows } = await pool.query(
            `SELECT id, email, password_hash, account_status,
                    deleted_at, deletion_scheduled_for, created_at, updated_at
             FROM developers
             WHERE id = $1
             LIMIT 1`,
            [developerId],
        );
        return rows[0] || null;
    };

    _ensureActiveDeveloper = (dev) => {
        if (!dev) {
            throw new NotFoundError({ message: "Developer account not found" });
        }
        if (dev.account_status === "deleted") {
            throw new ForbiddenError({
                message:
                    "Account is scheduled for deletion. Cancel account deletion first to use this feature.",
            });
        }
        if (dev.account_status !== "active") {
            throw new ForbiddenError({
                message: `Developer account is ${dev.account_status}`,
            });
        }
    };

    _verifyDeveloperPassword = async (dev, plainPassword) => {
        const isMatch = await bcrypt.compare(plainPassword, dev.password_hash);
        if (!isMatch) {
            throw new UnauthorizedError({ message: "Invalid password" });
        }
    };

    _verifyOtpRecord = async (redisKey, otp, {
        expiredMessage = "OTP has expired or was not requested",
        invalidMessage = "Invalid OTP",
    } = {}) => {
        const raw = await redis.get(redisKey);
        if (!raw) {
            throw new ExpiredSessionError({ message: expiredMessage });
        }

        const record = JSON.parse(raw);

        if (record.attempts >= env.MAX_OTP_ATTEMPTS) {
            await redis.del(redisKey);
            throw new TooManyRequestsError({
                message: "Maximum OTP verification attempts exceeded. Please request a new OTP.",
            });
        }

        if (this._otpHash(otp) !== record.otpHash) {
            record.attempts += 1;
            const ttl = await redis.ttl(redisKey);
            if (ttl > 0) {
                await redis.set(redisKey, JSON.stringify(record), "EX", ttl);
            }
            throw new BadRequestError({ message: invalidMessage });
        }

        return record;
    };

    _revokeAllSessions = async (clientOrPool, developerId, reason) => {
        await clientOrPool.query(
            `UPDATE developer_sessions
             SET is_revoked = TRUE, revoked_reason = $2
             WHERE developer_id = $1 AND is_revoked = FALSE`,
            [developerId, reason],
        );
    };

    // =========================================================================
    // 1. PROFILE
    // =========================================================================

    getProfile = async (developerId) => {
        const dev = await this._getDeveloperById(developerId);
        this._ensureActiveDeveloper(dev);

        return {
            developer: {
                id: dev.id,
                email: dev.email,
                accountStatus: dev.account_status,
                deletedAt: dev.deleted_at,
                deletionScheduledFor: dev.deletion_scheduled_for,
                createdAt: dev.created_at,
                updatedAt: dev.updated_at,
            },
        };
    };

    // =========================================================================
    // 2. EMAIL CHANGE FLOW (Password -> Current Email OTP -> 10m Session -> New Email OTP)
    // =========================================================================

    requestEmailChangeOtp = async ({ developerId, password }) => {
        const dev = await this._getDeveloperById(developerId);
        this._ensureActiveDeveloper(dev);
        await this._verifyDeveloperPassword(dev, password);

        const otp = generateOTP({ length: 6, asString: true });
        const curOtpKey = this._emailChangeCurrentOtpKey(dev.id);

        // Overwrites any existing current-email OTP for this developer
        await redis.set(
            curOtpKey,
            JSON.stringify({
                otpHash: this._otpHash(otp),
                attempts: 0,
            }),
            "EX",
            env.OTP_TTL_SECONDS,
        );

        await MailService.sendEmail({
            to: dev.email,
            otp,
            subject: `Confirm email change for ${env.APP_NAME || "Developer"}`,
            purposeText: "verify your current email before changing your account email",
            expiryMinutes: Math.ceil(env.OTP_TTL_SECONDS / 60),
        });

        return {
            expiresInSeconds: env.OTP_TTL_SECONDS,
            message: "Password matched successfully, OTP sent to current email",
        };
    };

    verifyEmailChangeCurrentOtp = async ({ developerId, otp }) => {
        const dev = await this._getDeveloperById(developerId);
        this._ensureActiveDeveloper(dev);

        const curOtpKey = this._emailChangeCurrentOtpKey(dev.id);
        await this._verifyOtpRecord(curOtpKey, otp, {
            expiredMessage: "Current email verification OTP has expired",
            invalidMessage: "Invalid OTP",
        });

        await redis.del(curOtpKey);

        // Enforce a single active 10-minute email-change session per developerId
        const activePtrKey = this._emailChangeActivePtrKey(dev.id);
        const existingToken = await redis.get(activePtrKey);
        if (existingToken) {
            await redis.del(this._emailChangeSessionKey(existingToken));
        }

        const emailChangeToken = crypto.randomUUID();
        const now = new Date();
        const expiresAt = new Date(now.getTime() + env.EMAIL_CHANGE_TTL_SECONDS * 1000);

        const sessionPayload = {
            developerId: dev.id,
            verifiedCurrent: true,
            pendingNewEmail: null,
            newEmailOtpHash: null,
            attempts: 0,
            startedAt: now.toISOString(),
            expiresAt: expiresAt.toISOString(),
        };

        const sessionKey = this._emailChangeSessionKey(emailChangeToken);
        await redis.set(
            sessionKey,
            JSON.stringify(sessionPayload),
            "EX",
            env.EMAIL_CHANGE_TTL_SECONDS,
        );
        await redis.set(activePtrKey, emailChangeToken, "EX", env.EMAIL_CHANGE_TTL_SECONDS);

        return {
            emailChangeToken,
            startedAt: sessionPayload.startedAt,
            expiresAt: sessionPayload.expiresAt,
            expiresInSeconds: env.EMAIL_CHANGE_TTL_SECONDS,
            message: `OTP verified successfully. An email change session started at ${sessionPayload.startedAt} and will expire in 10 mins at ${sessionPayload.expiresAt}. Now enter your new email.`,
        };
    };

    _loadValidEmailChangeSession = async ({ developerId, emailChangeToken }) => {
        if (!emailChangeToken) {
            throw new BadRequestError({
                message: "Email change session token is required",
            });
        }

        const sessionKey = this._emailChangeSessionKey(emailChangeToken);
        const raw = await redis.get(sessionKey);
        if (!raw) {
            throw new ExpiredSessionError({
                message:
                    "10-minute email change session has expired or is invalid. Please start again.",
            });
        }

        const session = JSON.parse(raw);
        if (session.developerId !== developerId || !session.verifiedCurrent) {
            throw new ForbiddenError({
                message: "Email change session does not belong to this account",
            });
        }

        const ttl = await redis.ttl(sessionKey);
        if (ttl <= 0) {
            throw new ExpiredSessionError({
                message: "10-minute email change session has expired. Please start again.",
            });
        }

        return { sessionKey, session, ttl };
    };

    addNewEmailForChange = async ({ developerId, email, emailChangeToken }) => {
        const dev = await this._getDeveloperById(developerId);
        this._ensureActiveDeveloper(dev);

        const { sessionKey, session, ttl } = await this._loadValidEmailChangeSession({
            developerId: dev.id,
            emailChangeToken,
        });

        const normalizedNewEmail = this._normalizeEmail(email);
        if (normalizedNewEmail === this._normalizeEmail(dev.email)) {
            throw new BadRequestError({
                message: "New email must be different from your current email",
            });
        }

        const existing = await pool.query(
            `SELECT id FROM developers WHERE lower(email) = $1 LIMIT 1`,
            [normalizedNewEmail],
        );
        if (existing.rows.length > 0) {
            throw new ConflictError({
                message: "This email address is already in use",
            });
        }

        const otp = generateOTP({ length: 6, asString: true });

        // Overwrites any previous pending email & OTP within the remaining 10-min window
        session.pendingNewEmail = normalizedNewEmail;
        session.newEmailOtpHash = this._otpHash(otp);
        session.attempts = 0;

        await redis.set(sessionKey, JSON.stringify(session), "EX", ttl);

        await MailService.sendEmail({
            to: normalizedNewEmail,
            otp,
            subject: `Verify your new email for ${env.APP_NAME || "Developer"}`,
            purposeText: "confirm your new developer account email address",
            expiryMinutes: Math.max(1, Math.ceil(ttl / 60)),
        });

        return {
            email: normalizedNewEmail,
            expiresAt: session.expiresAt,
            expiresInSeconds: ttl,
            message: "A verification OTP has been sent to your new email",
        };
    };

    verifyNewEmailForChange = async ({ developerId, otp, emailChangeToken }) => {
        const dev = await this._getDeveloperById(developerId);
        this._ensureActiveDeveloper(dev);

        const { sessionKey, session, ttl } = await this._loadValidEmailChangeSession({
            developerId: dev.id,
            emailChangeToken,
        });

        if (!session.pendingNewEmail || !session.newEmailOtpHash) {
            throw new BadRequestError({
                message: "No pending new email found in this session. Add a new email first.",
            });
        }

        if (session.attempts >= env.MAX_OTP_ATTEMPTS) {
            session.pendingNewEmail = null;
            session.newEmailOtpHash = null;
            session.attempts = 0;
            await redis.set(sessionKey, JSON.stringify(session), "EX", ttl);
            throw new TooManyRequestsError({
                message:
                    "Too many failed OTP attempts for this email. Request a new OTP or enter another email.",
            });
        }

        if (this._otpHash(otp) !== session.newEmailOtpHash) {
            session.attempts += 1;
            await redis.set(sessionKey, JSON.stringify(session), "EX", ttl);
            throw new BadRequestError({ message: "Invalid OTP" });
        }

        const targetEmail = session.pendingNewEmail;

        const client = await pool.connect();
        try {
            await client.query("BEGIN");

            const dup = await client.query(
                `SELECT id FROM developers WHERE lower(email) = $1 AND id <> $2 LIMIT 1`,
                [targetEmail, dev.id],
            );
            if (dup.rows.length > 0) {
                await client.query("ROLLBACK");
                throw new ConflictError({
                    message: "This email address is already in use",
                });
            }

            const { rows } = await client.query(
                `UPDATE developers
                 SET email = $2, updated_at = NOW()
                 WHERE id = $1 AND account_status = 'active'
                 RETURNING id, email, updated_at`,
                [dev.id, targetEmail],
            );

            if (rows.length === 0) {
                await client.query("ROLLBACK");
                throw new ForbiddenError({
                    message: "Account is not eligible for email update",
                });
            }

            await this._revokeAllSessions(client, dev.id, "email_changed");
            await client.query("COMMIT");

            // Terminate the 10-minute email-change session immediately on success
            await redis.del(sessionKey);
            await redis.del(this._emailChangeActivePtrKey(dev.id));

            return {
                developer: {
                    id: rows[0].id,
                    email: rows[0].email,
                    updatedAt: rows[0].updated_at,
                },
                message:
                    "Your new email has been verified successfully. All sessions have been signed out; please sign in again.",
            };
        } catch (err) {
            await client.query("ROLLBACK");
            throw err;
        } finally {
            client.release();
        }
    };

    // =========================================================================
    // 3. PASSWORD CHANGE FLOW (Old Password -> Email OTP -> Verify OTP + Update)
    // =========================================================================

    requestPasswordChangeOtp = async ({ developerId, password }) => {
        const dev = await this._getDeveloperById(developerId);
        this._ensureActiveDeveloper(dev);
        await this._verifyDeveloperPassword(dev, password);

        const otp = generateOTP({ length: 6, asString: true });
        const pwdOtpKey = this._passwordChangeOtpKey(dev.id);

        // Overwrites any existing password-change OTP for this developer
        await redis.set(
            pwdOtpKey,
            JSON.stringify({
                otpHash: this._otpHash(otp),
                attempts: 0,
            }),
            "EX",
            env.OTP_TTL_SECONDS,
        );

        await MailService.sendEmail({
            to: dev.email,
            otp,
            subject: `Confirm password change for ${env.APP_NAME || "Developer"}`,
            purposeText: "verify your developer account password change",
            expiryMinutes: Math.ceil(env.OTP_TTL_SECONDS / 60),
        });

        return {
            expiresInSeconds: env.OTP_TTL_SECONDS,
            message: "A verification OTP has been sent to your email",
        };
    };

    verifyAndUpdatePassword = async ({ developerId, otp, newPassword }) => {
        const dev = await this._getDeveloperById(developerId);
        this._ensureActiveDeveloper(dev);

        const pwdOtpKey = this._passwordChangeOtpKey(dev.id);
        await this._verifyOtpRecord(pwdOtpKey, otp, {
            expiredMessage: "Password change OTP has expired or was not requested",
            invalidMessage: "Invalid OTP",
        });

        const passwordHash = await bcrypt.hash(newPassword, env.BCRYPT_ROUNDS);

        const client = await pool.connect();
        try {
            await client.query("BEGIN");

            const { rows } = await client.query(
                `UPDATE developers
                 SET password_hash = $2, updated_at = NOW()
                 WHERE id = $1 AND account_status = 'active'
                 RETURNING id, updated_at`,
                [dev.id, passwordHash],
            );

            if (rows.length === 0) {
                await client.query("ROLLBACK");
                throw new ForbiddenError({
                    message: "Account is not eligible for password update",
                });
            }

            await this._revokeAllSessions(client, dev.id, "password_changed");
            await client.query("COMMIT");

            await redis.del(pwdOtpKey);

            return {
                message:
                    "Password updated successfully. All sessions have been signed out; please sign in again.",
            };
        } catch (err) {
            await client.query("ROLLBACK");
            throw err;
        } finally {
            client.release();
        }
    };

    // =========================================================================
    // 4. ACCOUNT DELETION (30-Day Grace Period + Verify OTP + Cancel)
    // =========================================================================

    requestAccountDeletionOtp = async ({ developerId, password }) => {
        const dev = await this._getDeveloperById(developerId);
        this._ensureActiveDeveloper(dev);
        await this._verifyDeveloperPassword(dev, password);

        const otp = generateOTP({ length: 6, asString: true });
        const delOtpKey = this._deleteAccountOtpKey(dev.id);

        await redis.set(
            delOtpKey,
            JSON.stringify({
                otpHash: this._otpHash(otp),
                attempts: 0,
            }),
            "EX",
            env.OTP_TTL_SECONDS,
        );

        await MailService.sendEmail({
            to: dev.email,
            otp,
            subject: `Confirm account deletion for ${env.APP_NAME || "Developer"}`,
            purposeText: "schedule your developer account for 30-day deletion",
            expiryMinutes: Math.ceil(env.OTP_TTL_SECONDS / 60),
        });

        return {
            expiresInSeconds: env.OTP_TTL_SECONDS,
            message: "A verification OTP has been sent to your email",
        };
    };

    verifyAccountDeletion = async ({ developerId, otp }) => {
        const dev = await this._getDeveloperById(developerId);
        this._ensureActiveDeveloper(dev);

        const delOtpKey = this._deleteAccountOtpKey(dev.id);
        await this._verifyOtpRecord(delOtpKey, otp, {
            expiredMessage: "Account deletion OTP has expired or was not requested",
            invalidMessage: "Invalid OTP",
        });

        const deletedAt = new Date();
        const deletionScheduledFor = new Date(
            deletedAt.getTime() + env.DELETION_GRACE_DAYS * 24 * 60 * 60 * 1000,
        );

        const client = await pool.connect();
        try {
            await client.query("BEGIN");

            const { rows } = await client.query(
                `UPDATE developers
                 SET account_status = 'deleted',
                     deleted_at = $2,
                     deletion_scheduled_for = $3,
                     updated_at = NOW()
                 WHERE id = $1 AND account_status = 'active'
                 RETURNING id, email, account_status, deleted_at, deletion_scheduled_for`,
                [dev.id, deletedAt, deletionScheduledFor],
            );

            if (rows.length === 0) {
                await client.query("ROLLBACK");
                throw new BadRequestError({
                    message: "Account is already scheduled for deletion or inactive",
                });
            }

            await this._revokeAllSessions(client, dev.id, "account_deletion_scheduled");
            await client.query("COMMIT");

            await redis.del(delOtpKey);

            return {
                developer: {
                    id: rows[0].id,
                    email: rows[0].email,
                    accountStatus: rows[0].account_status,
                    deletedAt: rows[0].deleted_at,
                    deletionScheduledFor: rows[0].deletion_scheduled_for,
                },
                message: `Account scheduled for deletion on ${rows[0].deletion_scheduled_for.toISOString()}. Active sessions have been signed out.`,
            };
        } catch (err) {
            await client.query("ROLLBACK");
            throw err;
        } finally {
            client.release();
        }
    };

    cancelAccountDeletion = async (developerId) => {
        const dev = await this._getDeveloperById(developerId);
        if (!dev) {
            throw new NotFoundError({ message: "Developer account not found" });
        }

        if (dev.account_status !== "deleted") {
            throw new BadRequestError({
                message: "Account is not in a pending deletion state",
            });
        }

        if (
            dev.deletion_scheduled_for &&
            new Date(dev.deletion_scheduled_for) <= new Date()
        ) {
            throw new ForbiddenError({
                message: "The 30-day cancellation window has already passed",
            });
        }

        const { rows } = await pool.query(
            `UPDATE developers
             SET account_status = 'active',
                 deleted_at = NULL,
                 deletion_scheduled_for = NULL,
                 updated_at = NOW()
             WHERE id = $1 AND account_status = 'deleted'
             RETURNING id, email, account_status, updated_at`,
            [dev.id],
        );

        return {
            developer: {
                id: rows[0].id,
                email: rows[0].email,
                accountStatus: rows[0].account_status,
                updatedAt: rows[0].updated_at,
            },
            message: "Account deletion cancelled. Your account is active again.",
        };
    };
}

export const devMeServices = new DevMeServicesClass();