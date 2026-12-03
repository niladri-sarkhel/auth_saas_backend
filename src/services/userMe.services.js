// src/services/userMe.services.js

import crypto from "node:crypto";
import bcrypt from "bcrypt";

import { env, pool, redis } from "#config";
import { MAIL_PURPOSES, MAIL_SUBJECTS } from "#constants";
import {
    BadRequestError,
    ConflictError,
    ExpiredSessionError,
    ForbiddenError,
    NotFoundError,
    TooManyRequestsError,
    UnauthorizedError,
} from "#errors";
import { generateOTP, hashToken } from "#utils";
import { MailService } from "./email.services.js";
import { issueUserSessionAndTokens } from "./auth.services.js";
import {
    createSecurityNotification,
    formatLastActive,
    logAudit,
    purgeExpiredDeletedUsers,
} from "./userAudit.helpers.js";

const DEFAULT_USERNAME_COOLDOWN_DAYS = 30;

export class UserMeServicesClass {
    _emailChangeCurOtpKey = (envId, userId) =>
        `user:me:email_change:cur_otp:${envId}:${userId}`;
    _emailChangeActivePtrKey = (envId, userId) =>
        `user:me:email_change:active:${envId}:${userId}`;
    _emailChangeSessionKey = (token) =>
        `user:me:email_change:session:${token}`;
    _extraEmailOtpKey = (envId, userId, emailType) =>
        `user:me:extra_email:${envId}:${userId}:${emailType}`;
    _phoneOtpKey = (envId, userId) =>
        `user:me:phone:otp:${envId}:${userId}`;
    _pwdChangeOtpKey = (envId, userId) =>
        `user:me:pwd_change:otp:${envId}:${userId}`;
    _deleteAccountOtpKey = (envId, userId) =>
        `user:me:delete:otp:${envId}:${userId}`;

    _normalizeEmail = (email) => String(email || "").trim().toLowerCase();

    _normalizePhone = (phone) =>
        String(phone || "")
            .trim()
            .replace(/[\s\-()]/g, "");

    _loadUserWithProfile = async (db, { envId, userId }) => {
        const { rows } = await db.query(
            `SELECT u.id,
                    u.application_id,
                    u.env_id,
                    u.username,
                    u.username_changed_at,
                    u.hashed_password,
                    u.account_status,
                    u.mfa_enabled,
                    u.public_metadata,
                    u.private_metadata,
                    u.last_active_at,
                    u.deleted_at,
                    u.deletion_scheduled_for,
                    u.account_created_at,
                    u.updated_at,
                    up.first_name,
                    up.last_name,
                    up.display_name,
                    up.profile_picture,
                    up.cover_picture,
                    up.designation,
                    up.about,
                    up.pronouns,
                    up.date_of_birth,
                    up.state,
                    up.country,
                    up.locale,
                    up.timezone,
                    up.contact_number,
                    up.contact_number_verified,
                    up.contact_number_verified_at,
                    up.contact_email,
                    up.portfolio_link,
                    up.profile_url,
                    up.social_links,
                    up.activity_status,
                    up.profile_visibility,
                    up.verified_badge,
                    up.accent_color,
                    up.theme_preference,
                    up.updated_at AS profile_updated_at,
                    pe.email AS primary_email
             FROM users u
             LEFT JOIN user_profiles up ON up.user_id = u.id
             LEFT JOIN user_emails pe
               ON pe.user_id = u.id AND pe.email_type = 'primary'
             WHERE u.id = $1 AND u.env_id = $2
             LIMIT 1`,
            [userId, envId],
        );

        const user = rows[0];
        if (!user) {
            throw new NotFoundError({ message: "User account not found" });
        }
        return user;
    };

    _ensureActive = (user) => {
        if (user.account_status === "deleted") {
            throw new ForbiddenError({
                message:
                    "Account is scheduled for deletion. Cancel account deletion first.",
            });
        }
        if (user.account_status !== "active") {
            throw new ForbiddenError({
                message: `Account is ${user.account_status}`,
            });
        }
    };

    _verifyPasswordIfPresent = async (user, plainPassword) => {
        if (!user.hashed_password) {
            return;
        }
        if (!plainPassword) {
            throw new BadRequestError({ message: "Current password is required" });
        }
        const ok = await bcrypt.compare(plainPassword, user.hashed_password);
        if (!ok) {
            throw new UnauthorizedError({ message: "Invalid password" });
        }
    };

    _verifyOtpRecord = async (
        redisKey,
        otp,
        {
            expiredMessage = "OTP has expired or was not requested",
            invalidMessage = "Invalid OTP",
        } = {},
    ) => {
        const raw = await redis.get(redisKey);
        if (!raw) {
            throw new ExpiredSessionError({ message: expiredMessage });
        }

        const record = JSON.parse(raw);
        if (record.attempts >= env.MAX_OTP_ATTEMPTS) {
            await redis.del(redisKey);
            throw new TooManyRequestsError({
                message:
                    "Maximum OTP verification attempts exceeded. Request a new code.",
            });
        }

        if (hashToken(otp) !== record.otpHash) {
            record.attempts += 1;
            const ttl = await redis.ttl(redisKey);
            if (ttl > 0) {
                await redis.set(redisKey, JSON.stringify(record), "EX", ttl);
            }
            throw new BadRequestError({ message: invalidMessage });
        }

        return record;
    };

    _formatPublicProfile = (row) => ({
        userId: row.id,
        envId: row.env_id,
        username: row.username,
        firstName: row.first_name,
        lastName: row.last_name,
        displayName: row.display_name,
        profilePicture: row.profile_picture,
        coverPicture: row.cover_picture,
        designation: row.designation,
        about: row.about,
        pronouns: row.pronouns,
        dateOfBirth: row.date_of_birth,
        state: row.state,
        country: row.country,
        locale: row.locale,
        timezone: row.timezone,
        contactNumber: row.contact_number,
        contactNumberVerified: Boolean(row.contact_number_verified),
        contactNumberVerifiedAt: row.contact_number_verified_at,
        contactEmail: row.contact_email,
        portfolioLink: row.portfolio_link,
        profileUrl: row.profile_url,
        socialLinks: row.social_links || [],
        activityStatus: row.activity_status,
        profileVisibility: row.profile_visibility || "public",
        verifiedBadge: Boolean(row.verified_badge),
        accentColor: row.accent_color,
        themePreference: row.theme_preference || "system",
        publicMetadata: row.public_metadata || {},
        lastActiveAt: row.last_active_at,
        lastActive: formatLastActive(row.last_active_at),
        updatedAt: row.profile_updated_at || row.updated_at,
    });

    /**
     * Rotates the current session's refresh token (keeping the caller signed in)
     * and optionally revokes all other sessions belonging to the user.
     */
    _rotateCurrentAndOptionallyRevokeOthers = async (
        client,
        {
            tenant,
            user,
            currentSessionId,
            currentFamilyId,
            signOutOtherDevices = true,
            reason = "security_change",
            ip = null,
            userAgent = null,
        },
    ) => {
        if (signOutOtherDevices) {
            await client.query(
                `UPDATE user_sessions
                 SET is_revoked = true, revoked_reason = $3
                 WHERE user_id = $1 AND env_id = $2
                   AND id <> $4 AND is_revoked = false`,
                [user.id, tenant.env_id, reason, currentSessionId],
            );
        }

        // Rotate current session inside its existing family
        await client.query(
            `UPDATE user_sessions
             SET is_revoked = true, revoked_reason = 'rotated_security_update'
             WHERE id = $1 AND env_id = $2`,
            [currentSessionId, tenant.env_id],
        );

        return issueUserSessionAndTokens(client, {
            tenant,
            user,
            ip,
            userAgent,
            familyId: currentFamilyId,
        });
    };

    // =========================================================================
    // 1. OWN PRIVATE PROFILE & PUBLIC PROFILE LOOKUP
    // =========================================================================

    getOwnProfile = async ({ tenant, userId }) => {
        const user = await this._loadUserWithProfile(pool, {
            envId: tenant.env_id,
            userId,
        });
        this._ensureActive(user);

        const [emailsRes, sessionsCountRes, oauthRes, mfaRes, recoveryRes] =
            await Promise.all([
                pool.query(
                    `SELECT id, email, email_type, is_verified, verified_at, created_at
                     FROM user_emails
                     WHERE user_id = $1 AND env_id = $2
                     ORDER BY CASE email_type WHEN 'primary' THEN 1 WHEN 'secondary' THEN 2 ELSE 3 END`,
                    [userId, tenant.env_id],
                ),
                pool.query(
                    `SELECT COUNT(*)::int AS active_sessions
                     FROM user_sessions
                     WHERE user_id = $1 AND env_id = $2
                       AND is_revoked = false AND expires_at > NOW()`,
                    [userId, tenant.env_id],
                ),
                pool.query(
                    `SELECT provider, provider_email, created_at
                     FROM user_oauth_accounts
                     WHERE user_id = $1 AND env_id = $2`,
                    [userId, tenant.env_id],
                ),
                pool.query(
                    `SELECT id, method_type, device_label, is_enabled, last_used_at, created_at
                     FROM user_mfa_methods
                     WHERE user_id = $1 AND env_id = $2 AND is_enabled = true`,
                    [userId, tenant.env_id],
                ),
                pool.query(
                    `SELECT recovery_type, is_enabled, configured_at, last_used_at
                     FROM user_recovery_methods
                     WHERE user_id = $1 AND env_id = $2`,
                    [userId, tenant.env_id],
                ),
            ]);

        return {
            user: {
                id: user.id,
                applicationId: user.application_id,
                envId: user.env_id,
                username: user.username,
                usernameChangedAt: user.username_changed_at,
                hasPassword: Boolean(user.hashed_password),
                accountStatus: user.account_status,
                mfaEnabled: Boolean(user.mfa_enabled),
                privateMetadata: user.private_metadata || {},
                accountCreatedAt: user.account_created_at,
                lastActiveAt: user.last_active_at,
                lastActive: formatLastActive(user.last_active_at),
                deletedAt: user.deleted_at,
                deletionScheduledFor: user.deletion_scheduled_for,
                emails: emailsRes.rows.map((e) => ({
                    id: e.id,
                    email: e.email,
                    emailType: e.email_type,
                    isVerified: e.is_verified,
                    verifiedAt: e.verified_at,
                    createdAt: e.created_at,
                })),
                profile: this._formatPublicProfile(user),
                security: {
                    activeSessionsCount:
                        sessionsCountRes.rows[0]?.active_sessions ?? 0,
                    connectedOauthAccounts: oauthRes.rows,
                    mfaMethods: mfaRes.rows,
                    recoveryMethods: recoveryRes.rows,
                },
            },
        };
    };

    getPublicProfileByUsername = async ({ tenant, username }) => {
        const cleanUsername = String(username || "").trim();
        if (!cleanUsername) {
            throw new BadRequestError({ message: "Username is required" });
        }

        await purgeExpiredDeletedUsers(pool, tenant.env_id);

        const { rows } = await pool.query(
            `SELECT u.id, u.env_id, u.username, u.account_status, u.public_metadata,
                    u.last_active_at, u.updated_at,
                    up.first_name, up.last_name, up.display_name,
                    up.profile_picture, up.cover_picture, up.designation,
                    up.about, up.pronouns, up.date_of_birth, up.state, up.country,
                    up.locale, up.timezone, up.contact_number,
                    up.contact_number_verified, up.contact_number_verified_at,
                    up.contact_email, up.portfolio_link, up.profile_url,
                    up.social_links, up.activity_status, up.profile_visibility,
                    up.verified_badge, up.accent_color, up.theme_preference,
                    up.updated_at AS profile_updated_at
             FROM users u
             JOIN user_profiles up ON up.user_id = u.id
             WHERE u.env_id = $1
               AND lower(u.username) = lower($2)
               AND u.account_status = 'active'
             LIMIT 1`,
            [tenant.env_id, cleanUsername],
        );

        if (rows.length > 0) {
            const row = rows[0];
            if (row.profile_visibility === "private") {
                return {
                    redirect: false,
                    profile: {
                        userId: row.id,
                        username: row.username,
                        displayName: row.display_name,
                        profilePicture: row.profile_picture,
                        verifiedBadge: Boolean(row.verified_badge),
                        profileVisibility: "private",
                        message: "This user profile is private",
                    },
                };
            }

            return {
                redirect: false,
                profile: this._formatPublicProfile(row),
            };
        }

        // Check 30-day username_history for an active redirect notice
        const historyRes = await pool.query(
            `SELECT uh.old_username, uh.new_username, uh.reserved_until, u.username AS current_username
             FROM username_history uh
             JOIN users u ON u.id = uh.user_id
             WHERE uh.env_id = $1
               AND lower(uh.old_username) = lower($2)
               AND uh.reserved_until > NOW()
               AND u.account_status = 'active'
             ORDER BY uh.reserved_until DESC
             LIMIT 1`,
            [tenant.env_id, cleanUsername],
        );

        if (historyRes.rows.length > 0) {
            const h = historyRes.rows[0];
            return {
                redirect: true,
                oldUsername: h.old_username,
                newUsername: h.current_username || h.new_username,
                reservedUntil: h.reserved_until,
                message: `Username "${h.old_username}" was changed to "${h.current_username || h.new_username}".`,
            };
        }

        throw new NotFoundError({ message: "User profile not found" });
    };

    updateProfile = async ({ tenant, userId, payload, ip, userAgent }) => {
        const user = await this._loadUserWithProfile(pool, {
            envId: tenant.env_id,
            userId,
        });
        this._ensureActive(user);

        const profileMap = {
            firstName: "first_name",
            lastName: "last_name",
            displayName: "display_name",
            profilePicture: "profile_picture",
            coverPicture: "cover_picture",
            designation: "designation",
            about: "about",
            pronouns: "pronouns",
            dateOfBirth: "date_of_birth",
            state: "state",
            country: "country",
            locale: "locale",
            timezone: "timezone",
            contactEmail: "contact_email",
            portfolioLink: "portfolio_link",
            profileUrl: "profile_url",
            socialLinks: "social_links",
            activityStatus: "activity_status",
            profileVisibility: "profile_visibility",
            accentColor: "accent_color",
            themePreference: "theme_preference",
        };

        const setClauses = [];
        const params = [userId, tenant.env_id];

        for (const [jsKey, col] of Object.entries(profileMap)) {
            if (payload[jsKey] !== undefined) {
                const rawVal = payload[jsKey];
                const dbVal =
                    jsKey === "socialLinks"
                        ? JSON.stringify(rawVal)
                        : rawVal === ""
                          ? null
                          : rawVal;
                params.push(dbVal);
                const cast = jsKey === "socialLinks" ? "::jsonb" : "";
                setClauses.push(`${col} = $${params.length}${cast}`);
            }
        }

        const client = await pool.connect();
        let committed = false;
        try {
            await client.query("BEGIN");

            if (setClauses.length > 0) {
                setClauses.push("updated_at = NOW()");
                await client.query(
                    `UPDATE user_profiles
                     SET ${setClauses.join(", ")}
                     WHERE user_id = $1 AND env_id = $2`,
                    params,
                );
            }

            if (payload.publicMetadata !== undefined) {
                await client.query(
                    `UPDATE users
                     SET public_metadata = $3::jsonb, updated_at = NOW()
                     WHERE id = $1 AND env_id = $2`,
                    [userId, tenant.env_id, JSON.stringify(payload.publicMetadata)],
                );
            }

            await logAudit(client, {
                envId: tenant.env_id,
                userId,
                eventType: "profile.updated",
                ip,
                ua: userAgent,
                metadata: { fields: Object.keys(payload) },
            });

            await client.query("COMMIT");
            committed = true;

            const updated = await this._loadUserWithProfile(pool, {
                envId: tenant.env_id,
                userId,
            });
            return {
                profile: this._formatPublicProfile(updated),
                message: "Profile updated successfully",
            };
        } catch (err) {
            if (!committed) {
                await client.query("ROLLBACK");
            }
            throw err;
        } finally {
            client.release();
        }
    };

    // =========================================================================
    // 2. USERNAME UPDATE (30-Day Cooldown, Hold & Owner Reclaim; Keeps Sessions)
    // =========================================================================

    updateUsername = async ({ tenant, userId, username, ip, userAgent }) => {
        if (tenant.auth_config?.username?.enabled === false) {
            throw new ForbiddenError({
                message: "Usernames are disabled for this application",
            });
        }

        const cooldownDays = Number(
            tenant.auth_config?.username?.cooldown_days ??
                DEFAULT_USERNAME_COOLDOWN_DAYS,
        );

        const client = await pool.connect();
        let committed = false;
        try {
            await client.query("BEGIN");
            await purgeExpiredDeletedUsers(client, tenant.env_id);

            const user = await this._loadUserWithProfile(client, {
                envId: tenant.env_id,
                userId,
            });
            this._ensureActive(user);

            const cleanNew = username.trim();
            if (
                user.username &&
                user.username.toLowerCase() === cleanNew.toLowerCase()
            ) {
                throw new BadRequestError({
                    message: "New username must be different from your current username",
                });
            }

            // Check whether this user is reclaiming one of their own held old usernames
            const reclaimCheck = await client.query(
                `SELECT id FROM username_history
                 WHERE env_id = $1 AND user_id = $2
                   AND lower(old_username) = lower($3)
                   AND reserved_until > NOW()
                 LIMIT 1`,
                [tenant.env_id, userId, cleanNew],
            );
            const isReclaimingOwnOldHandle = reclaimCheck.rows.length > 0;

            // Enforce cooldown between username changes (skipped on first-time set or self-reclaim)
            if (
                user.username &&
                user.username_changed_at &&
                cooldownDays > 0 &&
                !isReclaimingOwnOldHandle
            ) {
                const nextEligibleAt = new Date(
                    new Date(user.username_changed_at).getTime() +
                        cooldownDays * 24 * 60 * 60 * 1000,
                );
                if (nextEligibleAt > new Date()) {
                    throw new TooManyRequestsError({
                        message: `You can change your username again on ${nextEligibleAt.toISOString()} (${cooldownDays}-day cooldown).`,
                    });
                }
            }

            // Check uniqueness against active users
            const taken = await client.query(
                `SELECT id FROM users
                 WHERE env_id = $1 AND lower(username) = lower($2) AND id <> $3
                 LIMIT 1`,
                [tenant.env_id, cleanNew, userId],
            );
            if (taken.rows.length > 0) {
                throw new ConflictError({ message: "Username is already taken" });
            }

            // Check 30-day hold against other users
            const heldByOther = await client.query(
                `SELECT user_id, reserved_until FROM username_history
                 WHERE env_id = $1
                   AND lower(old_username) = lower($2)
                   AND reserved_until > NOW()
                   AND user_id <> $3
                 LIMIT 1`,
                [tenant.env_id, cleanNew, userId],
            );
            if (heldByOther.rows.length > 0) {
                throw new ConflictError({
                    message:
                        "Username is temporarily reserved by its previous owner",
                });
            }

            const now = new Date();
            const reservedUntil = new Date(
                now.getTime() + cooldownDays * 24 * 60 * 60 * 1000,
            );

            if (user.username) {
                await client.query(
                    `INSERT INTO username_history (
                         env_id, user_id, old_username, new_username, reserved_until
                     )
                     VALUES ($1, $2, $3, $4, $5)`,
                    [
                        tenant.env_id,
                        userId,
                        user.username,
                        cleanNew,
                        reservedUntil,
                    ],
                );
            }

            await client.query(
                `UPDATE users
                 SET username = $3,
                     username_changed_at = $4,
                     updated_at = NOW()
                 WHERE id = $1 AND env_id = $2`,
                [userId, tenant.env_id, cleanNew, now],
            );

            await logAudit(client, {
                envId: tenant.env_id,
                userId,
                eventType: "username.updated",
                ip,
                ua: userAgent,
                metadata: { oldUsername: user.username, newUsername: cleanNew },
            });

            await client.query("COMMIT");
            committed = true;

            return {
                username: cleanNew,
                previousUsername: user.username,
                previousUsernameReservedUntil: user.username
                    ? reservedUntil.toISOString()
                    : null,
                cooldownDays,
                message: "Username updated successfully",
            };
        } catch (err) {
            if (!committed) {
                await client.query("ROLLBACK");
            }
            throw err;
        } finally {
            client.release();
        }
    };

    // =========================================================================
    // 3. PRIMARY EMAIL CHANGE (x-email-change-token + Rotate Current & Revoke Others)
    // =========================================================================

    requestEmailChangeOtp = async ({ tenant, userId, password }) => {
        const user = await this._loadUserWithProfile(pool, {
            envId: tenant.env_id,
            userId,
        });
        this._ensureActive(user);
        await this._verifyPasswordIfPresent(user, password);

        const otp = generateOTP({ length: 6, asString: true });
        const otpTtlSec = Number(env.OTP_TTL_SECONDS || 300);

        await redis.set(
            this._emailChangeCurOtpKey(tenant.env_id, userId),
            JSON.stringify({ otpHash: hashToken(otp), attempts: 0 }),
            "EX",
            otpTtlSec,
        );

        await MailService.sendEmail({
            to: user.primary_email,
            otp,
            subject: MAIL_SUBJECTS.EMAIL_UPDATE,
            purposeText: MAIL_PURPOSES.EMAIL_UPDATE,
            expiryMinutes: Math.ceil(otpTtlSec / 60),
        });

        return {
            expiresInSeconds: otpTtlSec,
            message: "Verification OTP sent to your current primary email",
        };
    };

    verifyEmailChangeCurrentOtp = async ({ tenant, userId, otp }) => {
        const user = await this._loadUserWithProfile(pool, {
            envId: tenant.env_id,
            userId,
        });
        this._ensureActive(user);

        const curKey = this._emailChangeCurOtpKey(tenant.env_id, userId);
        await this._verifyOtpRecord(curKey, otp, {
            expiredMessage: "Current email verification OTP has expired",
            invalidMessage: "Invalid OTP",
        });
        await redis.del(curKey);

        const ptrKey = this._emailChangeActivePtrKey(tenant.env_id, userId);
        const existingToken = await redis.get(ptrKey);
        if (existingToken) {
            await redis.del(this._emailChangeSessionKey(existingToken));
        }

        const emailChangeToken = crypto.randomUUID();
        const ttlSec = Number(env.EMAIL_CHANGE_TTL_SECONDS || 600);
        const now = new Date();
        const expiresAt = new Date(now.getTime() + ttlSec * 1000);

        const payload = {
            envId: tenant.env_id,
            userId,
            verifiedCurrent: true,
            pendingNewEmail: null,
            newEmailOtpHash: null,
            attempts: 0,
            startedAt: now.toISOString(),
            expiresAt: expiresAt.toISOString(),
        };

        await redis.set(
            this._emailChangeSessionKey(emailChangeToken),
            JSON.stringify(payload),
            "EX",
            ttlSec,
        );
        await redis.set(ptrKey, emailChangeToken, "EX", ttlSec);

        return {
            emailChangeToken,
            startedAt: payload.startedAt,
            expiresAt: payload.expiresAt,
            expiresInSeconds: ttlSec,
            message:
                "Current email verified. Send x-email-change-token header to add and verify your new email.",
        };
    };

    _loadEmailChangeSession = async ({ envId, userId, emailChangeToken }) => {
        const sessionKey = this._emailChangeSessionKey(emailChangeToken);
        const raw = await redis.get(sessionKey);
        if (!raw) {
            throw new ExpiredSessionError({
                message: "Email change session has expired or is invalid",
            });
        }
        const session = JSON.parse(raw);
        if (
            session.userId !== userId ||
            session.envId !== envId ||
            !session.verifiedCurrent
        ) {
            throw new ForbiddenError({
                message: "Email change session does not belong to this account",
            });
        }
        const ttl = await redis.ttl(sessionKey);
        if (ttl <= 0) {
            throw new ExpiredSessionError({
                message: "Email change session has expired",
            });
        }
        return { sessionKey, session, ttl };
    };

    addNewEmailForChange = async ({
        tenant,
        userId,
        email,
        emailChangeToken,
    }) => {
        const user = await this._loadUserWithProfile(pool, {
            envId: tenant.env_id,
            userId,
        });
        this._ensureActive(user);

        const { sessionKey, session, ttl } = await this._loadEmailChangeSession(
            { envId: tenant.env_id, userId, emailChangeToken },
        );

        const normalizedNew = this._normalizeEmail(email);
        if (normalizedNew === this._normalizeEmail(user.primary_email)) {
            throw new BadRequestError({
                message: "New email must be different from your current email",
            });
        }

        const dup = await pool.query(
            `SELECT 1 FROM user_emails
             WHERE env_id = $1 AND lower(email) = lower($2)
             LIMIT 1`,
            [tenant.env_id, normalizedNew],
        );
        if (dup.rows.length > 0) {
            throw new ConflictError({
                message: "This email address is already in use",
            });
        }

        const otp = generateOTP({ length: 6, asString: true });
        session.pendingNewEmail = normalizedNew;
        session.newEmailOtpHash = hashToken(otp);
        session.attempts = 0;

        await redis.set(sessionKey, JSON.stringify(session), "EX", ttl);

        await MailService.sendEmail({
            to: normalizedNew,
            otp,
            subject: MAIL_SUBJECTS.EMAIL_UPDATE,
            purposeText: "verify your new primary email address",
            expiryMinutes: Math.max(1, Math.ceil(ttl / 60)),
        });

        return {
            email: normalizedNew,
            expiresAt: session.expiresAt,
            expiresInSeconds: ttl,
            message: "Verification OTP sent to your new email address",
        };
    };

    verifyNewEmailForChange = async ({
        tenant,
        userId,
        currentSessionId,
        currentFamilyId,
        otp,
        emailChangeToken,
        ip,
        userAgent,
    }) => {
        const user = await this._loadUserWithProfile(pool, {
            envId: tenant.env_id,
            userId,
        });
        this._ensureActive(user);

        const { sessionKey, session, ttl } = await this._loadEmailChangeSession(
            { envId: tenant.env_id, userId, emailChangeToken },
        );

        if (!session.pendingNewEmail || !session.newEmailOtpHash) {
            throw new BadRequestError({
                message: "Add a new email before verifying",
            });
        }

        if (session.attempts >= env.MAX_OTP_ATTEMPTS) {
            session.pendingNewEmail = null;
            session.newEmailOtpHash = null;
            session.attempts = 0;
            await redis.set(sessionKey, JSON.stringify(session), "EX", ttl);
            throw new TooManyRequestsError({
                message:
                    "Too many invalid OTP attempts. Request a new OTP or enter another email.",
            });
        }

        if (hashToken(otp) !== session.newEmailOtpHash) {
            session.attempts += 1;
            await redis.set(sessionKey, JSON.stringify(session), "EX", ttl);
            throw new BadRequestError({ message: "Invalid OTP" });
        }

        const newEmail = session.pendingNewEmail;
        const oldEmail = user.primary_email;

        const client = await pool.connect();
        let committed = false;
        try {
            await client.query("BEGIN");

            const dup = await client.query(
                `SELECT 1 FROM user_emails
                 WHERE env_id = $1 AND lower(email) = lower($2)
                 LIMIT 1`,
                [tenant.env_id, newEmail],
            );
            if (dup.rows.length > 0) {
                throw new ConflictError({
                    message: "This email address is already in use",
                });
            }

            await client.query(
                `UPDATE user_emails
                 SET email = $3, is_verified = true, verified_at = NOW()
                 WHERE user_id = $1 AND env_id = $2 AND email_type = 'primary'`,
                [userId, tenant.env_id, newEmail],
            );

            await client.query(
                `UPDATE users SET updated_at = NOW() WHERE id = $1 AND env_id = $2`,
                [userId, tenant.env_id],
            );

            // Keep current session active (rotated) and immediately revoke all other devices
            const rotated = await this._rotateCurrentAndOptionallyRevokeOthers(
                client,
                {
                    tenant,
                    user: { ...user, primary_email: newEmail },
                    currentSessionId,
                    currentFamilyId,
                    signOutOtherDevices: true,
                    reason: "email_changed",
                    ip,
                    userAgent,
                },
            );

            await logAudit(client, {
                envId: tenant.env_id,
                userId,
                eventType: "email.primary_changed",
                ip,
                ua: userAgent,
                metadata: { oldEmail, newEmail },
            });

            await createSecurityNotification(client, {
                envId: tenant.env_id,
                userId,
                title: "Primary email address updated",
                message: `Your primary email was changed from ${oldEmail} to ${newEmail}. All other sessions were signed out.`,
                channel: "both",
                emailTo: newEmail,
            });

            await client.query("COMMIT");
            committed = true;

            await redis.del(sessionKey);
            await redis.del(this._emailChangeActivePtrKey(tenant.env_id, userId));

            return {
                ...rotated,
                email: newEmail,
                message:
                    "Primary email updated. Current session rotated and all other devices were signed out.",
            };
        } catch (err) {
            if (!committed) {
                await client.query("ROLLBACK");
            }
            throw err;
        } finally {
            client.release();
        }
    };

    // =========================================================================
    // 4. SECONDARY & RECOVERY EMAILS (Max 1 Each)
    // =========================================================================

    requestExtraEmailOtp = async ({ tenant, userId, email, emailType }) => {
        const user = await this._loadUserWithProfile(pool, {
            envId: tenant.env_id,
            userId,
        });
        this._ensureActive(user);

        const normalized = this._normalizeEmail(email);
        const dup = await pool.query(
            `SELECT user_id, email_type FROM user_emails
             WHERE env_id = $1 AND lower(email) = lower($2)
             LIMIT 1`,
            [tenant.env_id, normalized],
        );
        if (dup.rows.length > 0) {
            throw new ConflictError({
                message: "This email address is already registered in this application",
            });
        }

        const otp = generateOTP({ length: 6, asString: true });
        const otpTtlSec = Number(env.OTP_TTL_SECONDS || 300);

        await redis.set(
            this._extraEmailOtpKey(tenant.env_id, userId, emailType),
            JSON.stringify({
                email: normalized,
                emailType,
                otpHash: hashToken(otp),
                attempts: 0,
            }),
            "EX",
            otpTtlSec,
        );

        await MailService.sendEmail({
            to: normalized,
            otp,
            subject: `Verify your ${emailType} email address`,
            purposeText: `verify this address as your ${emailType} email`,
            expiryMinutes: Math.ceil(otpTtlSec / 60),
        });

        return {
            email: normalized,
            emailType,
            expiresInSeconds: otpTtlSec,
            message: `Verification OTP sent to ${normalized}`,
        };
    };

    verifyExtraEmail = async ({
        tenant,
        userId,
        email,
        emailType,
        otp,
        ip,
        userAgent,
    }) => {
        const user = await this._loadUserWithProfile(pool, {
            envId: tenant.env_id,
            userId,
        });
        this._ensureActive(user);

        const normalized = this._normalizeEmail(email);
        const key = this._extraEmailOtpKey(tenant.env_id, userId, emailType);
        const record = await this._verifyOtpRecord(key, otp);

        if (record.email !== normalized || record.emailType !== emailType) {
            throw new BadRequestError({
                message: "Email or emailType does not match pending verification",
            });
        }

        const client = await pool.connect();
        let committed = false;
        try {
            await client.query("BEGIN");

            const dup = await client.query(
                `SELECT 1 FROM user_emails
                 WHERE env_id = $1 AND lower(email) = lower($2)
                 LIMIT 1`,
                [tenant.env_id, normalized],
            );
            if (dup.rows.length > 0) {
                throw new ConflictError({
                    message: "This email address is already in use",
                });
            }

            const { rows } = await client.query(
                `INSERT INTO user_emails (env_id, user_id, email, email_type, is_verified, verified_at)
                 VALUES ($1, $2, $3, $4, true, NOW())
                 ON CONFLICT (user_id, email_type)
                 DO UPDATE SET email = EXCLUDED.email, is_verified = true, verified_at = NOW()
                 RETURNING id, email, email_type, is_verified, verified_at`,
                [tenant.env_id, userId, normalized, emailType],
            );

            if (emailType === "recovery") {
                await client.query(
                    `INSERT INTO user_recovery_methods (env_id, user_id, recovery_type, is_enabled)
                     VALUES ($1, $2, 'recovery_email', true)
                     ON CONFLICT (user_id, recovery_type)
                     DO UPDATE SET is_enabled = true, configured_at = NOW()`,
                    [tenant.env_id, userId],
                );
            }

            await logAudit(client, {
                envId: tenant.env_id,
                userId,
                eventType: `email.${emailType}_verified`,
                ip,
                ua: userAgent,
                metadata: { email: normalized },
            });

            await client.query("COMMIT");
            committed = true;
            await redis.del(key);

            return {
                email: rows[0],
                message: `${emailType} email verified and saved`,
            };
        } catch (err) {
            if (!committed) {
                await client.query("ROLLBACK");
            }
            throw err;
        } finally {
            client.release();
        }
    };

    removeExtraEmail = async ({ tenant, userId, emailType, ip, userAgent }) => {
        if (emailType !== "secondary" && emailType !== "recovery") {
            throw new BadRequestError({
                message: "Only 'secondary' or 'recovery' emails can be removed",
            });
        }

        const { rowCount } = await pool.query(
            `DELETE FROM user_emails
             WHERE user_id = $1 AND env_id = $2 AND email_type = $3`,
            [userId, tenant.env_id, emailType],
        );

        if (rowCount === 0) {
            throw new NotFoundError({
                message: `No ${emailType} email found on this account`,
            });
        }

        if (emailType === "recovery") {
            await pool.query(
                `UPDATE user_recovery_methods
                 SET is_enabled = false
                 WHERE user_id = $1 AND env_id = $2 AND recovery_type = 'recovery_email'`,
                [userId, tenant.env_id],
            );
        }

        await logAudit(pool, {
            envId: tenant.env_id,
            userId,
            eventType: `email.${emailType}_removed`,
            ip,
            ua: userAgent,
        });

        return { message: `${emailType} email removed` };
    };

    // =========================================================================
    // 5. CONTACT NUMBER (Unique per Env, Verified via Free Email OTP)
    // =========================================================================

    requestPhoneVerificationOtp = async ({ tenant, userId, contactNumber }) => {
        const user = await this._loadUserWithProfile(pool, {
            envId: tenant.env_id,
            userId,
        });
        this._ensureActive(user);

        const normalizedPhone = this._normalizePhone(contactNumber);

        const dup = await pool.query(
            `SELECT user_id FROM user_profiles
             WHERE env_id = $1 AND contact_number = $2 AND user_id <> $3
             LIMIT 1`,
            [tenant.env_id, normalizedPhone, userId],
        );
        if (dup.rows.length > 0) {
            throw new ConflictError({
                message: "This phone number is already associated with another account",
            });
        }

        const otp = generateOTP({ length: 6, asString: true });
        const otpTtlSec = Number(env.OTP_TTL_SECONDS || 300);

        await redis.set(
            this._phoneOtpKey(tenant.env_id, userId),
            JSON.stringify({
                contactNumber: normalizedPhone,
                otpHash: hashToken(otp),
                attempts: 0,
            }),
            "EX",
            otpTtlSec,
        );

        await MailService.sendEmail({
            to: user.primary_email,
            otp,
            subject: "Verify your phone number update",
            purposeText: `confirm adding phone number ${normalizedPhone} to your account`,
            expiryMinutes: Math.ceil(otpTtlSec / 60),
        });

        return {
            contactNumber: normalizedPhone,
            expiresInSeconds: otpTtlSec,
            message:
                "Phone verification OTP sent to your primary email address",
        };
    };

    verifyPhoneNumber = async ({
        tenant,
        userId,
        currentSessionId,
        currentFamilyId,
        contactNumber,
        otp,
        ip,
        userAgent,
    }) => {
        const user = await this._loadUserWithProfile(pool, {
            envId: tenant.env_id,
            userId,
        });
        this._ensureActive(user);

        const normalizedPhone = this._normalizePhone(contactNumber);
        const key = this._phoneOtpKey(tenant.env_id, userId);
        const record = await this._verifyOtpRecord(key, otp);

        if (record.contactNumber !== normalizedPhone) {
            throw new BadRequestError({
                message: "Phone number does not match the pending OTP request",
            });
        }

        const client = await pool.connect();
        let committed = false;
        try {
            await client.query("BEGIN");

            const dup = await client.query(
                `SELECT user_id FROM user_profiles
                 WHERE env_id = $1 AND contact_number = $2 AND user_id <> $3
                 LIMIT 1`,
                [tenant.env_id, normalizedPhone, userId],
            );
            if (dup.rows.length > 0) {
                throw new ConflictError({
                    message:
                        "This phone number is already associated with another account",
                });
            }

            await client.query(
                `UPDATE user_profiles
                 SET contact_number = $3,
                     contact_number_verified = true,
                     contact_number_verified_at = NOW(),
                     updated_at = NOW()
                 WHERE user_id = $1 AND env_id = $2`,
                [userId, tenant.env_id, normalizedPhone],
            );

            const rotated = await this._rotateCurrentAndOptionallyRevokeOthers(
                client,
                {
                    tenant,
                    user,
                    currentSessionId,
                    currentFamilyId,
                    signOutOtherDevices: true,
                    reason: "phone_changed",
                    ip,
                    userAgent,
                },
            );

            await logAudit(client, {
                envId: tenant.env_id,
                userId,
                eventType: "phone.verified",
                ip,
                ua: userAgent,
                metadata: { contactNumber: normalizedPhone },
            });

            await createSecurityNotification(client, {
                envId: tenant.env_id,
                userId,
                title: "Contact phone number updated",
                message: `Your verified phone number was updated to ${normalizedPhone}. All other sessions were signed out.`,
                channel: "both",
                emailTo: user.primary_email,
            });

            await client.query("COMMIT");
            committed = true;
            await redis.del(key);

            return {
                ...rotated,
                contactNumber: normalizedPhone,
                message:
                    "Phone number verified. Current session rotated and all other devices were signed out.",
            };
        } catch (err) {
            if (!committed) {
                await client.query("ROLLBACK");
            }
            throw err;
        } finally {
            client.release();
        }
    };

    removePhoneNumber = async ({ tenant, userId, ip, userAgent }) => {
        await pool.query(
            `UPDATE user_profiles
             SET contact_number = NULL,
                 contact_number_verified = false,
                 contact_number_verified_at = NULL,
                 updated_at = NOW()
             WHERE user_id = $1 AND env_id = $2`,
            [userId, tenant.env_id],
        );

        await logAudit(pool, {
            envId: tenant.env_id,
            userId,
            eventType: "phone.removed",
            ip,
            ua: userAgent,
        });

        return { message: "Contact phone number removed" };
    };

    // =========================================================================
    // 6. VOLUNTARY PASSWORD CHANGE (Keep Current Rotated + Sign Out Others Option)
    // =========================================================================

    requestPasswordChangeOtp = async ({ tenant, userId, password }) => {
        const user = await this._loadUserWithProfile(pool, {
            envId: tenant.env_id,
            userId,
        });
        this._ensureActive(user);
        await this._verifyPasswordIfPresent(user, password);

        const otp = generateOTP({ length: 6, asString: true });
        const otpTtlSec = Number(env.OTP_TTL_SECONDS || 300);

        await redis.set(
            this._pwdChangeOtpKey(tenant.env_id, userId),
            JSON.stringify({ otpHash: hashToken(otp), attempts: 0 }),
            "EX",
            otpTtlSec,
        );

        await MailService.sendEmail({
            to: user.primary_email,
            otp,
            subject: "Confirm your password change",
            purposeText: "confirm updating your account password",
            expiryMinutes: Math.ceil(otpTtlSec / 60),
        });

        return {
            expiresInSeconds: otpTtlSec,
            message: "Password change verification OTP sent to your primary email",
        };
    };

    verifyAndUpdatePassword = async ({
        tenant,
        userId,
        currentSessionId,
        currentFamilyId,
        otp,
        newPassword,
        signOutOtherDevices = true,
        ip,
        userAgent,
    }) => {
        const user = await this._loadUserWithProfile(pool, {
            envId: tenant.env_id,
            userId,
        });
        this._ensureActive(user);

        const key = this._pwdChangeOtpKey(tenant.env_id, userId);
        await this._verifyOtpRecord(key, otp, {
            expiredMessage: "Password change OTP has expired or was not requested",
            invalidMessage: "Invalid OTP",
        });

        const hashedPassword = await bcrypt.hash(
            newPassword,
            env.BCRYPT_ROUNDS || 12,
        );

        const client = await pool.connect();
        let committed = false;
        try {
            await client.query("BEGIN");

            await client.query(
                `UPDATE users
                 SET hashed_password = $3, updated_at = NOW()
                 WHERE id = $1 AND env_id = $2`,
                [userId, tenant.env_id, hashedPassword],
            );

            const rotated = await this._rotateCurrentAndOptionallyRevokeOthers(
                client,
                {
                    tenant,
                    user,
                    currentSessionId,
                    currentFamilyId,
                    signOutOtherDevices,
                    reason: "password_changed",
                    ip,
                    userAgent,
                },
            );

            await logAudit(client, {
                envId: tenant.env_id,
                userId,
                eventType: "password.changed",
                ip,
                ua: userAgent,
                metadata: { signOutOtherDevices },
            });

            await createSecurityNotification(client, {
                envId: tenant.env_id,
                userId,
                title: "Your password was changed",
                message: signOutOtherDevices
                    ? "Your password was updated and all other devices were signed out."
                    : "Your password was updated from your active session.",
                channel: "both",
                emailTo: user.primary_email,
            });

            await client.query("COMMIT");
            committed = true;
            await redis.del(key);

            return {
                ...rotated,
                signedOutOtherDevices: signOutOtherDevices,
                message: signOutOtherDevices
                    ? "Password updated. Current session rotated and all other devices were signed out."
                    : "Password updated and current session rotated.",
            };
        } catch (err) {
            if (!committed) {
                await client.query("ROLLBACK");
            }
            throw err;
        } finally {
            client.release();
        }
    };

    // =========================================================================
    // 7. ACCOUNT DELETION (30-Day Grace Window) & RESTORE
    // =========================================================================

    requestAccountDeletionOtp = async ({ tenant, userId, password }) => {
        const user = await this._loadUserWithProfile(pool, {
            envId: tenant.env_id,
            userId,
        });
        this._ensureActive(user);
        await this._verifyPasswordIfPresent(user, password);

        const otp = generateOTP({ length: 6, asString: true });
        const otpTtlSec = Number(env.OTP_TTL_SECONDS || 300);

        await redis.set(
            this._deleteAccountOtpKey(tenant.env_id, userId),
            JSON.stringify({ otpHash: hashToken(otp), attempts: 0 }),
            "EX",
            otpTtlSec,
        );

        await MailService.sendEmail({
            to: user.primary_email,
            otp,
            subject: "Confirm account deletion",
            purposeText: `schedule your account for ${env.DELETION_GRACE_DAYS}-day deletion`,
            expiryMinutes: Math.ceil(otpTtlSec / 60),
        });

        return {
            expiresInSeconds: otpTtlSec,
            message: "Account deletion OTP sent to your primary email",
        };
    };

    verifyAccountDeletion = async ({ tenant, userId, otp, ip, userAgent }) => {
        const user = await this._loadUserWithProfile(pool, {
            envId: tenant.env_id,
            userId,
        });
        this._ensureActive(user);

        const key = this._deleteAccountOtpKey(tenant.env_id, userId);
        await this._verifyOtpRecord(key, otp, {
            expiredMessage:
                "Account deletion OTP has expired or was not requested",
            invalidMessage: "Invalid OTP",
        });

        const deletedAt = new Date();
        const deletionScheduledFor = new Date(
            deletedAt.getTime() +
                (env.DELETION_GRACE_DAYS || 30) * 24 * 60 * 60 * 1000,
        );

        const client = await pool.connect();
        let committed = false;
        try {
            await client.query("BEGIN");

            const { rows } = await client.query(
                `UPDATE users
                 SET account_status = 'deleted',
                     deleted_at = $3,
                     deletion_scheduled_for = $4,
                     updated_at = NOW()
                 WHERE id = $1 AND env_id = $2 AND account_status = 'active'
                 RETURNING id, account_status, deleted_at, deletion_scheduled_for`,
                [userId, tenant.env_id, deletedAt, deletionScheduledFor],
            );

            if (rows.length === 0) {
                throw new BadRequestError({
                    message: "Account is already scheduled for deletion or inactive",
                });
            }

            await client.query(
                `UPDATE user_sessions
                 SET is_revoked = true, revoked_reason = 'account_deletion_scheduled'
                 WHERE user_id = $1 AND env_id = $2 AND is_revoked = false`,
                [userId, tenant.env_id],
            );

            await logAudit(client, {
                envId: tenant.env_id,
                userId,
                eventType: "account.deletion_scheduled",
                ip,
                ua: userAgent,
                metadata: {
                    deletionScheduledFor: deletionScheduledFor.toISOString(),
                },
            });

            await createSecurityNotification(client, {
                envId: tenant.env_id,
                userId,
                title: "Account scheduled for deletion",
                message: `Your account is scheduled for permanent deletion on ${deletionScheduledFor.toISOString()}. Sign in before then to cancel deletion.`,
                channel: "both",
                emailTo: user.primary_email,
            });

            await client.query("COMMIT");
            committed = true;
            await redis.del(key);

            return {
                user: {
                    id: rows[0].id,
                    accountStatus: rows[0].account_status,
                    deletedAt: rows[0].deleted_at,
                    deletionScheduledFor: rows[0].deletion_scheduled_for,
                },
                message: `Account scheduled for deletion on ${deletionScheduledFor.toISOString()}. All active sessions have been signed out.`,
            };
        } catch (err) {
            if (!committed) {
                await client.query("ROLLBACK");
            }
            throw err;
        } finally {
            client.release();
        }
    };

    cancelAccountDeletion = async ({ tenant, userId, ip, userAgent }) => {
        const user = await this._loadUserWithProfile(pool, {
            envId: tenant.env_id,
            userId,
        });

        if (user.account_status !== "deleted") {
            throw new BadRequestError({
                message: "Account is not in a pending deletion state",
            });
        }

        if (
            user.deletion_scheduled_for &&
            new Date(user.deletion_scheduled_for) <= new Date()
        ) {
            await purgeExpiredDeletedUsers(pool, tenant.env_id);
            throw new ForbiddenError({
                message: "The 30-day cancellation window has already passed",
            });
        }

        const { rows } = await pool.query(
            `UPDATE users
             SET account_status = 'active',
                 deleted_at = NULL,
                 deletion_scheduled_for = NULL,
                 updated_at = NOW()
             WHERE id = $1 AND env_id = $2 AND account_status = 'deleted'
             RETURNING id, username, account_status, updated_at`,
            [userId, tenant.env_id],
        );

        await logAudit(pool, {
            envId: tenant.env_id,
            userId,
            eventType: "account.deletion_cancelled",
            ip,
            ua: userAgent,
        });

        return {
            user: {
                id: rows[0].id,
                username: rows[0].username,
                accountStatus: rows[0].account_status,
                updatedAt: rows[0].updated_at,
            },
            message: "Account deletion cancelled. Your account is active again.",
        };
    };
}

export const userMeServices = new UserMeServicesClass();
