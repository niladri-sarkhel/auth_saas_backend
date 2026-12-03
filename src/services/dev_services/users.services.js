// src/services/dev_services/users.services.js

import { env, pool } from "#config";
import { BadRequestError, NotFoundError } from "#errors";
import { devAppsServices } from "./apps.services.js";
import {
    createSecurityNotification,
    formatLastActive,
    logAudit,
    purgeExpiredDeletedUsers,
} from "../userAudit.helpers.js";

const UUID_REGEX =
    /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;

export class DevUsersServicesClass {
    _assertUuid = (value, label = "ID") => {
        if (typeof value !== "string" || !UUID_REGEX.test(value.trim())) {
            throw new BadRequestError({ message: `Invalid ${label} format` });
        }
        return value.trim();
    };

    _parsePagination = (limitRaw, offsetRaw, maxLimit = 100) => {
        const limit = Math.min(
            maxLimit,
            Math.max(1, Number.parseInt(limitRaw, 10) || 20),
        );
        const offset = Math.max(0, Number.parseInt(offsetRaw, 10) || 0);
        return { limit, offset };
    };

    _resolveDevEnv = async ({
        developerId,
        appId,
        envId,
        requireActiveApp = false,
    }) => {
        const { app, environment } = await devAppsServices._loadOwnedEnvironment(
            pool,
            { developerId, appId, envId, requireActiveApp },
        );
        return { app, environment };
    };

    listEnvUsers = async ({
        developerId,
        appId,
        envId,
        status,
        search,
        limit,
        offset,
    }) => {
        const { environment } = await this._resolveDevEnv({
            developerId,
            appId,
            envId,
            requireActiveApp: false,
        });

        await purgeExpiredDeletedUsers(pool, environment.id);

        const page = this._parsePagination(limit, offset, 100);
        const params = [environment.id];
        const clauses = ["u.env_id = $1"];

        if (status && typeof status === "string" && status.trim()) {
            params.push(status.trim());
            clauses.push(`u.account_status = $${params.length}`);
        }

        if (search && typeof search === "string" && search.trim()) {
            params.push(`%${search.trim().toLowerCase()}%`);
            clauses.push(
                `(lower(COALESCE(u.username, '')) LIKE $${params.length} OR lower(COALESCE(pe.email, '')) LIKE $${params.length} OR lower(COALESCE(up.display_name, '')) LIKE $${params.length})`,
            );
        }

        const whereSql = clauses.join(" AND ");

        const countRes = await pool.query(
            `SELECT COUNT(*)::int AS total
             FROM users u
             LEFT JOIN user_profiles up ON up.user_id = u.id
             LEFT JOIN user_emails pe
               ON pe.user_id = u.id AND pe.email_type = 'primary'
             WHERE ${whereSql}`,
            params,
        );

        const dataParams = [...params, page.limit, page.offset];
        const { rows } = await pool.query(
            `SELECT u.id, u.username, u.account_status, u.mfa_enabled,
                    u.last_active_at, u.deleted_at, u.deletion_scheduled_for,
                    u.account_created_at,
                    up.first_name, up.last_name, up.display_name,
                    up.profile_picture, up.profile_visibility,
                    pe.email AS primary_email, pe.is_verified AS email_verified
             FROM users u
             LEFT JOIN user_profiles up ON up.user_id = u.id
             LEFT JOIN user_emails pe
               ON pe.user_id = u.id AND pe.email_type = 'primary'
             WHERE ${whereSql}
             ORDER BY u.account_created_at DESC
             LIMIT $${dataParams.length - 1} OFFSET $${dataParams.length}`,
            dataParams,
        );

        return {
            envId: environment.id,
            envType: environment.env_type,
            users: rows.map((r) => ({
                id: r.id,
                email: r.primary_email,
                emailVerified: Boolean(r.email_verified),
                username: r.username,
                firstName: r.first_name,
                lastName: r.last_name,
                displayName: r.display_name,
                profilePicture: r.profile_picture,
                profileVisibility: r.profile_visibility,
                accountStatus: r.account_status,
                mfaEnabled: Boolean(r.mfa_enabled),
                lastActiveAt: r.last_active_at,
                lastActive: formatLastActive(r.last_active_at),
                deletedAt: r.deleted_at,
                deletionScheduledFor: r.deletion_scheduled_for,
                createdAt: r.account_created_at,
            })),
            total: countRes.rows[0]?.total ?? 0,
            limit: page.limit,
            offset: page.offset,
        };
    };

    getEnvUser = async ({ developerId, appId, envId, userId }) => {
        const validUserId = this._assertUuid(userId, "user ID");
        const { environment } = await this._resolveDevEnv({
            developerId,
            appId,
            envId,
            requireActiveApp: false,
        });

        await purgeExpiredDeletedUsers(pool, environment.id);

        const { rows } = await pool.query(
            `SELECT u.*,
                    up.first_name, up.last_name, up.display_name,
                    up.profile_picture, up.cover_picture, up.designation,
                    up.about, up.contact_number, up.contact_number_verified,
                    up.profile_visibility, up.verified_badge
             FROM users u
             LEFT JOIN user_profiles up ON up.user_id = u.id
             WHERE u.id = $1 AND u.env_id = $2
             LIMIT 1`,
            [validUserId, environment.id],
        );

        const user = rows[0];
        if (!user) {
            throw new NotFoundError({ message: "User not found in this environment" });
        }

        const [emailsRes, sessionsRes] = await Promise.all([
            pool.query(
                `SELECT id, email, email_type, is_verified, verified_at, created_at
                 FROM user_emails
                 WHERE user_id = $1 AND env_id = $2`,
                [validUserId, environment.id],
            ),
            pool.query(
                `SELECT COUNT(*)::int AS active_sessions
                 FROM user_sessions
                 WHERE user_id = $1 AND env_id = $2
                   AND is_revoked = false AND expires_at > NOW()`,
                [validUserId, environment.id],
            ),
        ]);

        return {
            user: {
                id: user.id,
                applicationId: user.application_id,
                envId: user.env_id,
                username: user.username,
                accountStatus: user.account_status,
                mfaEnabled: Boolean(user.mfa_enabled),
                hasPassword: Boolean(user.hashed_password),
                publicMetadata: user.public_metadata,
                privateMetadata: user.private_metadata,
                lastActiveAt: user.last_active_at,
                lastActive: formatLastActive(user.last_active_at),
                deletedAt: user.deleted_at,
                deletionScheduledFor: user.deletion_scheduled_for,
                createdAt: user.account_created_at,
                updatedAt: user.updated_at,
                profile: {
                    firstName: user.first_name,
                    lastName: user.last_name,
                    displayName: user.display_name,
                    profilePicture: user.profile_picture,
                    coverPicture: user.cover_picture,
                    designation: user.designation,
                    about: user.about,
                    contactNumber: user.contact_number,
                    contactNumberVerified: Boolean(user.contact_number_verified),
                    profileVisibility: user.profile_visibility,
                    verifiedBadge: Boolean(user.verified_badge),
                },
                emails: emailsRes.rows,
                activeSessionsCount: sessionsRes.rows[0]?.active_sessions ?? 0,
            },
        };
    };

    updateEnvUserStatus = async ({
        developerId,
        appId,
        envId,
        userId,
        accountStatus,
        reason,
        ip,
        userAgent,
    }) => {
        const validUserId = this._assertUuid(userId, "user ID");
        const { environment } = await this._resolveDevEnv({
            developerId,
            appId,
            envId,
            requireActiveApp: true,
        });

        const client = await pool.connect();
        let committed = false;
        try {
            await client.query("BEGIN");

            const { rows } = await client.query(
                `UPDATE users
                 SET account_status = $3,
                     deleted_at = CASE WHEN $3 = 'active' THEN NULL ELSE deleted_at END,
                     deletion_scheduled_for = CASE WHEN $3 = 'active' THEN NULL ELSE deletion_scheduled_for END,
                     updated_at = NOW()
                 WHERE id = $1 AND env_id = $2
                 RETURNING id, username, account_status, updated_at`,
                [validUserId, environment.id, accountStatus],
            );

            if (rows.length === 0) {
                throw new NotFoundError({
                    message: "User not found in this environment",
                });
            }

            let revokedSessions = 0;
            if (accountStatus === "disabled" || accountStatus === "suspended") {
                const revRes = await client.query(
                    `UPDATE user_sessions
                     SET is_revoked = true, revoked_reason = $3
                     WHERE user_id = $1 AND env_id = $2 AND is_revoked = false`,
                    [validUserId, environment.id, `admin_${accountStatus}`],
                );
                revokedSessions = revRes.rowCount;
            }

            await logAudit(client, {
                envId: environment.id,
                userId: validUserId,
                actorType: "developer",
                eventType: `admin.user_status_${accountStatus}`,
                ip,
                ua: userAgent,
                metadata: { developerId, reason: reason || null, revokedSessions },
            });

            await createSecurityNotification(client, {
                envId: environment.id,
                userId: validUserId,
                title: `Account status changed to ${accountStatus}`,
                message: reason
                    ? `An application administrator set your account status to ${accountStatus}. Reason: ${reason}`
                    : `An application administrator set your account status to ${accountStatus}.`,
                channel: "in_app",
            });

            await client.query("COMMIT");
            committed = true;

            return {
                user: rows[0],
                revokedSessions,
                message: `User status updated to '${accountStatus}'`,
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

    listEnvUserSessions = async ({ developerId, appId, envId, userId }) => {
        const validUserId = this._assertUuid(userId, "user ID");
        const { environment } = await this._resolveDevEnv({
            developerId,
            appId,
            envId,
            requireActiveApp: false,
        });

        const exists = await pool.query(
            `SELECT 1 FROM users WHERE id = $1 AND env_id = $2 LIMIT 1`,
            [validUserId, environment.id],
        );
        if (exists.rows.length === 0) {
            throw new NotFoundError({ message: "User not found in this environment" });
        }

        const { rows } = await pool.query(
            `SELECT id, family_id, device_name, browser, os, ip_address,
                    last_active_at, expires_at, created_at
             FROM user_sessions
             WHERE user_id = $1 AND env_id = $2
               AND is_revoked = false
               AND expires_at > NOW()
             ORDER BY last_active_at DESC`,
            [validUserId, environment.id],
        );

        return {
            userId: validUserId,
            sessions: rows.map((r) => ({
                id: r.id,
                familyId: r.family_id,
                deviceName: r.device_name,
                browser: r.browser,
                os: r.os,
                ipAddress: r.ip_address,
                lastActiveAt: r.last_active_at,
                expiresAt: r.expires_at,
                createdAt: r.created_at,
            })),
            count: rows.length,
        };
    };

    revokeEnvUserSession = async ({
        developerId,
        appId,
        envId,
        userId,
        sessionId,
        ip,
        userAgent,
    }) => {
        const validUserId = this._assertUuid(userId, "user ID");
        const validSessionId = this._assertUuid(sessionId, "session ID");
        const { environment } = await this._resolveDevEnv({
            developerId,
            appId,
            envId,
            requireActiveApp: true,
        });

        const { rows } = await pool.query(
            `UPDATE user_sessions
             SET is_revoked = true, revoked_reason = 'admin_revoked'
             WHERE id = $1 AND user_id = $2 AND env_id = $3 AND is_revoked = false
             RETURNING id`,
            [validSessionId, validUserId, environment.id],
        );

        if (rows.length === 0) {
            throw new NotFoundError({ message: "Active session not found" });
        }

        await logAudit(pool, {
            envId: environment.id,
            userId: validUserId,
            actorType: "developer",
            eventType: "admin.session_revoked",
            ip,
            ua: userAgent,
            metadata: { developerId, sessionId: validSessionId },
        });

        return {
            revokedSessionId: validSessionId,
            message: "User session revoked by administrator",
        };
    };

    revokeAllEnvUserSessions = async ({
        developerId,
        appId,
        envId,
        userId,
        ip,
        userAgent,
    }) => {
        const validUserId = this._assertUuid(userId, "user ID");
        const { environment } = await this._resolveDevEnv({
            developerId,
            appId,
            envId,
            requireActiveApp: true,
        });

        const exists = await pool.query(
            `SELECT 1 FROM users WHERE id = $1 AND env_id = $2 LIMIT 1`,
            [validUserId, environment.id],
        );
        if (exists.rows.length === 0) {
            throw new NotFoundError({ message: "User not found in this environment" });
        }

        const { rowCount } = await pool.query(
            `UPDATE user_sessions
             SET is_revoked = true, revoked_reason = 'admin_revoked_all'
             WHERE user_id = $1 AND env_id = $2 AND is_revoked = false`,
            [validUserId, environment.id],
        );

        await logAudit(pool, {
            envId: environment.id,
            userId: validUserId,
            actorType: "developer",
            eventType: "admin.sessions_revoked_all",
            ip,
            ua: userAgent,
            metadata: { developerId, revokedCount: rowCount },
        });

        return {
            revokedCount: rowCount,
            message: `Revoked ${rowCount} active session(s) for user`,
        };
    };

    deleteEnvUser = async ({
        developerId,
        appId,
        envId,
        userId,
        permanent = false,
        ip,
        userAgent,
    }) => {
        const validUserId = this._assertUuid(userId, "user ID");
        const { environment } = await this._resolveDevEnv({
            developerId,
            appId,
            envId,
            requireActiveApp: true,
        });

        const client = await pool.connect();
        let committed = false;
        try {
            await client.query("BEGIN");

            if (permanent) {
                const { rowCount } = await client.query(
                    `DELETE FROM users WHERE id = $1 AND env_id = $2`,
                    [validUserId, environment.id],
                );
                if (rowCount === 0) {
                    throw new NotFoundError({
                        message: "User not found in this environment",
                    });
                }

                await logAudit(client, {
                    envId: environment.id,
                    userId: null,
                    actorType: "developer",
                    eventType: "admin.user_permanently_deleted",
                    ip,
                    ua: userAgent,
                    metadata: { developerId, deletedUserId: validUserId },
                });

                await client.query("COMMIT");
                committed = true;

                return {
                    deletedUserId: validUserId,
                    permanent: true,
                    message: "User permanently deleted",
                };
            }

            const deletedAt = new Date();
            const deletionScheduledFor = new Date(
                deletedAt.getTime() +
                    (env.DELETION_GRACE_DAYS || 30) * 24 * 60 * 60 * 1000,
            );

            const { rows } = await client.query(
                `UPDATE users
                 SET account_status = 'deleted',
                     deleted_at = $3,
                     deletion_scheduled_for = $4,
                     updated_at = NOW()
                 WHERE id = $1 AND env_id = $2
                 RETURNING id, account_status, deleted_at, deletion_scheduled_for`,
                [validUserId, environment.id, deletedAt, deletionScheduledFor],
            );

            if (rows.length === 0) {
                throw new NotFoundError({
                    message: "User not found in this environment",
                });
            }

            await client.query(
                `UPDATE user_sessions
                 SET is_revoked = true, revoked_reason = 'admin_deleted'
                 WHERE user_id = $1 AND env_id = $2 AND is_revoked = false`,
                [validUserId, environment.id],
            );

            await logAudit(client, {
                envId: environment.id,
                userId: validUserId,
                actorType: "developer",
                eventType: "admin.user_deletion_scheduled",
                ip,
                ua: userAgent,
                metadata: {
                    developerId,
                    deletionScheduledFor: deletionScheduledFor.toISOString(),
                },
            });

            await client.query("COMMIT");
            committed = true;

            return {
                user: rows[0],
                permanent: false,
                message: `User scheduled for deletion on ${deletionScheduledFor.toISOString()}`,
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
}

export const devUsersServices = new DevUsersServicesClass();
