// src/middlewares/userAuth.middlewares.js

import { pool } from "#config";
import { ForbiddenError, UnauthorizedError } from "#errors";
import { verifyAccessToken } from "#utils";

export const requireUserAuth = async (req, _res, next) => {
    try {
        if (!req.tenant?.env_id || !req.tenant?.application_id) {
            throw new UnauthorizedError({
                message: "Tenant context is missing",
            });
        }

        const authHeader = req.headers.authorization || "";
        const [scheme, token] = authHeader.trim().split(/\s+/);

        if (scheme?.toLowerCase() !== "bearer" || !token) {
            throw new UnauthorizedError({
                message: "Missing or malformed Authorization bearer token",
            });
        }

        const payload = await verifyAccessToken(token);
        const userId = payload.sub;
        const sessionId = payload.sid;

        if (!userId || !sessionId) {
            throw new UnauthorizedError({
                message: "Invalid user access token claims",
            });
        }

        // Enforce strict tenant isolation across applications and environments
        if (
            payload.env_id !== req.tenant.env_id ||
            payload.app_id !== req.tenant.application_id
        ) {
            throw new UnauthorizedError({
                message: "Access token does not belong to this application environment",
            });
        }

        const { rows } = await pool.query(
            `SELECT s.id AS session_id,
                    s.family_id,
                    s.is_revoked,
                    s.expires_at,
                    u.id AS user_id,
                    u.application_id,
                    u.env_id,
                    u.username,
                    u.account_status,
                    u.deleted_at,
                    u.deletion_scheduled_for,
                    pe.email AS primary_email
             FROM user_sessions s
             JOIN users u ON u.id = s.user_id
             LEFT JOIN user_emails pe
               ON pe.user_id = u.id AND pe.email_type = 'primary'
             WHERE s.id = $1 AND u.id = $2 AND s.env_id = $3
             LIMIT 1`,
            [sessionId, userId, req.tenant.env_id],
        );

        const record = rows[0];
        if (!record) {
            throw new UnauthorizedError({
                message: "User session not found",
            });
        }

        if (record.is_revoked || new Date(record.expires_at) <= new Date()) {
            throw new UnauthorizedError({
                message: "User session is expired or revoked",
            });
        }

        const cleanUrl = (req.originalUrl || "").split("?")[0];
        const isCancelDeletionRoute =
            req.method === "POST" && cleanUrl.endsWith("/me/delete/cancel");

        if (record.account_status === "deleted") {
            if (
                record.deletion_scheduled_for &&
                new Date(record.deletion_scheduled_for) <= new Date()
            ) {
                throw new ForbiddenError({
                    message: "The 30-day account deletion grace period has expired.",
                });
            }
            if (!isCancelDeletionRoute) {
                throw new ForbiddenError({
                    message:
                        "Account is scheduled for deletion. Cancel account deletion first to restore access.",
                });
            }
        } else if (record.account_status !== "active") {
            throw new ForbiddenError({
                message: `User account is ${record.account_status}`,
            });
        }

        // Refresh last_active_at without blocking the request
        pool.query(
            `UPDATE user_sessions SET last_active_at = NOW() WHERE id = $1`,
            [record.session_id],
        ).catch(() => {});
        pool.query(`UPDATE users SET last_active_at = NOW() WHERE id = $1`, [
            record.user_id,
        ]).catch(() => {});

        req.user = {
            id: record.user_id,
            sessionId: record.session_id,
            familyId: record.family_id,
            applicationId: record.application_id,
            envId: record.env_id,
            email: record.primary_email,
            username: record.username,
            accountStatus: record.account_status,
            deletedAt: record.deleted_at,
            deletionScheduledFor: record.deletion_scheduled_for,
        };

        return next();
    } catch (err) {
        return next(err);
    }
};
