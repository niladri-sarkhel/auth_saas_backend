// src/middlewares/devAuth.middleware.js

import { pool } from "#config";
import { ForbiddenError, UnauthorizedError } from "#errors";
import { devAuthServices } from "#services";

export const requireDevAuth = async (req, _res, next) => {
    try {
        const authHeader = req.headers.authorization || "";
        const [scheme, token] = authHeader.trim().split(/\s+/);

        if (scheme?.toLowerCase() !== "bearer" || !token) {
            throw new UnauthorizedError({
                message: "Missing or malformed Authorization bearer token",
            });
        }

        const payload = await devAuthServices.verifyDevAccessToken(token);
        const developerId = payload.sub;
        const sessionId = payload.sid;

        if (!developerId || !sessionId) {
            throw new UnauthorizedError({
                message: "Invalid developer token claims",
            });
        }

        const { rows } = await pool.query(
            `SELECT s.id AS session_id,
                    s.is_revoked,
                    s.expires_at,
                    d.id AS developer_id,
                    d.email,
                    d.account_status,
                    d.deleted_at,
                    d.deletion_scheduled_for
             FROM developer_sessions s
             JOIN developers d ON d.id = s.developer_id
             WHERE s.id = $1 AND d.id = $2
             LIMIT 1`,
            [sessionId, developerId],
        );

        const record = rows[0];
        if (!record) {
            throw new UnauthorizedError({
                message: "Developer session not found",
            });
        }

        if (record.is_revoked || new Date(record.expires_at) <= new Date()) {
            throw new UnauthorizedError({
                message: "Developer session is expired or revoked",
            });
        }

        const isCancelDeletionRoute =
            req.method === "POST" && req.originalUrl?.split("?")[0].endsWith("/me/delete/cancel");

        if (record.account_status === "deleted" && !isCancelDeletionRoute) {
            throw new ForbiddenError({
                message:
                    "Account is scheduled for deletion. Cancel account deletion first to restore access.",
            });
        }

        if (record.account_status !== "active" && record.account_status !== "deleted") {
            throw new ForbiddenError({
                message: `Developer account is ${record.account_status}`,
            });
        }

        // Refresh last_active_at without blocking the request
        pool.query(
            `UPDATE developer_sessions SET last_active_at = NOW() WHERE id = $1`,
            [record.session_id],
        ).catch(() => { });

        req.dev = {
            id: record.developer_id,
            email: record.email,
            sessionId: record.session_id,
            accountStatus: record.account_status,
            deletedAt: record.deleted_at,
            deletionScheduledFor: record.deletion_scheduled_for,
        };

        return next();
    } catch (err) {
        return next(err);
    }
};