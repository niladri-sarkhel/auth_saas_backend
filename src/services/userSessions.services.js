// src/services/userSessions.services.js

import { pool } from "#config";
import { BadRequestError, NotFoundError } from "#errors";
import { logAudit } from "./userAudit.helpers.js";

const UUID_REGEX =
    /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;

export class UserSessionsServicesClass {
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

    // =========================================================================
    // 1. CENTRALIZED SESSION MANAGEMENT
    // =========================================================================

    listActiveSessions = async ({ tenant, userId, currentSessionId }) => {
        const { rows } = await pool.query(
            `SELECT id, family_id, device_name, browser, os, ip_address,
                    last_active_at, expires_at, created_at
             FROM user_sessions
             WHERE user_id = $1 AND env_id = $2
               AND is_revoked = false
               AND expires_at > NOW()
             ORDER BY last_active_at DESC`,
            [userId, tenant.env_id],
        );

        return {
            sessions: rows.map((row) => ({
                id: row.id,
                familyId: row.family_id,
                deviceName: row.device_name,
                browser: row.browser,
                os: row.os,
                ipAddress: row.ip_address,
                isCurrent: row.id === currentSessionId,
                lastActiveAt: row.last_active_at,
                expiresAt: row.expires_at,
                createdAt: row.created_at,
            })),
            count: rows.length,
        };
    };

    revokeSession = async ({
        tenant,
        userId,
        currentSessionId,
        sessionId,
        ip,
        userAgent,
    }) => {
        const validSessionId = this._assertUuid(sessionId, "session ID");

        const { rows } = await pool.query(
            `UPDATE user_sessions
             SET is_revoked = true, revoked_reason = 'user_revoked'
             WHERE id = $1 AND user_id = $2 AND env_id = $3 AND is_revoked = false
             RETURNING id`,
            [validSessionId, userId, tenant.env_id],
        );

        if (rows.length === 0) {
            throw new NotFoundError({
                message: "Active session not found",
            });
        }

        const revokedCurrent = validSessionId === currentSessionId;

        await logAudit(pool, {
            envId: tenant.env_id,
            userId,
            eventType: "session.revoked",
            ip,
            ua: userAgent,
            metadata: { sessionId: validSessionId, revokedCurrent },
        });

        return {
            revokedSessionId: validSessionId,
            revokedCurrent,
            message: revokedCurrent
                ? "Current session revoked"
                : "Session revoked successfully",
        };
    };

    revokeOtherSessions = async ({
        tenant,
        userId,
        currentSessionId,
        ip,
        userAgent,
    }) => {
        const { rowCount } = await pool.query(
            `UPDATE user_sessions
             SET is_revoked = true, revoked_reason = 'user_revoked_others'
             WHERE user_id = $1 AND env_id = $2
               AND id <> $3
               AND is_revoked = false`,
            [userId, tenant.env_id, currentSessionId],
        );

        await logAudit(pool, {
            envId: tenant.env_id,
            userId,
            eventType: "session.revoked_others",
            ip,
            ua: userAgent,
            metadata: { revokedCount: rowCount, keptSessionId: currentSessionId },
        });

        return {
            revokedCount: rowCount,
            message: `Signed out of ${rowCount} other session(s)`,
        };
    };

    revokeAllSessions = async ({ tenant, userId, ip, userAgent }) => {
        const { rowCount } = await pool.query(
            `UPDATE user_sessions
             SET is_revoked = true, revoked_reason = 'user_revoked_all'
             WHERE user_id = $1 AND env_id = $2 AND is_revoked = false`,
            [userId, tenant.env_id],
        );

        await logAudit(pool, {
            envId: tenant.env_id,
            userId,
            eventType: "session.revoked_all",
            ip,
            ua: userAgent,
            metadata: { revokedCount: rowCount },
        });

        return {
            revokedCount: rowCount,
            message: `Signed out of all ${rowCount} active session(s)`,
        };
    };

    // =========================================================================
    // 2. LOGIN / AUDIT HISTORY
    // =========================================================================

    listAuditLogs = async ({ tenant, userId, eventType, limit, offset }) => {
        const page = this._parsePagination(limit, offset, 100);
        const params = [userId, tenant.env_id];
        let filterSql = "";

        if (eventType && typeof eventType === "string" && eventType.trim()) {
            params.push(eventType.trim());
            filterSql = ` AND event_type = $${params.length}`;
        }

        const countRes = await pool.query(
            `SELECT COUNT(*)::int AS total
             FROM audit_logs
             WHERE user_id = $1 AND env_id = $2${filterSql}`,
            params,
        );

        const dataParams = [...params, page.limit, page.offset];
        const { rows } = await pool.query(
            `SELECT id, actor_type, event_type, status, ip_address,
                    user_agent, metadata, created_at
             FROM audit_logs
             WHERE user_id = $1 AND env_id = $2${filterSql}
             ORDER BY created_at DESC
             LIMIT $${dataParams.length - 1} OFFSET $${dataParams.length}`,
            dataParams,
        );

        return {
            logs: rows.map((r) => ({
                id: r.id,
                actorType: r.actor_type,
                eventType: r.event_type,
                status: r.status,
                ipAddress: r.ip_address,
                userAgent: r.user_agent,
                metadata: r.metadata,
                createdAt: r.created_at,
            })),
            total: countRes.rows[0]?.total ?? 0,
            limit: page.limit,
            offset: page.offset,
        };
    };

    // =========================================================================
    // 3. SECURITY NOTIFICATIONS
    // =========================================================================

    listNotifications = async ({
        tenant,
        userId,
        unreadOnly = false,
        limit,
        offset,
    }) => {
        const page = this._parsePagination(limit, offset, 100);
        const unreadClause = unreadOnly ? " AND is_read = false" : "";

        const [unreadRes, rowsRes] = await Promise.all([
            pool.query(
                `SELECT COUNT(*)::int AS unread_count
                 FROM security_notifications
                 WHERE user_id = $1 AND env_id = $2 AND is_read = false`,
                [userId, tenant.env_id],
            ),
            pool.query(
                `SELECT id, title, message, channel, is_read, read_at, created_at
                 FROM security_notifications
                 WHERE user_id = $1 AND env_id = $2${unreadClause}
                 ORDER BY created_at DESC
                 LIMIT $3 OFFSET $4`,
                [userId, tenant.env_id, page.limit, page.offset],
            ),
        ]);

        return {
            notifications: rowsRes.rows.map((n) => ({
                id: n.id,
                title: n.title,
                message: n.message,
                channel: n.channel,
                isRead: n.is_read,
                readAt: n.read_at,
                createdAt: n.created_at,
            })),
            unreadCount: unreadRes.rows[0]?.unread_count ?? 0,
            limit: page.limit,
            offset: page.offset,
        };
    };

    markNotificationRead = async ({ tenant, userId, notificationId }) => {
        const validId = this._assertUuid(notificationId, "notification ID");

        const { rows } = await pool.query(
            `UPDATE security_notifications
             SET is_read = true, read_at = COALESCE(read_at, NOW())
             WHERE id = $1 AND user_id = $2 AND env_id = $3
             RETURNING id, title, message, channel, is_read, read_at, created_at`,
            [validId, userId, tenant.env_id],
        );

        if (rows.length === 0) {
            throw new NotFoundError({ message: "Notification not found" });
        }

        const n = rows[0];
        return {
            notification: {
                id: n.id,
                title: n.title,
                message: n.message,
                channel: n.channel,
                isRead: n.is_read,
                readAt: n.read_at,
                createdAt: n.created_at,
            },
        };
    };

    markAllNotificationsRead = async ({ tenant, userId }) => {
        const { rowCount } = await pool.query(
            `UPDATE security_notifications
             SET is_read = true, read_at = NOW()
             WHERE user_id = $1 AND env_id = $2 AND is_read = false`,
            [userId, tenant.env_id],
        );

        return {
            updatedCount: rowCount,
            message: `Marked ${rowCount} notification(s) as read`,
        };
    };
}

export const userSessionsServices = new UserSessionsServicesClass();
