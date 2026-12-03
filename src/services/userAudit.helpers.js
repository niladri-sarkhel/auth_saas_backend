// src/services/userAudit.helpers.js

import { MailService } from "./email.services.js";

export function parseUserAgent(ua = "") {
    const browser = /Edg/i.test(ua)
        ? "Edge"
        : /Chrome/i.test(ua)
          ? "Chrome"
          : /Firefox/i.test(ua)
            ? "Firefox"
            : /Safari/i.test(ua)
              ? "Safari"
              : "Unknown";

    const os = /Windows/i.test(ua)
        ? "Windows"
        : /Android/i.test(ua)
          ? "Android"
          : /iPhone|iPad/i.test(ua)
            ? "iOS"
            : /Mac OS/i.test(ua)
              ? "macOS"
              : /Linux/i.test(ua)
                ? "Linux"
                : "Unknown";

    return { browser, os, deviceName: `${browser} on ${os}` };
}

export async function logAudit(
    db,
    {
        envId,
        userId = null,
        actorType = "user",
        eventType,
        status = "success",
        ip = null,
        ua = null,
        metadata = {},
    },
) {
    await db.query(
        `INSERT INTO audit_logs (
             env_id, user_id, actor_type, event_type, status, ip_address, user_agent, metadata
         )
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8)`,
        [
            envId,
            userId,
            actorType,
            eventType,
            status,
            ip || null,
            ua || null,
            JSON.stringify(metadata),
        ],
    );
}

export async function createSecurityNotification(
    db,
    { envId, userId, title, message, channel = "both", emailTo = null },
) {
    await db.query(
        `INSERT INTO security_notifications (env_id, user_id, title, message, channel)
         VALUES ($1, $2, $3, $4, $5)`,
        [envId, userId, title, message, channel],
    );

    if (emailTo && (channel === "email" || channel === "both")) {
        await MailService.sendEmail({
            to: emailTo,
            subject: title,
            html: `
                <div style="font-family: system-ui, sans-serif; max-width: 560px; margin: 0 auto; padding: 24px;">
                    <h2 style="margin-top: 0;">${escapeHtml(title)}</h2>
                    <p>${escapeHtml(message)}</p>
                    <p style="color: #6b7280; font-size: 13px;">If you did not perform this action, please reset your password and review your active sessions immediately.</p>
                </div>
            `,
        }).catch(() => {});
    }
}

export async function purgeExpiredDeletedUsers(db, envId) {
    const { rowCount } = await db.query(
        `DELETE FROM users
         WHERE env_id = $1
           AND account_status = 'deleted'
           AND deletion_scheduled_for IS NOT NULL
           AND deletion_scheduled_for <= NOW()`,
        [envId],
    );
    return rowCount;
}

export function formatLastActive(lastActiveAt) {
    if (!lastActiveAt) return null;
    const date = new Date(lastActiveAt);
    if (Number.isNaN(date.getTime())) return null;

    const diffMs = Math.max(0, Date.now() - date.getTime());
    const diffMinutes = Math.floor(diffMs / 60_000);

    if (diffMinutes < 1) return "Just now";
    if (diffMinutes < 60) {
        return `${diffMinutes} minute${diffMinutes === 1 ? "" : "s"} ago`;
    }

    const diffHours = Math.floor(diffMinutes / 60);
    if (diffHours < 24) {
        return `${diffHours} hour${diffHours === 1 ? "" : "s"} ago`;
    }

    const dd = String(date.getUTCDate()).padStart(2, "0");
    const mm = String(date.getUTCMonth() + 1).padStart(2, "0");
    const yyyy = date.getUTCFullYear();
    return `Last active on ${dd}/${mm}/${yyyy}`;
}

function escapeHtml(str) {
    return String(str ?? "")
        .replaceAll("&", "&amp;")
        .replaceAll("<", "&lt;")
        .replaceAll(">", "&gt;")
        .replaceAll('"', "&quot;");
}
