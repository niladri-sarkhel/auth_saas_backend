// src/controllers/userSessions.controllers.js

import { userSessionsServices } from "#services";
import { clearUserRefreshCookie } from "./userCookie.helpers.js";

function getClientIp(req) {
    return (
        req.headers["x-forwarded-for"]?.split(",")[0]?.trim() ||
        req.ip ||
        req.socket?.remoteAddress ||
        null
    );
}

export class UserSessionsControllersClass {
    listActiveSessions = async (req, res, next) => {
        try {
            const data = await userSessionsServices.listActiveSessions({
                tenant: req.tenant,
                userId: req.user.id,
                currentSessionId: req.user.sessionId,
            });
            return res.status(200).json({ success: true, data, error: null });
        } catch (err) {
            return next(err);
        }
    };

    revokeSession = async (req, res, next) => {
        try {
            const data = await userSessionsServices.revokeSession({
                tenant: req.tenant,
                userId: req.user.id,
                currentSessionId: req.user.sessionId,
                sessionId: req.params.sessionId,
                ip: getClientIp(req),
                userAgent: req.headers["user-agent"],
            });
            if (data.revokedCurrent) {
                clearUserRefreshCookie(res);
            }
            return res.status(200).json({ success: true, data, error: null });
        } catch (err) {
            return next(err);
        }
    };

    revokeOtherSessions = async (req, res, next) => {
        try {
            const data = await userSessionsServices.revokeOtherSessions({
                tenant: req.tenant,
                userId: req.user.id,
                currentSessionId: req.user.sessionId,
                ip: getClientIp(req),
                userAgent: req.headers["user-agent"],
            });
            return res.status(200).json({ success: true, data, error: null });
        } catch (err) {
            return next(err);
        }
    };

    revokeAllSessions = async (req, res, next) => {
        try {
            const data = await userSessionsServices.revokeAllSessions({
                tenant: req.tenant,
                userId: req.user.id,
                ip: getClientIp(req),
                userAgent: req.headers["user-agent"],
            });
            clearUserRefreshCookie(res);
            return res.status(200).json({ success: true, data, error: null });
        } catch (err) {
            return next(err);
        }
    };

    listAuditLogs = async (req, res, next) => {
        try {
            const data = await userSessionsServices.listAuditLogs({
                tenant: req.tenant,
                userId: req.user.id,
                eventType: req.query?.eventType,
                limit: req.query?.limit,
                offset: req.query?.offset,
            });
            return res.status(200).json({ success: true, data, error: null });
        } catch (err) {
            return next(err);
        }
    };

    listNotifications = async (req, res, next) => {
        try {
            const unreadOnly =
                String(req.query?.unreadOnly || "").toLowerCase() === "true";
            const data = await userSessionsServices.listNotifications({
                tenant: req.tenant,
                userId: req.user.id,
                unreadOnly,
                limit: req.query?.limit,
                offset: req.query?.offset,
            });
            return res.status(200).json({ success: true, data, error: null });
        } catch (err) {
            return next(err);
        }
    };

    markNotificationRead = async (req, res, next) => {
        try {
            const data = await userSessionsServices.markNotificationRead({
                tenant: req.tenant,
                userId: req.user.id,
                notificationId: req.params.notificationId,
            });
            return res.status(200).json({ success: true, data, error: null });
        } catch (err) {
            return next(err);
        }
    };

    markAllNotificationsRead = async (req, res, next) => {
        try {
            const data = await userSessionsServices.markAllNotificationsRead({
                tenant: req.tenant,
                userId: req.user.id,
            });
            return res.status(200).json({ success: true, data, error: null });
        } catch (err) {
            return next(err);
        }
    };
}

export const userSessionsControllers = new UserSessionsControllersClass();
