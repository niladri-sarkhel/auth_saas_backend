// src/controllers/dev_controllers/users.controllers.js

import { BadRequestError } from "#errors";
import { devUsersServices } from "#services";
import { devUpdateUserStatusSchema } from "#validators";

function getClientIp(req) {
    return (
        req.headers["x-forwarded-for"]?.split(",")[0]?.trim() ||
        req.ip ||
        req.socket?.remoteAddress ||
        null
    );
}

export class DevUsersControllersClass {
    _getDeveloperId = (req) => {
        const developerId = req.dev?.id || req.developer?.id;
        if (!developerId) {
            throw new BadRequestError({
                message: "Authenticated developer context is missing",
            });
        }
        return developerId;
    };

    listEnvUsers = async (req, res, next) => {
        try {
            const data = await devUsersServices.listEnvUsers({
                developerId: this._getDeveloperId(req),
                appId: req.params.appId,
                envId: req.params.envId,
                status: req.query?.status,
                search: req.query?.search,
                limit: req.query?.limit,
                offset: req.query?.offset,
            });
            return res.status(200).json({ success: true, data, error: null });
        } catch (err) {
            return next(err);
        }
    };

    getEnvUser = async (req, res, next) => {
        try {
            const data = await devUsersServices.getEnvUser({
                developerId: this._getDeveloperId(req),
                appId: req.params.appId,
                envId: req.params.envId,
                userId: req.params.userId,
            });
            return res.status(200).json({ success: true, data, error: null });
        } catch (err) {
            return next(err);
        }
    };

    updateEnvUserStatus = async (req, res, next) => {
        try {
            const { error, value } = devUpdateUserStatusSchema.validate(
                req.body ?? {},
                { abortEarly: false, stripUnknown: true },
            );
            if (error) throw error;

            const data = await devUsersServices.updateEnvUserStatus({
                developerId: this._getDeveloperId(req),
                appId: req.params.appId,
                envId: req.params.envId,
                userId: req.params.userId,
                accountStatus: value.accountStatus,
                reason: value.reason,
                ip: getClientIp(req),
                userAgent: req.headers["user-agent"],
            });
            return res.status(200).json({ success: true, data, error: null });
        } catch (err) {
            return next(err);
        }
    };

    listEnvUserSessions = async (req, res, next) => {
        try {
            const data = await devUsersServices.listEnvUserSessions({
                developerId: this._getDeveloperId(req),
                appId: req.params.appId,
                envId: req.params.envId,
                userId: req.params.userId,
            });
            return res.status(200).json({ success: true, data, error: null });
        } catch (err) {
            return next(err);
        }
    };

    revokeEnvUserSession = async (req, res, next) => {
        try {
            const data = await devUsersServices.revokeEnvUserSession({
                developerId: this._getDeveloperId(req),
                appId: req.params.appId,
                envId: req.params.envId,
                userId: req.params.userId,
                sessionId: req.params.sessionId,
                ip: getClientIp(req),
                userAgent: req.headers["user-agent"],
            });
            return res.status(200).json({ success: true, data, error: null });
        } catch (err) {
            return next(err);
        }
    };

    revokeAllEnvUserSessions = async (req, res, next) => {
        try {
            const data = await devUsersServices.revokeAllEnvUserSessions({
                developerId: this._getDeveloperId(req),
                appId: req.params.appId,
                envId: req.params.envId,
                userId: req.params.userId,
                ip: getClientIp(req),
                userAgent: req.headers["user-agent"],
            });
            return res.status(200).json({ success: true, data, error: null });
        } catch (err) {
            return next(err);
        }
    };

    deleteEnvUser = async (req, res, next) => {
        try {
            const permanent =
                String(req.query?.permanent || "").toLowerCase() === "true";
            const data = await devUsersServices.deleteEnvUser({
                developerId: this._getDeveloperId(req),
                appId: req.params.appId,
                envId: req.params.envId,
                userId: req.params.userId,
                permanent,
                ip: getClientIp(req),
                userAgent: req.headers["user-agent"],
            });
            return res.status(200).json({ success: true, data, error: null });
        } catch (err) {
            return next(err);
        }
    };
}

export const devUsersControllers = new DevUsersControllersClass();
