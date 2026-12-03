// src/controllers/dev_controllers/apps.controllers.js

import { BadRequestError } from "#errors";
import { devAppsServices } from "#services";
import {
    createAppSchema,
    requestAppDeleteOtpSchema,
    updateAppSchema,
    updateEnvironmentSchema,
    verifyAppDeleteOtpSchema,
} from "#validators";

export class DevAppsControllersClass {
    _getDeveloperId = (req) => {
        const developerId = req.dev?.id || req.developer?.id || req.user?.id;
        if (!developerId) {
            throw new BadRequestError({
                message: "Authenticated developer context is missing",
            });
        }
        return developerId;
    };

    _validate = (schema, payload) => {
        const { error, value } = schema.validate(payload ?? {}, {
            abortEarly: false,
            stripUnknown: true,
        });
        if (error) {
            throw error;
        }
        return value;
    };

    // =========================================================================
    // 1. APPLICATION CRUD
    // =========================================================================

    createApp = async (req, res, next) => {
        try {
            const developerId = this._getDeveloperId(req);
            const { name, slug, description } = this._validate(
                createAppSchema,
                req.body,
            );

            const data = await devAppsServices.createApp({
                developerId,
                name,
                slug,
                description,
            });

            return res.status(201).json({
                success: true,
                data,
                error: null,
            });
        } catch (err) {
            return next(err);
        }
    };

    listApps = async (req, res, next) => {
        try {
            const developerId = this._getDeveloperId(req);
            const includeDeleted =
                String(req.query?.includeDeleted || "").toLowerCase() === "true";

            const data = await devAppsServices.listApps({
                developerId,
                includeDeleted,
            });

            return res.status(200).json({
                success: true,
                data,
                error: null,
            });
        } catch (err) {
            return next(err);
        }
    };

    getAppById = async (req, res, next) => {
        try {
            const developerId = this._getDeveloperId(req);
            const data = await devAppsServices.getAppById({
                developerId,
                appId: req.params.appId,
            });

            return res.status(200).json({
                success: true,
                data,
                error: null,
            });
        } catch (err) {
            return next(err);
        }
    };

    updateApp = async (req, res, next) => {
        try {
            const developerId = this._getDeveloperId(req);
            const payload = this._validate(updateAppSchema, req.body);

            const data = await devAppsServices.updateApp({
                developerId,
                appId: req.params.appId,
                ...payload,
            });

            return res.status(200).json({
                success: true,
                data,
                error: null,
            });
        } catch (err) {
            return next(err);
        }
    };

    // =========================================================================
    // 2. OTP-PROTECTED DELETION & 30-DAY RESTORE
    // =========================================================================

    requestDeleteAppOtp = async (req, res, next) => {
        try {
            const developerId = this._getDeveloperId(req);
            const { password } = this._validate(
                requestAppDeleteOtpSchema,
                req.body,
            );

            const data = await devAppsServices.requestDeleteAppOtp({
                developerId,
                appId: req.params.appId,
                password,
            });

            return res.status(200).json({
                success: true,
                data,
                error: null,
            });
        } catch (err) {
            return next(err);
        }
    };

    verifyDeleteApp = async (req, res, next) => {
        try {
            const developerId = this._getDeveloperId(req);
            const { otp } = this._validate(verifyAppDeleteOtpSchema, req.body);

            const data = await devAppsServices.verifyDeleteApp({
                developerId,
                appId: req.params.appId,
                otp,
            });

            return res.status(200).json({
                success: true,
                data,
                error: null,
            });
        } catch (err) {
            return next(err);
        }
    };

    requestDeleteAllAppsOtp = async (req, res, next) => {
        try {
            const developerId = this._getDeveloperId(req);
            const { password } = this._validate(
                requestAppDeleteOtpSchema,
                req.body,
            );

            const data = await devAppsServices.requestDeleteAllAppsOtp({
                developerId,
                password,
            });

            return res.status(200).json({
                success: true,
                data,
                error: null,
            });
        } catch (err) {
            return next(err);
        }
    };

    verifyDeleteAllApps = async (req, res, next) => {
        try {
            const developerId = this._getDeveloperId(req);
            const { otp } = this._validate(verifyAppDeleteOtpSchema, req.body);

            const data = await devAppsServices.verifyDeleteAllApps({
                developerId,
                otp,
            });

            return res.status(200).json({
                success: true,
                data,
                error: null,
            });
        } catch (err) {
            return next(err);
        }
    };

    restoreApp = async (req, res, next) => {
        try {
            const developerId = this._getDeveloperId(req);
            const data = await devAppsServices.restoreApp({
                developerId,
                appId: req.params.appId,
            });

            return res.status(200).json({
                success: true,
                data,
                error: null,
            });
        } catch (err) {
            return next(err);
        }
    };

    // =========================================================================
    // 3. APPLICATION ENVIRONMENTS
    // =========================================================================

    listEnvironments = async (req, res, next) => {
        try {
            const developerId = this._getDeveloperId(req);
            const data = await devAppsServices.listEnvironments({
                developerId,
                appId: req.params.appId,
            });

            return res.status(200).json({
                success: true,
                data,
                error: null,
            });
        } catch (err) {
            return next(err);
        }
    };

    getEnvironment = async (req, res, next) => {
        try {
            const developerId = this._getDeveloperId(req);
            const data = await devAppsServices.getEnvironment({
                developerId,
                appId: req.params.appId,
                envId: req.params.envId,
            });

            return res.status(200).json({
                success: true,
                data,
                error: null,
            });
        } catch (err) {
            return next(err);
        }
    };

    updateEnvironment = async (req, res, next) => {
        try {
            const developerId = this._getDeveloperId(req);
            const payload = this._validate(updateEnvironmentSchema, req.body);

            const data = await devAppsServices.updateEnvironment({
                developerId,
                appId: req.params.appId,
                envId: req.params.envId,
                ...payload,
            });

            return res.status(200).json({
                success: true,
                data,
                error: null,
            });
        } catch (err) {
            return next(err);
        }
    };

    rotateEnvironmentSecret = async (req, res, next) => {
        try {
            const developerId = this._getDeveloperId(req);
            const data = await devAppsServices.rotateEnvironmentSecret({
                developerId,
                appId: req.params.appId,
                envId: req.params.envId,
            });

            return res.status(200).json({
                success: true,
                data,
                error: null,
            });
        } catch (err) {
            return next(err);
        }
    };
}

export const devAppsControllers = new DevAppsControllersClass();
