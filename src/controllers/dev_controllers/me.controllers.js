import { BadRequestError } from "#errors";
import { devMeServices } from "#services";
import { clearDevRefreshCookie } from "./devCookie.helpers.js";

export class DevMeControllersClass {
    _getDeveloperId = (req) => {
        const developerId = req.dev?.id || req.developer?.id || req.user?.id;
        if (!developerId) {
            throw new BadRequestError({
                message: "Authenticated developer context is missing",
            });
        }
        return developerId;
    };

    getProfile = async (req, res, next) => {
        try {
            const developerId = this._getDeveloperId(req);
            const data = await devMeServices.getProfile(developerId);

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
    // EMAIL CHANGE
    // =========================================================================

    requestEmailChangeOtp = async (req, res, next) => {
        try {
            const developerId = this._getDeveloperId(req);
            const { password } = req.body ?? {};
            if (!password) {
                throw new BadRequestError({ message: "Password is required" });
            }

            const data = await devMeServices.requestEmailChangeOtp({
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

    verifyEmailChangeCurrentOtp = async (req, res, next) => {
        try {
            const developerId = this._getDeveloperId(req);
            const { otp } = req.body ?? {};
            if (!otp) {
                throw new BadRequestError({ message: "OTP is required" });
            }

            const data = await devMeServices.verifyEmailChangeCurrentOtp({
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

    _getEmailChangeToken = (req) => {
        const raw = req.headers["x-email-change-token"];
        const token = Array.isArray(raw) ? raw[0] : raw;
        const trimmed = typeof token === "string" ? token.trim() : "";

        if (!trimmed) {
            throw new BadRequestError({
                message: "Missing x-email-change-token header",
            });
        }

        return trimmed;
    };

    addNewEmailForChange = async (req, res, next) => {
        try {
            const developerId = this._getDeveloperId(req);
            const { email } = req.body ?? {};
            const emailChangeToken = this._getEmailChangeToken(req);

            if (!email) {
                throw new BadRequestError({ message: "New email is required" });
            }

            const data = await devMeServices.addNewEmailForChange({
                developerId,
                email,
                emailChangeToken,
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

    verifyNewEmailForChange = async (req, res, next) => {
        try {
            const developerId = this._getDeveloperId(req);
            const { otp } = req.body ?? {};
            const emailChangeToken = this._getEmailChangeToken(req);

            if (!otp) {
                throw new BadRequestError({ message: "OTP is required" });
            }

            const data = await devMeServices.verifyNewEmailForChange({
                developerId,
                otp,
                emailChangeToken,
            });

            clearDevRefreshCookie(res);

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
    // PASSWORD CHANGE
    // =========================================================================

    requestPasswordChangeOtp = async (req, res, next) => {
        try {
            const developerId = this._getDeveloperId(req);
            const { password } = req.body ?? {};
            if (!password) {
                throw new BadRequestError({ message: "Current password is required" });
            }

            const data = await devMeServices.requestPasswordChangeOtp({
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

    verifyAndUpdatePassword = async (req, res, next) => {
        try {
            const developerId = this._getDeveloperId(req);
            const { otp, newPassword, password } = req.body ?? {};
            const resolvedNewPassword = newPassword ?? password;

            if (!otp || !resolvedNewPassword) {
                throw new BadRequestError({
                    message: "OTP and new password are required",
                });
            }

            const data = await devMeServices.verifyAndUpdatePassword({
                developerId,
                otp,
                newPassword: resolvedNewPassword,
            });

            clearDevRefreshCookie(res);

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
    // ACCOUNT DELETION
    // =========================================================================

    requestAccountDeletionOtp = async (req, res, next) => {
        try {
            const developerId = this._getDeveloperId(req);
            const { password } = req.body ?? {};
            if (!password) {
                throw new BadRequestError({ message: "Password is required" });
            }

            const data = await devMeServices.requestAccountDeletionOtp({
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

    verifyAccountDeletion = async (req, res, next) => {
        try {
            const developerId = this._getDeveloperId(req);
            const { otp } = req.body ?? {};
            if (!otp) {
                throw new BadRequestError({ message: "OTP is required" });
            }

            const data = await devMeServices.verifyAccountDeletion({
                developerId,
                otp,
            });

            clearDevRefreshCookie(res);

            return res.status(200).json({
                success: true,
                data,
                error: null,
            });
        } catch (err) {
            return next(err);
        }
    };

    cancelAccountDeletion = async (req, res, next) => {
        try {
            const developerId = this._getDeveloperId(req);
            const data = await devMeServices.cancelAccountDeletion(developerId);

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

export const devMeControllers = new DevMeControllersClass();