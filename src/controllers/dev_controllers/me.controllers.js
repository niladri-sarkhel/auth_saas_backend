import { BadRequestError } from "#errors";
import { devMeServices } from "#services";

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

    addNewEmailForChange = async (req, res, next) => {
        try {
            const developerId = this._getDeveloperId(req);
            const { email, emailChangeToken } = req.body ?? {};
            const headerToken = req.headers["x-email-change-token"];
            const resolvedToken = emailChangeToken || headerToken;

            if (!email) {
                throw new BadRequestError({ message: "New email is required" });
            }
            if (!resolvedToken) {
                throw new BadRequestError({
                    message: "Email change session token is required",
                });
            }

            const data = await devMeServices.addNewEmailForChange({
                developerId,
                email,
                emailChangeToken: resolvedToken,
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
            const { otp, emailChangeToken } = req.body ?? {};
            const headerToken = req.headers["x-email-change-token"];
            const resolvedToken = emailChangeToken || headerToken;

            if (!otp) {
                throw new BadRequestError({ message: "OTP is required" });
            }
            if (!resolvedToken) {
                throw new BadRequestError({
                    message: "Email change session token is required",
                });
            }

            const data = await devMeServices.verifyNewEmailForChange({
                developerId,
                otp,
                emailChangeToken: resolvedToken,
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