// src/controllers/userMe.controllers.js

import { BadRequestError } from "#errors";
import { userMeServices } from "#services";
import {
    updateUserProfileSchema,
    updateUsernameSchema,
    userAddNewEmailSchema,
    userPhoneRequestOtpSchema,
    userPhoneVerifyOtpSchema,
    userRequestDeleteOtpSchema,
    userRequestEmailChangeOtpSchema,
    userRequestPasswordChangeOtpSchema,
    userSecondaryEmailRequestSchema,
    userSecondaryEmailVerifySchema,
    userVerifyDeleteSchema,
    userVerifyEmailChangeCurrentOtpSchema,
    userVerifyNewEmailSchema,
    userVerifyPasswordChangeSchema,
} from "#validators";
import {
    clearUserRefreshCookie,
    setUserRefreshCookie,
} from "./userCookie.helpers.js";

function validate(schema, payload) {
    const { error, value } = schema.validate(payload ?? {}, {
        abortEarly: false,
        stripUnknown: true,
    });
    if (error) throw error;
    return value;
}

function getClientIp(req) {
    return (
        req.headers["x-forwarded-for"]?.split(",")[0]?.trim() ||
        req.ip ||
        req.socket?.remoteAddress ||
        null
    );
}

function getEmailChangeHeaderToken(req) {
    const raw = req.headers["x-email-change-token"];
    const token = Array.isArray(raw) ? raw[0] : raw;
    const trimmed = typeof token === "string" ? token.trim() : "";
    if (!trimmed) {
        throw new BadRequestError({
            message: "Missing x-email-change-token header",
        });
    }
    return trimmed;
}

function formatRotatedSessionPayload(res, result, extraFields = {}) {
    if (result.refreshToken) {
        setUserRefreshCookie(
            res,
            result.refreshToken,
            result.expiresAt,
            result.refreshTtlSec,
        );
    }

    return res.status(200).json({
        success: true,
        data: {
            access_token: result.accessToken,
            token_type: "Bearer",
            expires_in: result.expiresIn,
            session_id: result.sessionId,
            expires_at: result.expiresAt,
            message: result.message,
            ...extraFields,
        },
        error: null,
    });
}

export class UserMeControllersClass {
    getOwnProfile = async (req, res, next) => {
        try {
            const data = await userMeServices.getOwnProfile({
                tenant: req.tenant,
                userId: req.user.id,
            });
            return res.status(200).json({ success: true, data, error: null });
        } catch (err) {
            return next(err);
        }
    };

    getPublicProfile = async (req, res, next) => {
        try {
            const data = await userMeServices.getPublicProfileByUsername({
                tenant: req.tenant,
                username: req.params.username,
            });
            return res.status(200).json({ success: true, data, error: null });
        } catch (err) {
            return next(err);
        }
    };

    updateProfile = async (req, res, next) => {
        try {
            const payload = validate(updateUserProfileSchema, req.body);
            const data = await userMeServices.updateProfile({
                tenant: req.tenant,
                userId: req.user.id,
                payload,
                ip: getClientIp(req),
                userAgent: req.headers["user-agent"],
            });
            return res.status(200).json({ success: true, data, error: null });
        } catch (err) {
            return next(err);
        }
    };

    updateUsername = async (req, res, next) => {
        try {
            const { username } = validate(updateUsernameSchema, req.body);
            const data = await userMeServices.updateUsername({
                tenant: req.tenant,
                userId: req.user.id,
                username,
                ip: getClientIp(req),
                userAgent: req.headers["user-agent"],
            });
            return res.status(200).json({ success: true, data, error: null });
        } catch (err) {
            return next(err);
        }
    };

    // Primary email change
    requestEmailChangeOtp = async (req, res, next) => {
        try {
            const { password } = validate(
                userRequestEmailChangeOtpSchema,
                req.body,
            );
            const data = await userMeServices.requestEmailChangeOtp({
                tenant: req.tenant,
                userId: req.user.id,
                password,
            });
            return res.status(200).json({ success: true, data, error: null });
        } catch (err) {
            return next(err);
        }
    };

    verifyEmailChangeCurrentOtp = async (req, res, next) => {
        try {
            const { otp } = validate(
                userVerifyEmailChangeCurrentOtpSchema,
                req.body,
            );
            const data = await userMeServices.verifyEmailChangeCurrentOtp({
                tenant: req.tenant,
                userId: req.user.id,
                otp,
            });
            return res.status(200).json({ success: true, data, error: null });
        } catch (err) {
            return next(err);
        }
    };

    addNewEmailForChange = async (req, res, next) => {
        try {
            const { email } = validate(userAddNewEmailSchema, req.body);
            const emailChangeToken = getEmailChangeHeaderToken(req);
            const data = await userMeServices.addNewEmailForChange({
                tenant: req.tenant,
                userId: req.user.id,
                email,
                emailChangeToken,
            });
            return res.status(200).json({ success: true, data, error: null });
        } catch (err) {
            return next(err);
        }
    };

    verifyNewEmailForChange = async (req, res, next) => {
        try {
            const { otp } = validate(userVerifyNewEmailSchema, req.body);
            const emailChangeToken = getEmailChangeHeaderToken(req);
            const result = await userMeServices.verifyNewEmailForChange({
                tenant: req.tenant,
                userId: req.user.id,
                currentSessionId: req.user.sessionId,
                currentFamilyId: req.user.familyId,
                otp,
                emailChangeToken,
                ip: getClientIp(req),
                userAgent: req.headers["user-agent"],
            });
            return formatRotatedSessionPayload(res, result, {
                email: result.email,
            });
        } catch (err) {
            return next(err);
        }
    };

    // Secondary & recovery emails
    requestExtraEmailOtp = async (req, res, next) => {
        try {
            const { email, emailType } = validate(
                userSecondaryEmailRequestSchema,
                req.body,
            );
            const data = await userMeServices.requestExtraEmailOtp({
                tenant: req.tenant,
                userId: req.user.id,
                email,
                emailType,
            });
            return res.status(200).json({ success: true, data, error: null });
        } catch (err) {
            return next(err);
        }
    };

    verifyExtraEmail = async (req, res, next) => {
        try {
            const { email, emailType, otp } = validate(
                userSecondaryEmailVerifySchema,
                req.body,
            );
            const data = await userMeServices.verifyExtraEmail({
                tenant: req.tenant,
                userId: req.user.id,
                email,
                emailType,
                otp,
                ip: getClientIp(req),
                userAgent: req.headers["user-agent"],
            });
            return res.status(200).json({ success: true, data, error: null });
        } catch (err) {
            return next(err);
        }
    };

    removeExtraEmail = async (req, res, next) => {
        try {
            const data = await userMeServices.removeExtraEmail({
                tenant: req.tenant,
                userId: req.user.id,
                emailType: req.params.emailType,
                ip: getClientIp(req),
                userAgent: req.headers["user-agent"],
            });
            return res.status(200).json({ success: true, data, error: null });
        } catch (err) {
            return next(err);
        }
    };

    // Phone number (email-OTP verified)
    requestPhoneOtp = async (req, res, next) => {
        try {
            const { contactNumber } = validate(
                userPhoneRequestOtpSchema,
                req.body,
            );
            const data = await userMeServices.requestPhoneVerificationOtp({
                tenant: req.tenant,
                userId: req.user.id,
                contactNumber,
            });
            return res.status(200).json({ success: true, data, error: null });
        } catch (err) {
            return next(err);
        }
    };

    verifyPhone = async (req, res, next) => {
        try {
            const { contactNumber, otp } = validate(
                userPhoneVerifyOtpSchema,
                req.body,
            );
            const result = await userMeServices.verifyPhoneNumber({
                tenant: req.tenant,
                userId: req.user.id,
                currentSessionId: req.user.sessionId,
                currentFamilyId: req.user.familyId,
                contactNumber,
                otp,
                ip: getClientIp(req),
                userAgent: req.headers["user-agent"],
            });
            return formatRotatedSessionPayload(res, result, {
                contactNumber: result.contactNumber,
            });
        } catch (err) {
            return next(err);
        }
    };

    removePhone = async (req, res, next) => {
        try {
            const data = await userMeServices.removePhoneNumber({
                tenant: req.tenant,
                userId: req.user.id,
                ip: getClientIp(req),
                userAgent: req.headers["user-agent"],
            });
            return res.status(200).json({ success: true, data, error: null });
        } catch (err) {
            return next(err);
        }
    };

    // Voluntary password change
    requestPasswordChangeOtp = async (req, res, next) => {
        try {
            const { password } = validate(
                userRequestPasswordChangeOtpSchema,
                req.body,
            );
            const data = await userMeServices.requestPasswordChangeOtp({
                tenant: req.tenant,
                userId: req.user.id,
                password,
            });
            return res.status(200).json({ success: true, data, error: null });
        } catch (err) {
            return next(err);
        }
    };

    verifyAndUpdatePassword = async (req, res, next) => {
        try {
            const { otp, newPassword, signOutOtherDevices } = validate(
                userVerifyPasswordChangeSchema,
                req.body,
            );
            const result = await userMeServices.verifyAndUpdatePassword({
                tenant: req.tenant,
                userId: req.user.id,
                currentSessionId: req.user.sessionId,
                currentFamilyId: req.user.familyId,
                otp,
                newPassword,
                signOutOtherDevices,
                ip: getClientIp(req),
                userAgent: req.headers["user-agent"],
            });
            return formatRotatedSessionPayload(res, result, {
                signedOutOtherDevices: result.signedOutOtherDevices,
            });
        } catch (err) {
            return next(err);
        }
    };

    // Account deletion & restore
    requestAccountDeletionOtp = async (req, res, next) => {
        try {
            const { password } = validate(userRequestDeleteOtpSchema, req.body);
            const data = await userMeServices.requestAccountDeletionOtp({
                tenant: req.tenant,
                userId: req.user.id,
                password,
            });
            return res.status(200).json({ success: true, data, error: null });
        } catch (err) {
            return next(err);
        }
    };

    verifyAccountDeletion = async (req, res, next) => {
        try {
            const { otp } = validate(userVerifyDeleteSchema, req.body);
            const data = await userMeServices.verifyAccountDeletion({
                tenant: req.tenant,
                userId: req.user.id,
                otp,
                ip: getClientIp(req),
                userAgent: req.headers["user-agent"],
            });
            clearUserRefreshCookie(res);
            return res.status(200).json({ success: true, data, error: null });
        } catch (err) {
            return next(err);
        }
    };

    cancelAccountDeletion = async (req, res, next) => {
        try {
            const data = await userMeServices.cancelAccountDeletion({
                tenant: req.tenant,
                userId: req.user.id,
                ip: getClientIp(req),
                userAgent: req.headers["user-agent"],
            });
            return res.status(200).json({ success: true, data, error: null });
        } catch (err) {
            return next(err);
        }
    };
}

export const userMeControllers = new UserMeControllersClass();
