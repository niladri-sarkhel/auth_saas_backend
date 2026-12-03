// src/controllers/auth.controllers.js

import { UnauthorizedError } from "#errors";
import {
    forgotPasswordSchema,
    magicLinkRequestSchema,
    magicLinkVerifySchema,
    otpRequestSchema,
    otpVerifySchema,
    resendOtpSchema,
    resetPasswordSchema,
    signinSchema,
    signupSchema,
    verifyEmailSchema,
    verifySigninOtpSchema,
} from "#validators";
import {
    forgotPassword as forgotPasswordService,
    requestMagicLink as requestMagicLinkService,
    requestPasswordlessOtp as requestPasswordlessOtpService,
    resendVerificationOtp,
    resetPassword as resetPasswordService,
    rotateRefreshToken,
    signinUser,
    signoutUser,
    signupUser,
    verifyMagicLink as verifyMagicLinkService,
    verifyPasswordlessOtp as verifyPasswordlessOtpService,
    verifySigninOtp as verifySigninOtpService,
    verifyUserEmail,
} from "#services";
import {
    clearUserRefreshCookie,
    getUserRefreshCookieName,
    setUserRefreshCookie,
} from "./userCookie.helpers.js";

function validate(schema, body) {
    const { error, value } = schema.validate(body ?? {}, {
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

function sendAuthSessionResponse(res, statusCode, result) {
    if (result.refreshToken) {
        setUserRefreshCookie(
            res,
            result.refreshToken,
            result.expiresAt,
            result.refreshTtlSec,
        );
    }

    return res.status(statusCode).json({
        success: true,
        data: {
            access_token: result.accessToken,
            token_type: "Bearer",
            expires_in: result.expiresIn,
            session_id: result.sessionId,
            expires_at: result.expiresAt,
            user: result.user,
        },
        error: null,
    });
}

export async function getAuthConfig(req, res, next) {
    try {
        const tenant = req.tenant;
        const cfg = tenant?.auth_config || {};
        return res.status(200).json({
            success: true,
            data: {
                applicationId: tenant.application_id,
                envId: tenant.env_id,
                envType: tenant.env_type,
                methods: cfg.methods || {},
                username: cfg.username || {},
                mfa: cfg.mfa || {},
                session: cfg.session || {},
            },
            error: null,
        });
    } catch (err) {
        return next(err);
    }
}

export async function signup(req, res, next) {
    try {
        const payload = validate(signupSchema, req.body);
        const result = await signupUser({
            tenant: req.tenant,
            payload,
            ip: getClientIp(req),
            userAgent: req.headers["user-agent"],
        });
        return res.status(200).json({ success: true, data: result, error: null });
    } catch (err) {
        return next(err);
    }
}

export async function verifyEmail(req, res, next) {
    try {
        const { email, otp } = validate(verifyEmailSchema, req.body);
        const result = await verifyUserEmail({
            tenant: req.tenant,
            email,
            otp,
            ip: getClientIp(req),
            userAgent: req.headers["user-agent"],
        });
        return sendAuthSessionResponse(res, 201, result);
    } catch (err) {
        return next(err);
    }
}

export async function signin(req, res, next) {
    try {
        const { identifier, password, requireOtp } = validate(
            signinSchema,
            req.body,
        );
        const result = await signinUser({
            tenant: req.tenant,
            identifier,
            password,
            requireOtp,
            ip: getClientIp(req),
            userAgent: req.headers["user-agent"],
        });

        if (result.requiresOtp) {
            return res.status(200).json({
                success: true,
                data: result,
                error: null,
            });
        }

        return sendAuthSessionResponse(res, 200, result);
    } catch (err) {
        return next(err);
    }
}

export async function verifySigninOtp(req, res, next) {
    try {
        const { challengeId, otp } = validate(verifySigninOtpSchema, req.body);
        const result = await verifySigninOtpService({
            tenant: req.tenant,
            challengeId,
            otp,
            ip: getClientIp(req),
            userAgent: req.headers["user-agent"],
        });
        return sendAuthSessionResponse(res, 200, result);
    } catch (err) {
        return next(err);
    }
}

export async function requestPasswordlessOtp(req, res, next) {
    try {
        const { identifier, allowSignup } = validate(otpRequestSchema, req.body);
        const result = await requestPasswordlessOtpService({
            tenant: req.tenant,
            identifier,
            allowSignup,
            ip: getClientIp(req),
            userAgent: req.headers["user-agent"],
        });
        return res.status(200).json({ success: true, data: result, error: null });
    } catch (err) {
        return next(err);
    }
}

export async function verifyPasswordlessOtp(req, res, next) {
    try {
        const payload = validate(otpVerifySchema, req.body);
        const result = await verifyPasswordlessOtpService({
            tenant: req.tenant,
            ...payload,
            ip: getClientIp(req),
            userAgent: req.headers["user-agent"],
        });
        return sendAuthSessionResponse(res, 200, result);
    } catch (err) {
        return next(err);
    }
}

export async function requestMagicLink(req, res, next) {
    try {
        const { email, redirectUrl, allowSignup } = validate(
            magicLinkRequestSchema,
            req.body,
        );
        const result = await requestMagicLinkService({
            tenant: req.tenant,
            email,
            redirectUrl,
            allowSignup,
            ip: getClientIp(req),
            userAgent: req.headers["user-agent"],
        });
        return res.status(200).json({ success: true, data: result, error: null });
    } catch (err) {
        return next(err);
    }
}

export async function verifyMagicLink(req, res, next) {
    try {
        const payload = validate(magicLinkVerifySchema, req.body);
        const result = await verifyMagicLinkService({
            tenant: req.tenant,
            ...payload,
            ip: getClientIp(req),
            userAgent: req.headers["user-agent"],
        });
        return sendAuthSessionResponse(res, 200, result);
    } catch (err) {
        return next(err);
    }
}

export async function refresh(req, res, next) {
    try {
        const rawRefreshToken = req.cookies?.[getUserRefreshCookieName()] || null;
        const result = await rotateRefreshToken({
            tenant: req.tenant,
            rawRefreshToken,
            ip: getClientIp(req),
            userAgent: req.headers["user-agent"],
        });

        setUserRefreshCookie(
            res,
            result.refreshToken,
            result.expiresAt,
            result.refreshTtlSec,
        );

        return res.status(200).json({
            success: true,
            data: {
                access_token: result.accessToken,
                token_type: "Bearer",
                expires_in: result.expiresIn,
                session_id: result.sessionId,
                expires_at: result.expiresAt,
            },
            error: null,
        });
    } catch (err) {
        if (err instanceof UnauthorizedError) {
            clearUserRefreshCookie(res);
        }
        return next(err);
    }
}

export async function signout(req, res, next) {
    try {
        const rawRefreshToken = req.cookies?.[getUserRefreshCookieName()] || null;
        const result = await signoutUser({
            tenant: req.tenant,
            rawRefreshToken,
            ip: getClientIp(req),
            userAgent: req.headers["user-agent"],
        });

        clearUserRefreshCookie(res);
        return res.status(200).json({ success: true, data: result, error: null });
    } catch (err) {
        return next(err);
    }
}

export async function resendOtp(req, res, next) {
    try {
        const payload = validate(resendOtpSchema, req.body);
        const result = await resendVerificationOtp({
            tenant: req.tenant,
            ...payload,
        });
        return res.status(200).json({ success: true, data: result, error: null });
    } catch (err) {
        return next(err);
    }
}

export async function forgotPassword(req, res, next) {
    try {
        const { email } = validate(forgotPasswordSchema, req.body);
        const result = await forgotPasswordService({
            tenant: req.tenant,
            email,
            ip: getClientIp(req),
            userAgent: req.headers["user-agent"],
        });
        return res.status(200).json({ success: true, data: result, error: null });
    } catch (err) {
        return next(err);
    }
}

export async function resetPassword(req, res, next) {
    try {
        const { email, otp, newPassword } = validate(
            resetPasswordSchema,
            req.body,
        );
        const result = await resetPasswordService({
            tenant: req.tenant,
            email,
            otp,
            newPassword,
            ip: getClientIp(req),
            userAgent: req.headers["user-agent"],
        });
        clearUserRefreshCookie(res);
        return res.status(200).json({ success: true, data: result, error: null });
    } catch (err) {
        return next(err);
    }
}
