// src/validators/auth.validators.js

import Joi from "joi";

export const usernameRule = Joi.string()
    .trim()
    .min(3)
    .max(50)
    .pattern(/^[a-zA-Z0-9_]+$/)
    .messages({
        "string.pattern.base":
            "Username can only contain letters, numbers, and underscores",
    });

const otpRule = Joi.string()
    .trim()
    .length(6)
    .pattern(/^\d+$/)
    .messages({
        "string.length": "OTP must be a 6-digit code",
        "string.pattern.base": "OTP must contain only digits",
    });

export const signupSchema = Joi.object({
    email: Joi.string().trim().lowercase().email().max(255).required(),
    password: Joi.string().min(8).max(128).required(),
    username: usernameRule.optional(),
    first_name: Joi.string().trim().max(100).allow("", null).optional(),
    last_name: Joi.string().trim().max(100).allow("", null).optional(),
});

export const verifyEmailSchema = Joi.object({
    email: Joi.string().trim().lowercase().email().max(255).required(),
    otp: otpRule.required(),
});

export const signinSchema = Joi.object({
    identifier: Joi.string().trim().min(3).max(255).required(), // email, username, or verified contact_number
    password: Joi.string().min(1).max(128).required(),
    requireOtp: Joi.boolean().default(false),
});

export const verifySigninOtpSchema = Joi.object({
    challengeId: Joi.string().trim().uuid().required(),
    otp: otpRule.required(),
});

export const otpRequestSchema = Joi.object({
    identifier: Joi.string().trim().min(3).max(255).required(),
    allowSignup: Joi.boolean().default(true),
});

export const otpVerifySchema = Joi.object({
    identifier: Joi.string().trim().min(3).max(255).required(),
    otp: otpRule.required(),
    username: usernameRule.optional(),
    first_name: Joi.string().trim().max(100).allow("", null).optional(),
    last_name: Joi.string().trim().max(100).allow("", null).optional(),
});

export const magicLinkRequestSchema = Joi.object({
    email: Joi.string().trim().lowercase().email().max(255).required(),
    redirectUrl: Joi.string().trim().uri({ scheme: ["http", "https"] }).optional(),
    allowSignup: Joi.boolean().default(true),
});

export const magicLinkVerifySchema = Joi.object({
    token: Joi.string().trim().min(16).max(256).required(),
    username: usernameRule.optional(),
    first_name: Joi.string().trim().max(100).allow("", null).optional(),
    last_name: Joi.string().trim().max(100).allow("", null).optional(),
});

export const resendOtpSchema = Joi.object({
    purpose: Joi.string()
        .valid("signup", "signin", "email_otp")
        .default("signup"),
    email: Joi.string().trim().lowercase().email().max(255).optional(),
    identifier: Joi.string().trim().min(3).max(255).optional(),
    challengeId: Joi.string().trim().uuid().optional(),
});

export const forgotPasswordSchema = Joi.object({
    email: Joi.string().trim().lowercase().email().max(255).required(),
});

export const resetPasswordSchema = Joi.object({
    email: Joi.string().trim().lowercase().email().max(255).required(),
    otp: otpRule.required(),
    newPassword: Joi.string().min(8).max(128).required(),
});
