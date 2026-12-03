// src/validators/userMe.validators.js

import Joi from "joi";
import { usernameRule } from "./auth.validators.js";

const otpRule = Joi.string()
    .trim()
    .length(6)
    .pattern(/^\d+$/)
    .messages({
        "string.length": "OTP must be a 6-digit code",
        "string.pattern.base": "OTP must contain only digits",
    });

const httpUrlRule = Joi.string()
    .trim()
    .uri({ scheme: ["http", "https"] })
    .max(2048);

const socialLinkSchema = Joi.object({
    platform: Joi.string().trim().min(1).max(50).required(),
    url: httpUrlRule.required(),
    label: Joi.string().trim().max(100).optional(),
});

export const updateUserProfileSchema = Joi.object({
    firstName: Joi.string().trim().max(100).allow("", null).optional(),
    lastName: Joi.string().trim().max(100).allow("", null).optional(),
    displayName: Joi.string().trim().max(120).allow("", null).optional(),
    profilePicture: httpUrlRule.allow("", null).optional(),
    coverPicture: httpUrlRule.allow("", null).optional(),
    designation: Joi.string().trim().max(120).allow("", null).optional(),
    about: Joi.string().trim().max(2000).allow("", null).optional(),
    pronouns: Joi.string().trim().max(50).allow("", null).optional(),
    dateOfBirth: Joi.date().iso().max("now").allow(null).optional(),
    state: Joi.string().trim().max(100).allow("", null).optional(),
    country: Joi.string().trim().max(100).allow("", null).optional(),
    locale: Joi.string().trim().min(2).max(20).optional(),
    timezone: Joi.string().trim().min(2).max(64).optional(),
    contactEmail: Joi.string().trim().lowercase().email().max(255).allow("", null).optional(),
    portfolioLink: httpUrlRule.allow("", null).optional(),
    profileUrl: httpUrlRule.allow("", null).optional(),
    socialLinks: Joi.array().items(socialLinkSchema).max(10).optional(),
    activityStatus: Joi.string().trim().max(200).allow("", null).optional(),
    profileVisibility: Joi.string().valid("public", "private").optional(),
    accentColor: Joi.string()
        .trim()
        .pattern(/^#[0-9a-fA-F]{3,8}$/)
        .allow("", null)
        .optional()
        .messages({
            "string.pattern.base": "accentColor must be a valid hex color (e.g. #4f46e5)",
        }),
    themePreference: Joi.string().valid("light", "dark", "system").optional(),
    publicMetadata: Joi.object().optional(),
})
    .min(1)
    .messages({
        "object.min": "Provide at least one profile field to update",
    });

export const updateUsernameSchema = Joi.object({
    username: usernameRule.required(),
});

export const userRequestEmailChangeOtpSchema = Joi.object({
    password: Joi.string().min(1).max(128).optional(),
});

export const userVerifyEmailChangeCurrentOtpSchema = Joi.object({
    otp: otpRule.required(),
});

export const userAddNewEmailSchema = Joi.object({
    email: Joi.string().trim().lowercase().email().max(255).required(),
});

export const userVerifyNewEmailSchema = Joi.object({
    otp: otpRule.required(),
});

export const userSecondaryEmailRequestSchema = Joi.object({
    email: Joi.string().trim().lowercase().email().max(255).required(),
    emailType: Joi.string().valid("secondary", "recovery").required(),
});

export const userSecondaryEmailVerifySchema = Joi.object({
    email: Joi.string().trim().lowercase().email().max(255).required(),
    emailType: Joi.string().valid("secondary", "recovery").required(),
    otp: otpRule.required(),
});

export const userPhoneRequestOtpSchema = Joi.object({
    contactNumber: Joi.string()
        .trim()
        .min(6)
        .max(30)
        .pattern(/^\+?[0-9\s\-()]+$/)
        .required()
        .messages({
            "string.pattern.base":
                "contactNumber must be a valid phone number (digits, optional leading +, spaces, hyphens)",
        }),
});

export const userPhoneVerifyOtpSchema = Joi.object({
    contactNumber: Joi.string()
        .trim()
        .min(6)
        .max(30)
        .pattern(/^\+?[0-9\s\-()]+$/)
        .required(),
    otp: otpRule.required(),
});

export const userRequestPasswordChangeOtpSchema = Joi.object({
    password: Joi.string().min(1).max(128).optional(),
});

export const userVerifyPasswordChangeSchema = Joi.object({
    otp: otpRule.required(),
    newPassword: Joi.string().min(8).max(128).required(),
    signOutOtherDevices: Joi.boolean().default(true),
});

export const userRequestDeleteOtpSchema = Joi.object({
    password: Joi.string().min(1).max(128).optional(),
});

export const userVerifyDeleteSchema = Joi.object({
    otp: otpRule.required(),
});

export const devUpdateUserStatusSchema = Joi.object({
    accountStatus: Joi.string()
        .valid("active", "disabled", "suspended")
        .required(),
    reason: Joi.string().trim().max(300).optional(),
});
