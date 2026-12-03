// src/validators/dev_validators/apps.validators.js

import Joi from "joi";

const slugRule = Joi.string()
    .trim()
    .lowercase()
    .min(2)
    .max(100)
    .pattern(/^[a-z0-9]+(?:-[a-z0-9]+)*$/)
    .messages({
        "string.pattern.base":
            "Slug must contain only lowercase letters, numbers, and single hyphens (e.g. my-app-1)",
    });

const originRule = Joi.string()
    .trim()
    .custom((value, helpers) => {
        try {
            const parsed = new URL(value);
            if (parsed.protocol !== "http:" && parsed.protocol !== "https:") {
                return helpers.error("any.invalid");
            }
            if (
                (parsed.pathname && parsed.pathname !== "/") ||
                parsed.search ||
                parsed.hash
            ) {
                return helpers.error("string.originOnly");
            }
            return parsed.origin;
        } catch {
            return helpers.error("any.invalid");
        }
    })
    .messages({
        "any.invalid":
            "Each allowed origin must be a valid http:// or https:// origin (e.g. https://app.example.com)",
        "string.originOnly":
            "Allowed origins must not include paths, query strings, or hash fragments",
    });

const redirectUriRule = Joi.string()
    .trim()
    .custom((value, helpers) => {
        try {
            const parsed = new URL(value);
            if (parsed.protocol !== "http:" && parsed.protocol !== "https:") {
                return helpers.error("any.invalid");
            }
            if (parsed.hash) {
                return helpers.error("string.noHash");
            }
            return parsed.toString();
        } catch {
            return helpers.error("any.invalid");
        }
    })
    .messages({
        "any.invalid":
            "Each redirect URI must be a valid http:// or https:// URL",
        "string.noHash":
            "Redirect URIs must not contain URL hash fragments (#...)",
    });

export const createAppSchema = Joi.object({
    name: Joi.string().trim().min(2).max(100).required(),
    slug: slugRule.optional(),
    description: Joi.string().trim().max(1000).allow("", null).optional(),
});

export const updateAppSchema = Joi.object({
    name: Joi.string().trim().min(2).max(100).optional(),
    slug: slugRule.optional(),
    description: Joi.string().trim().max(1000).allow("", null).optional(),
})
    .min(1)
    .messages({
        "object.min":
            "Provide at least one field to update (name, slug, or description)",
    });

export const requestAppDeleteOtpSchema = Joi.object({
    password: Joi.string().min(1).max(128).required(),
});

export const verifyAppDeleteOtpSchema = Joi.object({
    otp: Joi.string()
        .trim()
        .length(6)
        .pattern(/^\d+$/)
        .required()
        .messages({
            "string.length": "OTP must be a 6-digit code",
            "string.pattern.base": "OTP must contain only digits",
        }),
});

const authConfigPatchSchema = Joi.object({
    methods: Joi.object({
        password: Joi.boolean().optional(),
        email_otp: Joi.boolean().optional(),
        magic_link: Joi.boolean().optional(),
        passkeys: Joi.boolean().optional(),
        oauth: Joi.object({
            google: Joi.boolean().optional(),
            github: Joi.boolean().optional(),
            facebook: Joi.boolean().optional(),
        })
            .min(1)
            .optional(),
    })
        .min(1)
        .optional(),
    username: Joi.object({
        enabled: Joi.boolean().optional(),
        required: Joi.boolean().optional(),
        cooldown_days: Joi.number().integer().min(0).max(365).optional(),
    })
        .min(1)
        .optional(),
    mfa: Joi.object({
        policy: Joi.string().valid("disabled", "optional", "required").optional(),
        allowed_methods: Joi.array()
            .items(Joi.string().valid("totp", "email_otp", "backup_code"))
            .unique()
            .optional(),
    })
        .min(1)
        .optional(),
    session: Joi.object({
        access_token_ttl_sec: Joi.number().integer().min(60).max(86400).optional(),
        refresh_token_ttl_sec: Joi.number()
            .integer()
            .min(300)
            .max(31536000)
            .optional(),
    })
        .min(1)
        .optional(),
}).min(1);

export const updateEnvironmentSchema = Joi.object({
    allowedOrigins: Joi.array().items(originRule).max(50).optional(),
    redirectUris: Joi.array().items(redirectUriRule).max(50).optional(),
    authConfig: authConfigPatchSchema.optional(),
})
    .min(1)
    .messages({
        "object.min":
            "Provide at least one field to update (allowedOrigins, redirectUris, or authConfig)",
    });
